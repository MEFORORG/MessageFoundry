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

import math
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
from tests._cpu_clock import CPU_SAMPLE_FLOOR_SECONDS, lockstep_thread_cpu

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


#: The growth ceiling for 8x the input: a linear pass reads about 8 and a quadratic one about 64. It
#: is the line ``tests/test_log_redaction_secret_domain.py`` draws for the same question.
_MAX_GROWTH = 24

#: How many :func:`_yardstick` walks one window of any hostile shape must cost less than (BACKLOG
#: #4899). It stands beside the absolute 0.5 s ceiling, :data:`_WINDOW_CPU_CEILING_SECONDS`, and
#: does not replace it. On the one box it was set on, a 32-CPU Windows workstation, it is about
#: 0.5 s: a walk read 11 to 14 ms of CPU in most readings there, so 40 walks
#: are about 0.5 s. Some processes there read walks of 7.4 to 8.5 ms, where 40 walks are about
#: 0.3 s. No hosted runner had been read in walks when it was set; the tests below record their
#: readings in the junit file on every run so one can be.
_WINDOW_BUDGET = 40

#: The absolute ceiling on one window's thread CPU, in seconds, held BESIDE :data:`_WINDOW_BUDGET`
#: so a slowdown that hits both arms, which the relative bound moves with, still has a line (BACKLOG
#: #4899). **It is asserted on the LEAST seconds per call over the first :data:`_CEILING_PASSES`
#: passes** (``_Reading.top_least_of_first``), as the earlier wall-clock form of the window test
#: asserted the same 0.5 s on the best of three wall-clock calls. A least that read 0 fails it.
#: The relative bound reads the median over the passes.
#:
#: The newest hosted readings when this was written are of ``[json-deep]`` in CI run 46955964551
#: (head 702d13f), from the junit property ``top_cpu_seconds``. **They are MEANS over the passes,
#: not the least reading asserted here**; the least asserted goes into the junit file as
#: ``ceiling_least_cpu_seconds``, and ``top_least_cpu_seconds`` is the least over every pass,
#: which can read lower. The growth arm is the growth test's large arm on the same 64 KiB,
#: which does not assert this ceiling:
#:
#: =============  ===========  ==========
#: runner         window test  growth arm
#: =============  ===========  ==========
#: windows-2025   0.328 s      0.422 s
#: ubuntu-latest  0.173 s      0.270 s
#: windows-2022   0.219 s      0.234 s
#: =============  ===========  ==========
#:
#: One runner read the same text at 0.328 and 0.422 s, so a mean can come close to 0.5 s with no
#: regression, which is why the mean is not what is asserted. No hosted least had been read when
#: this was written. These are readings, not a margin any runner is promised.
#:
#: In the window readings of an earlier run, 46831284618, 40 walks cost 0.35 to 0.82 s. Where one
#: walk costs more than 12.5 ms, 40 walks are more than 0.5 s, so there the working budget can be
#: fewer than 40 walks. The two bounds read different statistics, so which fails first also turns on
#: how far the least pass sits below the mean.
#:
#: A shared core's cache and SMT contention, a hypervisor's stolen time, and coverage tracing of
#: ``messagefoundry`` are still charged; the least pass sheds only what did not last through every
#: pass. **The Windows clock moves in 15.625 ms ticks, so the least can read low**, and a window
#: that costs a little over 0.5 s can pass. One tick is about 3% of a 0.5 s run, but a preempted run
#: can be off by more than one: with the process pinned to one CPU beside one to three busy ones, a
#: code review read a least of three 6.3% low on about 0.55 s. That is a reading, not a limit. A
#: cheap shape's run is sized to about :data:`_RUN_SECONDS`, 0.2 s, where one tick is about 8%.
#: ``test_the_window_cpu_ceiling_fails_a_subject_over_it`` is its control.
_WINDOW_CPU_CEILING_SECONDS = 0.5

#: The yardstick's input, as a shape :func:`_hostile` reads: short JSON tokens, 64 KiB of them. A
#: fixed size, not ``redaction._REDACT_WINDOW``, so a wider window reads as more walks.
_YARDSTICK_SHAPE = ("", '"k": ["v", 1], ')
_YARDSTICK_TEXT = _hostile(_YARDSTICK_SHAPE, 64 * 1024)
#: One token of :data:`_YARDSTICK_TEXT`. The test's own pattern, so no change to the redactor's
#: code can move the yardstick it is measured against.
_YARDSTICK_TOKEN = re.compile(r"""\s++|[\[\]{}(),:]|"[^"\r\n]*+"?|[^\s\[\]{}(),:"]++""")


def _walk(text: str) -> int:
    """One token walk over ``text`` in Python, a regex match per token: the kind of work a
    structured pass does. Returns the token count. The loop holds no ``assert`` statement, because
    pytest rewrites those in a test module and the walk's cost would then depend on how it ran."""
    count = pos = 0
    end = len(text)
    while pos < end:
        match = _YARDSTICK_TOKEN.match(text, pos)
        if match is None:  # unreachable: every character starts one alternative
            raise AssertionError(f"no yardstick token at {pos}")
        pos = match.end()
        count += 1
    return count


def _yardstick() -> int:
    """The unit the window bound is counted in: one :func:`_walk` over :data:`_YARDSTICK_TEXT`."""
    return _walk(_YARDSTICK_TEXT)


@dataclass(frozen=True)
class _Reading:
    """One cost reading: ``ratio`` is ``top`` over ``bottom``, each the mean CPU seconds per call
    over the passes; ``top_least`` and ``bottom_least`` are the least seconds per call any one
    pass read of that arm, and ``top_median`` and ``bottom_median`` the median; each span is how
    many calls of that arm one pass ran in a row, and ``passes`` how many passes ran."""

    ratio: float
    top: float
    top_least: float
    top_median: float
    bottom: float
    bottom_least: float
    bottom_median: float
    top_span: int
    bottom_span: int
    passes: int
    #: The top arm's seconds per call, pass by pass, in pass order.
    top_runs: tuple[float, ...] = ()

    def top_least_of_first(self, passes: int) -> float:
        """The top arm's least seconds per call over its first ``passes`` passes."""
        return min(self.top_runs[:passes])

    @property
    def least_ratio(self) -> float:
        """``top_least`` over ``bottom_least``, each arm's cheapest pass. NaN where either arm read
        0, so a bound on it fails on either side of its line."""
        return _over(self.top_least, self.bottom_least)

    @property
    def median_ratio(self) -> float:
        """``top_median`` over ``bottom_median``: what the growth and walk bounds assert. A burst
        only adds time, so a burst on fewer than half an arm's passes does not move its median,
        and the median of runs that each read a tick high or low sits nearer the true cost than
        the least, which picks the run read lowest. NaN where either arm's median read 0."""
        return _over(self.top_median, self.bottom_median)


def _over(top: float, bottom: float) -> float:
    """``top`` over ``bottom``, or NaN where either is 0, which fails a bound on either side."""
    return top / bottom if top > 0 and bottom > 0 else math.nan


#: The least thread CPU one arm's run in a pass is sized to take: about thirteen ticks of the
#: Windows thread clock, which moves in 15.625 ms ticks. A run is timed whole, so its charge is off
#: by about a tick, or by several where the thread is preempted. At 0.1 s, about six ticks, the
#: median ratio of five passes read 6.7 to 9.3 for 8x the input across every shape beside 28
#: busy-loop processes, so a regression to 30x could read about 25, close to the line; at 0.2 s it
#: read 6.9 to 8.7, and at 0.3 s 7.3 to 8.9, at about 1.5 times the CPU of 0.2 s.
_RUN_SECONDS = 0.2


#: How many stretches :func:`_cpu_calls_per_run` sizes from, each at least half a run.
_SIZING_CHUNKS = 3


def _cpu_calls_per_run(
    work: Callable[[], object],
    seconds: float = _RUN_SECONDS,
    *,
    max_calls: int = 100_000,
    clock: Callable[[], float] = time.thread_time,
) -> tuple[int, float]:
    """``(calls, seconds per call)``: how many calls of ``work`` make a run of ``seconds`` of this
    thread's CPU time, and what one call cost, from the CHEAPEST of :data:`_SIZING_CHUNKS`
    stretches of calls, each run until it has spent half of ``seconds``. Past ``max_calls`` calls
    in one stretch it raises rather than spin, for work that accrues no thread CPU. ``clock`` is a
    parameter so a test can pin the arithmetic; every caller times on the default.

    **The thread clock, not the wall clock, because load sized the growth arm's runs short.**
    The earlier sizer timed calls on the wall clock, which grows under load where the CPU a call
    costs does not, so beside 28 busy-loop processes it sized cheap shapes' runs to one or two
    calls, one tick of CPU or less, and an arm's least run read 0 or one tick: the least ratio then
    read 24.0x and infinite on linear shapes, in 3 of 6 runs of the growth tests.

    **The cheapest of several stretches, because one stretch sized every pass.** A burst charged
    to the thread during a single sizing stretch, such as the 26.2x reading's, made a call look
    dear, and every pass's runs were then cut short: a 0.5 s burst on a 10 ms call sized runs of
    one call, under a tick. A burst ends the stretch it lands in, so it lifts one stretch, and the
    cheapest of the others sets the count, as
    :func:`test_a_burst_while_sizing_does_not_shorten_the_runs` pins. The first stretch also warms
    the work, and a cold stretch reads dear, so the cheapest sheds it too. Each stretch spans
    at least half of ``seconds``, about six Windows ticks at 0.2 s, so the count is off by about a
    tick in six."""
    least = math.inf
    for _ in range(_SIZING_CHUNKS):
        started = clock()
        for calls in range(1, max_calls + 1):
            work()
            spent = clock() - started
            if spent >= seconds / 2:
                least = min(least, spent / calls)
                break
        else:
            raise RuntimeError(
                f"{max_calls} calls spent under {seconds / 2} CPU s: work that runs off the "
                "calling thread reads as free here"
            )
    return max(1, math.ceil(seconds / least)), least


def _cpu_ratio(
    top: Callable[[], object],
    bottom: Callable[[], object],
    *,
    top_span: int,
    bottom_span: int,
    min_passes: int,
    clock: Callable[[], float] = time.thread_time,
    max_passes: int = 100_000,
) -> _Reading:
    """``top``'s CPU time per call over ``bottom``'s, both sampled in every pass on this thread's
    clock (:func:`tests._cpu_clock.lockstep_thread_cpu` says how), each arm its span of calls a
    pass.

    **CPU time, in lockstep, because wall time in blocks did not cancel load (BACKLOG #4899).** The
    earlier form timed best of three of one arm, then best of three of the other, on the wall clock.
    In one run of four copies pinned to four CPUs of a 32-CPU Windows workstation, it read over 24
    for 8x the input on 12 of 256 readings, one of them 53x, where every shape is linear; later runs
    of that set-up did not reproduce it. The host's time away is charged to neither arm here, and
    the callers size the spans so each pass gives both arms about the same stretch of time, so a
    stretch of load lifts both. That is the design; the readings in the tests' docstrings are what
    it measured, not a guarantee.

    **One lockstep pass per call of the sampler, so each pass's runs are kept.** The median of
    each arm needs every pass, which :func:`tests._cpu_clock.lockstep_thread_cpu` does not hand
    back; it runs here with a floor of a nanosecond, so a pass whose run read 0 is run again, and
    passes go on until ``min_passes`` have run and each arm has spent
    :data:`tests._cpu_clock.CPU_SAMPLE_FLOOR_SECONDS`, as one call of it with that floor did.
    ``clock`` is the sampler's, for a test that pins the arithmetic. As that call did, it refuses
    ``min_passes`` under 1 and raises rather than spin: each call of the sampler gets the passes
    left of ``max_passes`` as its own cap, so an arm that reads no CPU raises after
    ``max_passes`` passes in all, inside the sampler, and one that reads a little each pass
    raises here after ``max_passes`` kept passes."""
    if min_passes < 1 or max_passes < min_passes:
        raise ValueError(
            f"min_passes {min_passes} must be positive, and max_passes {max_passes} at least it"
        )
    arms = {"top": top, "bottom": bottom}
    spans = {"top": top_span, "bottom": bottom_span}
    runs: dict[str, list[float]] = {"top": [], "bottom": []}

    def under() -> list[str]:
        return [
            name
            for name, per_call in runs.items()
            if sum(per_call) * spans[name] < CPU_SAMPLE_FLOOR_SECONDS
        ]

    while len(runs["top"]) < min_passes or under():
        if len(runs["top"]) == max_passes:
            raise RuntimeError(
                f"{under()} still under {CPU_SAMPLE_FLOOR_SECONDS} CPU s after {max_passes} "
                "passes: an arm that does its work off the calling thread reads as free here"
            )
        one = lockstep_thread_cpu(
            arms,
            spans=spans,
            floor=1e-9,
            max_passes=max_passes - len(runs["top"]),
            clock=clock,
        )
        for name in arms:
            runs[name].append(one[name])
    top_cpu, bottom_cpu = statistics.fmean(runs["top"]), statistics.fmean(runs["bottom"])
    return _Reading(
        ratio=_over(top_cpu, bottom_cpu),
        top=top_cpu,
        top_least=min(runs["top"]),
        top_median=statistics.median(runs["top"]),
        bottom=bottom_cpu,
        bottom_least=min(runs["bottom"]),
        bottom_median=statistics.median(runs["bottom"]),
        top_span=top_span,
        bottom_span=bottom_span,
        passes=len(runs["top"]),
        top_runs=tuple(runs["top"]),
    )


#: The passes a growth or window reading takes. Their bounds read each arm's median pass, which a
#: burst on up to two of five passes does not move. A pass is about two runs of
#: :data:`_RUN_SECONDS`, or two calls of the large input where one call costs more, so a reading
#: is about two seconds of CPU where a call costs under :data:`_RUN_SECONDS`, and five times two
#: large calls where it costs more.
_PASSES = 5


def _growth(
    redactor: Callable[[str], object],
    shape: tuple[str, str],
    *,
    min_passes: int = _PASSES,
    run_seconds: float = _RUN_SECONDS,
) -> _Reading:
    """``redactor``'s cost on 64 KiB of ``shape`` over its cost on 8 KiB. A pass runs the small
    input eight times as often as the large one, the same work for a linear redactor, and its runs
    are sized on the thread clock (:func:`_cpu_calls_per_run`). The growth bound reads
    :attr:`_Reading.median_ratio`; ``ratio``, the mean, is recorded beside it."""
    small, large = _hostile(shape, 8 * 1024), _hostile(shape, 64 * 1024)
    calls, _ = _cpu_calls_per_run(lambda: redactor(large), run_seconds)
    return _cpu_ratio(
        lambda: redactor(large),
        lambda: redactor(small),
        top_span=calls,
        bottom_span=8 * calls,
        min_passes=min_passes,
    )


def _window_cost(
    redactor: Callable[[str], object],
    shape: tuple[str, str],
    *,
    min_passes: int = _PASSES,
    run_seconds: float = _RUN_SECONDS,
) -> _Reading:
    """``redactor``'s cost on one window of ``shape``, in :func:`_yardstick` walks. Each arm's
    thread CPU per call (:func:`_cpu_calls_per_run`) sets the spans, so that both arms take about
    the same stretch of each pass."""
    text = _hostile(shape, redaction._REDACT_WINDOW)
    calls, window = _cpu_calls_per_run(lambda: redactor(text), run_seconds)
    _, walk = _cpu_calls_per_run(_yardstick, run_seconds)
    return _cpu_ratio(
        lambda: redactor(text),
        _yardstick,
        top_span=calls,
        bottom_span=max(1, round(calls * window / walk)),
        min_passes=min_passes,
    )


def _record(
    record_property: Callable[[str, object], None],
    reading: _Reading,
    line: float,
    *,
    over: bool,
    unit: str,
    value: float,
    statistic: str,
) -> None:
    """Write ``reading`` into the junit file before the test asserts on it, so a hosted leg keeps
    what it read, pass or fail, and which arm moved. The names and ``margin`` follow
    ``_record_reading`` in ``tests/test_redaction.py``: ``margin`` is how many times the reading
    clears ``line``, and ``over`` marks a control held over its line. ``value`` is the figure the
    caller asserts on, and ``statistic`` names it, so a series over junit files can tell the
    median ratio the bounds read now from the mean ratio they read before. Each arm's CPU
    seconds per call (a mean), its least pass and its span are added, and the mean ratio as
    ``mean_ratio``."""
    above, below = (value, line) if over else (line, value)
    record_property("reading", value)
    record_property("statistic", statistic)
    record_property("mean_ratio", reading.ratio)
    record_property("line", line)
    record_property("side", "over" if over else "under")
    record_property("margin", above / below if below > 0 else float("nan"))
    record_property("unit", unit)
    record_property("top_cpu_seconds", reading.top)
    record_property("top_least_cpu_seconds", reading.top_least)
    record_property("bottom_cpu_seconds", reading.bottom)
    record_property("bottom_least_cpu_seconds", reading.bottom_least)
    record_property("top_span", reading.top_span)
    record_property("bottom_span", reading.bottom_span)


#: The passes the quadratic controls take: a median of three still sheds a burst on one pass,
#: and one call of their large input is about a second of CPU, so five passes cost twice as much
#: for a line their subject clears about twice over either way.
_CONTROL_PASSES = 3

#: The passes the window test's absolute CPU ceiling takes its least of, as on ``main`` before the
#: median: more passes give a run the tick read low more chances, so the ceiling would loosen.
_CEILING_PASSES = 3

#: The step of :func:`_with_a_quadratic_pass`'s prefixes, in characters.
_QUADRATIC_STEP = 384


def _with_a_quadratic_pass(text: str) -> None:
    """THE CONTROLS' SUBJECT: :func:`redact`, then a DELIBERATELY QUADRATIC PASS, a :func:`_walk`
    over every prefix of ``text`` that ends on a :data:`_QUADRATIC_STEP` boundary, the shape of a
    pass that rescans from the start at each match.

    The quadratic pass is the test's own walk, so its cost does not move with the redactor's. On
    the yardstick's text it does about 85 walks' worth of work on 64 KiB and about 1.35 on 8 KiB:
    over 2 times :data:`_WINDOW_BUDGET`, and with :func:`redact` added, a growth of about 50x."""
    redact(text)
    for end in range(_QUADRATIC_STEP, len(text) + 1, _QUADRATIC_STEP):
        _walk(text[:end])


#: ``record_property`` warns that a ``<properties>`` element inside a ``<testcase>`` is outside the
#: xunit2 schema, the default family; pytest writes it there all the same.
_RECORD_PROPERTY_WARNING = "ignore:record_property is incompatible:pytest.PytestWarning"


@pytest.mark.filterwarnings(_RECORD_PROPERTY_WARNING)
@pytest.mark.parametrize("shape", list(_HOSTILE.values()), ids=list(_HOSTILE))
def test_each_pass_grows_linearly_in_its_input(
    shape: tuple[str, str], record_property: Callable[[str, object], None]
) -> None:
    """8x the input must cost well under 64x the time. A quadratic pass shows ~64x; a linear one ~8x.

    A ratio between two sizes cancels a runner's speed, and :func:`_cpu_ratio` says how its clock
    and its lockstep passes meet a runner's load.

    **Measured beside the old form, in the same processes, on one shared 32-CPU Windows
    workstation while it was busy (BACKLOG #4899).** The old form, best of three of each size in
    turn on the wall clock, read over 24 on 22 of 178 readings, up to 102x. The mean ratio of three
    lockstep passes read at most 13.1 there, and at most 14.8 over 256 readings in a draft whose
    runs were not sized. Those are readings of the mean, not of the median ratio asserted now.
    The reading goes into this test's junit properties on every run, pass or fail, with the
    statistic it is, so a hosted leg records what it read.

    **It asserts each arm's median pass, not the mean, because a burst lifted the mean.**
    windows-2025, CI run 47175028020, read ``[json-unterminated-keys]`` at 26.2x on the mean of
    three passes, one call a pass: top 0.375 s a call, least 0.109 s, so the other two passes
    were charged about 1.0 s between them, on one pass or both, for runs that cost about 0.11 s
    each. The top's least over the bottom's MEAN, 0.0143 s, reads 7.6x; no bottom least was
    recorded then. Thread CPU time does not shed every stall: a garbage collection over a late
    xdist worker's heap, or time a hypervisor stole, is charged to whichever run it lands in. The
    median of :data:`_PASSES` passes does not move for a burst on up to two passes of either arm,
    or of both, as :func:`test_bursts_on_two_passes_of_each_arm_do_not_move_the_growth_bound` pins;
    a regression costs more on every pass, so the median reads it. An earlier form read each arm's
    least pass, which sheds bursts too but picks the run the clock's tick read lowest: on 0.1 s runs
    it read 4.6 to 12.0 on linear shapes. The runs are sized on the thread clock
    (:func:`_cpu_calls_per_run`) to :data:`_RUN_SECONDS`, whose comment gives the spread at each
    length; sized on the wall clock, load cut them to a tick, and an arm's pass read 0."""
    reading = _growth(redact, shape)
    growth = reading.median_ratio
    _record(
        record_property,
        reading,
        _MAX_GROWTH,
        over=False,
        unit="growth_8x",
        value=growth,
        statistic="median_ratio",
    )
    assert growth < _MAX_GROWTH, f"{growth:.1f}x for 8x the input on {shape!r}: {reading}"


@pytest.mark.filterwarnings(_RECORD_PROPERTY_WARNING)
def test_the_growth_check_fails_a_quadratic_pass(
    record_property: Callable[[str, object], None],
) -> None:
    """Control: the growth check above must fail :func:`_with_a_quadratic_pass`, or its passes
    prove nothing. It asserts the negation of that test's pass condition, on the same instrument
    and statistic, except that a NaN reading, where an arm read 0, fails both. It takes
    :data:`_CONTROL_PASSES` passes rather than :data:`_PASSES`, as that constant says why.
    In the runs the growth test's docstring describes it read 48x to 65x on the mean, and 50x to
    71x under the unsized draft."""
    reading = _growth(_with_a_quadratic_pass, _YARDSTICK_SHAPE, min_passes=_CONTROL_PASSES)
    growth = reading.median_ratio
    _record(
        record_property,
        reading,
        _MAX_GROWTH,
        over=True,
        unit="growth_8x",
        value=growth,
        statistic="median_ratio",
    )
    assert growth >= _MAX_GROWTH, f"a quadratic pass grew only {growth:.1f}x for 8x the input"


def _scripted_growth(top_runs: list[float], bottom_runs: list[float]) -> _Reading:
    """A :func:`_cpu_ratio` reading over :data:`_PASSES` passes on a stand-in clock, the
    growth arm's spans of 1 and 8, each arm charged the given seconds a run, pass by pass."""
    now = 0.0

    def arm(runs: list[float], span: int) -> Callable[[], None]:
        calls = iter(cost / span for cost in runs for _ in range(span))

        def work() -> None:
            nonlocal now
            now += next(calls)

        return work

    return _cpu_ratio(
        arm(top_runs, 1),
        arm(bottom_runs, 8),
        top_span=1,
        bottom_span=8,
        min_passes=_PASSES,
        clock=lambda: now,
    )


def test_bursts_on_two_passes_of_each_arm_do_not_move_the_growth_bound() -> None:
    """The growth test's statistic sheds bursts on up to two of :data:`_PASSES` passes of each arm,
    on a stand-in clock, so exactly. The arms cost 0.1 s a run, 8x per call, the linear growth. A
    2 s burst on two top passes is the stall behind the 26.2x reading the growth test's docstring
    cites: the MEAN ratio reads it over the line, so the mean form fails here, and the median ratio
    reads 8. The same bursts on two bottom passes pull the mean ratio under a third of 8, so a bound
    that read the bottom's mean would pass a quadratic pass; the median still reads 8, which pins
    ``bottom_median`` to the bottom's median. Bursts on two passes of both arms read 8 too."""
    assert _PASSES >= 5, "two bursts need five passes for the median to shed them"
    quiet = [0.1] * _PASSES
    bursty = [2.1, 0.1, 2.1] + [0.1] * (_PASSES - 3)

    top_burst = _scripted_growth(bursty, quiet)
    assert top_burst.ratio >= _MAX_GROWTH, top_burst
    assert top_burst.median_ratio == pytest.approx(8), top_burst

    bottom_burst = _scripted_growth(quiet, bursty)
    assert bottom_burst.ratio < 8 / 3, bottom_burst
    assert bottom_burst.median_ratio == pytest.approx(8), bottom_burst

    both = _scripted_growth(bursty, bursty[::-1])
    assert both.median_ratio == pytest.approx(8), both


def test_a_zero_median_or_least_fails_both_bounds() -> None:
    """A run shorter than a clock tick can read 0. ``median_ratio`` and ``least_ratio`` are then
    NaN, which fails a bound's ``<`` and its control's ``>=`` alike, rather than reading 0 or
    infinite and passing one of them."""
    for top, bottom in ((0.0, 0.0125), (0.1, 0.0)):
        reading = _Reading(
            ratio=8.0,
            top=0.1,
            top_least=top,
            top_median=top,
            bottom=0.0125,
            bottom_least=bottom,
            bottom_median=bottom,
            top_span=1,
            bottom_span=8,
            passes=_PASSES,
        )
        for growth in (reading.median_ratio, reading.least_ratio):
            assert not growth < _MAX_GROWTH and not growth >= _MAX_GROWTH, reading


def test_a_burst_while_sizing_does_not_shorten_the_runs() -> None:
    """On a stand-in clock, a call costs 10 ms, and its second call also carries a 0.5 s burst, as
    a garbage collection or stolen time would: the first call after a one-call warm-up, which is
    where the single-stretch sizer this replaced counted it. The run is :data:`_RUN_SECONDS`, so it
    should hold 20 calls. Sized from that one stretch, the burst made a call look 0.51 s and every
    run one call, under a tick; sized from the cheapest stretch, the count is 20."""
    now = 0.0
    costs = iter([0.01, 0.51])

    def work() -> None:
        nonlocal now
        now += next(costs, 0.01)

    calls, per_call = _cpu_calls_per_run(work, clock=lambda: now)
    assert per_call == pytest.approx(0.01), per_call
    assert calls == round(_RUN_SECONDS / 0.01), calls


def test_a_reading_refuses_a_bad_pass_count_and_stops_at_its_cap() -> None:
    """:func:`_cpu_ratio` refuses ``min_passes`` under 1, and raises after ``max_passes`` passes
    in all rather than spin: on a clock that never moves, so an arm that reads no CPU, after
    exactly four calls of the arm; and on a clock that moves a microsecond a read, so an arm that
    reads a little each pass."""
    with pytest.raises(ValueError, match="min_passes"):
        _cpu_ratio(lambda: None, lambda: None, top_span=1, bottom_span=1, min_passes=0)
    calls: list[None] = []
    with pytest.raises(RuntimeError, match="after 4 passes"):
        _cpu_ratio(
            lambda: calls.append(None),
            lambda: None,
            top_span=1,
            bottom_span=1,
            min_passes=1,
            max_passes=4,
            clock=lambda: 0.0,
        )
    assert len(calls) == 4, len(calls)
    with pytest.raises(RuntimeError, match="after 4 passes"):
        _cpu_ratio(
            lambda: None,
            lambda: None,
            top_span=1,
            bottom_span=1,
            min_passes=1,
            max_passes=4,
            clock=iter(i * 1e-6 for i in range(10**6)).__next__,
        )


@pytest.mark.filterwarnings(_RECORD_PROPERTY_WARNING)
@pytest.mark.parametrize("shape", list(_HOSTILE.values()), ids=list(_HOSTILE))
def test_a_full_window_of_hostile_structure_stays_affordable(
    shape: tuple[str, str], record_property: Callable[[str, object], None]
) -> None:
    """One window (the most any clamped caller hands the redactor) of each shape must cost less
    than :data:`_WINDOW_BUDGET` :func:`_yardstick` walks, which on the box the bound was set on is
    about 0.5 s. The walk bound stands beside the 0.5 s ceiling below and does not replace it.

    **A bound in walks, because the bound in seconds measured the runner (BACKLOG #4899).** Hosted
    runners read ``[json-deep]`` at 0.50 to 0.59 s against 0.5 s, most of them on pull requests
    that do not touch the redactor, as BACKLOG #4899 and #3349 record them, while one process on that
    workstation read 0.18 to 0.21 s. The bound moves with a slowdown that hits both arms. One that
    slows the package alone, such as coverage measured over ``messagefoundry`` or a mutation tool,
    raises the reading, as it raised the seconds the old bound read.

    **When this form was written, ``[json-deep]`` was the worst shape, at about 16 to 19 walks.**
    In the runs the growth test's docstring describes, it read at most 17.9, and a code review's
    serial run read 19.3; the old bound read over 0.5 s on 13 of 178 readings, up to 2.3 s, and on
    30 of 256, up to 2.4 s, beside the unsized draft. Read against an earlier draft of this walk
    and sampler, it was about 8 at the commit that added this test (BACKLOG #1711) and 13 to 15 at
    the commit this form was written on: about 1.7 times. Its growth for 8x the input read about 8
    at every commit measured. Most of the rise came with the widened second stage (BACKLOG #2079),
    and a smaller step with the stray-closer walk (BACKLOG #5814).

    **The walks are each arm's median pass over :data:`_PASSES`, sized on the thread clock**, as
    the growth test's docstring says why: the mean over three passes sized on the wall clock could
    be lifted by the same burst that lifted that test's mean.

    **The window must also cost less than :data:`_WINDOW_CPU_CEILING_SECONDS` of thread CPU on its
    least pass**, of its first :data:`_CEILING_PASSES`: an absolute line beside the relative one,
    so neither bound is dropped. A least that read 0 fails it (:func:`_under_the_cpu_ceiling`).
    The walks above are a ratio of medians over the same passes. The newest hosted readings of
    ``[json-deep]`` in this test when this was written are means: 0.328 s on windows-2025,
    0.173 s on ubuntu-latest and 0.219 s on windows-2022. The constant's comment gives their run,
    the growth arm's readings beside them, and what the clock's tick can hide. The junit file
    records the mean as ``top_cpu_seconds``, the least asserted as ``ceiling_least_cpu_seconds``,
    the least over every pass as ``top_least_cpu_seconds``, and the asserted least's margin under
    the ceiling as ``cpu_margin``."""
    reading = _window_cost(redact, shape)
    _record(
        record_property,
        reading,
        _WINDOW_BUDGET,
        over=False,
        unit="yardstick_walks",
        value=reading.median_ratio,
        statistic="median_ratio",
    )
    least = reading.top_least_of_first(_CEILING_PASSES)
    record_property("ceiling_least_cpu_seconds", least)
    record_property("cpu_ceiling_seconds", _WINDOW_CPU_CEILING_SECONDS)
    record_property(
        "cpu_margin", _WINDOW_CPU_CEILING_SECONDS / least if least > 0 else float("nan")
    )
    walks = reading.median_ratio
    assert walks < _WINDOW_BUDGET, f"one window of {shape!r} cost {walks:.1f} yardstick walks"
    assert _under_the_cpu_ceiling(least), (
        f"one window of {shape!r} read {least:.3f} s of thread CPU on its least pass"
    )


def _under_the_cpu_ceiling(least: float) -> bool:
    """The window test's ceiling: ``least`` is over 0 and under :data:`_WINDOW_CPU_CEILING_SECONDS`.
    A least of 0 is a run the clock did not charge, not a cheap window, so it fails."""
    return 0 < least < _WINDOW_CPU_CEILING_SECONDS


def test_the_window_cpu_ceiling_fails_a_zero_reading() -> None:
    """A least that read 0 fails the window test's ceiling rather than passing it; a least between
    0 and the line passes."""
    assert not _under_the_cpu_ceiling(0.0)
    assert _under_the_cpu_ceiling(_WINDOW_CPU_CEILING_SECONDS / 2)
    assert not _under_the_cpu_ceiling(_WINDOW_CPU_CEILING_SECONDS)


@pytest.mark.filterwarnings(_RECORD_PROPERTY_WARNING)
def test_the_window_bound_fails_a_quadratic_pass(
    record_property: Callable[[str, object], None],
) -> None:
    """Control: the window bound above must fail :func:`_with_a_quadratic_pass`, or its passes
    prove nothing. It asserts the negation of that test's walk bound, on the same instrument and
    statistic over :data:`_CONTROL_PASSES` passes, as the growth control says; the thread-CPU
    ceiling beside
    it has its own control, :func:`test_the_window_cpu_ceiling_fails_a_subject_over_it`. In the
    runs the growth test's docstring describes it read 74 to 101 walks, and 73 to 90 under the
    unsized draft.

    **What it shows, and what it does not.** Its quadratic pass is the walk itself, so it reads
    about 85 walks plus :func:`redact` on any runner: it shows the instrument and the bound reject
    that much added work. It does not show how :func:`redact`'s own passes cost against the walk
    on a given runner; the shape arms above read that, and record it in the junit file."""
    reading = _window_cost(_with_a_quadratic_pass, _YARDSTICK_SHAPE, min_passes=_CONTROL_PASSES)
    walks = reading.median_ratio
    _record(
        record_property,
        reading,
        _WINDOW_BUDGET,
        over=True,
        unit="yardstick_walks",
        value=walks,
        statistic="median_ratio",
    )
    assert walks >= _WINDOW_BUDGET, f"a quadratic pass cost only {walks:.1f} yardstick walks"


#: What :func:`_over_the_ceiling` spends per call, in thread CPU seconds. The sampler's run
#: brackets the spin's own reads of the same clock, so it charges the call at least this much.
_OVER_THE_CEILING_SECONDS = _WINDOW_CPU_CEILING_SECONDS + 0.05


def _over_the_ceiling(text: str) -> None:
    """THE CEILING CONTROL'S SUBJECT: :func:`redact`, then a spin on this thread's CPU clock until
    the call has spent :data:`_OVER_THE_CEILING_SECONDS`. Its cost is set in CPU seconds, not in
    work, so it reads over the ceiling on any runner, fast or slow, loaded or idle."""
    started = time.thread_time()
    redact(text)
    while time.thread_time() - started < _OVER_THE_CEILING_SECONDS:
        pass


@pytest.mark.filterwarnings(_RECORD_PROPERTY_WARNING)
def test_the_window_cpu_ceiling_fails_a_subject_over_it(
    record_property: Callable[[str, object], None],
) -> None:
    """Control: the thread-CPU ceiling in the window test must fail a subject that spends more than
    it, or that half of the test proves nothing. It asserts exactly the negation of that half, on
    the same reading, ``top_least`` from :func:`_window_cost`, at ``min_passes=1`` rather than
    :data:`_PASSES`, because every call of this subject is over the line. So it shows that figure
    is in absolute
    seconds and the line can be crossed; :func:`test_a_reading_keeps_its_least_pass_and_its_mean`
    shows it is the least of several passes. It does not show how :func:`redact`'s own cost sits
    against the line on a given runner; the shape arms record that as
    ``ceiling_least_cpu_seconds``."""
    reading = _window_cost(_over_the_ceiling, _YARDSTICK_SHAPE, min_passes=1)
    record_property("top_cpu_seconds", reading.top)
    record_property("top_least_cpu_seconds", reading.top_least)
    record_property("cpu_ceiling_seconds", _WINDOW_CPU_CEILING_SECONDS)
    record_property("side", "over")
    least = reading.top_least_of_first(_CEILING_PASSES)
    assert least >= _WINDOW_CPU_CEILING_SECONDS, (
        f"the subject's least pass read only {least:.3f} s of thread CPU"
    )


def _spin(seconds: float) -> None:
    """Spend ``seconds`` of this thread's CPU clock."""
    started = time.thread_time()
    while time.thread_time() - started < seconds:
        pass


def test_a_reading_keeps_its_least_pass_and_its_mean() -> None:
    """:func:`_cpu_ratio`'s ``top_least`` is the top arm's least pass, and ``top``, ``bottom`` and
    ``ratio`` stay on the mean. The top arm's first call spends 0.5 s and the others 0.05 s, so over
    three passes the mean is about 0.2 s and the least about 0.05 s. Every bottom call spends at
    least 0.1 s, so its mean is at least 0.1 s, and at about 0.1 s it sits under the top arm's mean
    of about 0.2 s. That bounds ``bottom``; with a bottom arm of one cost a pass, it cannot tell the
    mean from the least."""
    costs = iter([0.5])
    reading = _cpu_ratio(
        lambda: _spin(next(costs, 0.05)),
        lambda: _spin(0.1),
        top_span=1,
        bottom_span=1,
        min_passes=3,
    )
    assert 0 < reading.top_least < reading.top / 2, reading
    assert 0.1 <= reading.bottom < reading.top, reading
    assert reading.ratio == reading.top / reading.bottom, reading


def _ticking_clock() -> Callable[[], float]:
    """A stand-in clock that moves one second per read, so every run is charged exactly one."""
    reads = iter(range(1_000_000))
    return lambda: float(next(reads))


def test_the_lockstep_sampler_runs_every_arm_in_every_pass() -> None:
    """:func:`tests._cpu_clock.lockstep_thread_cpu`, which the cost arms above read, on a stand-in
    clock: every pass runs every arm, a spanned arm its span of calls in a row, in both orders
    across passes; exactly ``min_passes`` passes run once each arm is over its floor; and a call's
    charge is its run's over the span."""
    calls: list[str] = []

    def arm(name: str) -> Callable[[], None]:
        return lambda: calls.append(name)

    per_call = lockstep_thread_cpu(
        {"one": arm("one"), "three": arm("three")},
        spans={"three": 3},
        floor=0.5,
        min_passes=70,
        clock=_ticking_clock(),
    )
    assert len(calls) == 70 * 4, len(calls)
    passes = {tuple(calls[i : i + 4]) for i in range(0, len(calls), 4)}
    one_first, three_first = ("one", "three", "three", "three"), ("three", "three", "three", "one")
    # One order in all 70 drawn passes would be one chance in 2**69.
    assert passes == {one_first, three_first}, passes
    assert per_call == {"one": 1.0, "three": 1.0 / 3}, per_call


def test_the_lockstep_sampler_samples_to_its_floor_past_min_passes() -> None:
    """The floor, not ``min_passes``, ends the sampling when it is the later of the two: at one
    second a run, a floor of 4.5 takes five passes."""
    calls: list[str] = []
    lockstep_thread_cpu(
        {"arm": lambda: calls.append("arm")}, floor=4.5, min_passes=1, clock=_ticking_clock()
    )
    assert len(calls) == 5, len(calls)


def test_the_lockstep_sampler_hands_back_its_least_pass() -> None:
    """``least`` is each arm's cheapest run over its own span, not the mean, and asking for it
    leaves the means as they were. ``two`` runs two calls a pass and is charged 8, 2 and 5 seconds
    a run; ``one`` runs one and is charged 9, 12 and 6."""

    def sample(least: dict[str, float] | None) -> dict[str, float]:
        now = 0.0

        def arm(*costs: float) -> Callable[[], None]:
            left = iter(costs)

            def work() -> None:
                nonlocal now
                now += next(left)

            return work

        return lockstep_thread_cpu(
            {"two": arm(4, 4, 1, 1, 2, 3), "one": arm(9, 12, 6)},
            spans={"two": 2},
            min_passes=3,
            clock=lambda: now,
            least=least,
        )

    least: dict[str, float] = {}
    assert sample(least) == sample(None) == {"two": 2.5, "one": 9.0}
    assert least == {"two": 1.0, "one": 6.0}


def test_the_lockstep_sampler_refuses_rather_than_spin() -> None:
    """An arm that never moves the clock ends the sampling with an error naming it after exactly
    ``max_passes`` passes, not a hang; a span under one, or one naming no arm, is refused before
    any call."""
    calls: list[str] = []
    with pytest.raises(RuntimeError, match=r"\['idle'\] still under .* after 3 passes"):
        lockstep_thread_cpu(
            {"idle": lambda: calls.append("idle")}, floor=10.0, max_passes=3, clock=lambda: 0.0
        )
    assert len(calls) == 3, len(calls)
    with pytest.raises(ValueError, match="span must be at least 1"):
        lockstep_thread_cpu({"none": lambda: None}, spans={"none": 0})
    with pytest.raises(ValueError, match="name no arm"):
        lockstep_thread_cpu({"bottom": lambda: None}, spans={"bottm": 16})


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
    """The structured passes' output, or ``None`` where they raise on a mismatched JSON closer in
    ``text``. Where that raise happens inside :func:`redact`, it returns the placeholder for the
    whole text, followed by any trailing bound note (BACKLOG #5814). ``None`` here does not say
    :func:`redact` blanks ``text``: inside it these passes read the flat passes' output, which may
    hold no such closer. Nor does a string here say it keeps ``text``: its stray-closer walk
    (``redaction._stray_json_closer``) blanks some text these passes do not raise on."""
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
