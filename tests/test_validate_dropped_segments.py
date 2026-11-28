# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Strict validation refuses a line hl7apy drops while grouping (BACKLOG #5920).

hl7apy's grouping parse silently skips a line it cannot place in the message structure, and
validates only the tree it built, so ``validate()`` once returned ``ok`` for a message carrying an
unknown segment, a known segment with no place in the structure, or a line that is not a segment
at all. The tolerant parser keeps and forwards every such line. The ruling: any dropped line is a
refusal, except a Z-segment, which is tolerated as a site extension and listed in
``ValidationResult.unvalidated_segments``. Every message names at most a three-character segment
ID and a 1-based line number, never the line's text.
"""

from __future__ import annotations

import importlib
from pathlib import Path

import pytest

from messagefoundry.parsing import validate
from messagefoundry.parsing.peek import normalize
from messagefoundry.parsing.validate import _dropped_lines, _split_lines, _tolerant_parse
from messagefoundry_toolkit.generators import (
    _core,
    all_types,  # noqa: F401  (registers every built-in type)
)

# By module path: the package re-exports the function under the module's own name.
validate_module = importlib.import_module("messagefoundry.parsing.validate")

_MSH = "MSH|^~\\&|A|B|C|D|20260101||ADT^A01|N1|P|2.5.1"
_EVN = "EVN|A01|20260101"
_PID = "PID|1||100001^^^HOSP^MR||DOE^JANE||19700101|F"
_PV1 = "PV1|1|I"


def _adt(*segments: str) -> str:
    return "\r".join(segments)


def test_the_baseline_message_is_conformant_and_lists_nothing() -> None:
    result = validate(_adt(_MSH, _EVN, _PID, _PV1))
    assert result.ok, result.errors
    assert result.unvalidated_segments == ()


@pytest.mark.parametrize(
    ("extra", "error"),
    [
        pytest.param("FOO|1", "unknown segment at line 3", id="unknown-segment"),
        pytest.param(
            "ORC|NW|ORD1",
            "segment ORC at line 3 has no place in this message's structure",
            id="misplaced-known-segment",
        ),
        pytest.param(
            "PRT|1",
            "unknown segment at line 3",
            id="segment-of-a-later-version-prints-no-id",
        ),
        pytest.param("ZOE", "unknown segment at line 3", id="bare-z-id-without-separator"),
        pytest.param(
            "BHS", "segment BHS at line 3 has no place in this message's structure", id="bare-bhs"
        ),
        pytest.param("hello world", "unrecognised line 3", id="non-hl7-text"),
        pytest.param("zxx|1", "unrecognised line 3", id="lowercase-z-is-not-a-z-segment"),
        pytest.param("ZXXX|1", "unrecognised line 3", id="four-character-id"),
        pytest.param("FO|1", "unrecognised line 3", id="two-character-id"),
        pytest.param("   ", "unrecognised line 3", id="whitespace-only-line"),
    ],
)
def test_a_dropped_line_is_refused(extra: str, error: str) -> None:
    result = validate(_adt(_MSH, _EVN, extra, _PID, _PV1))
    assert not result.ok
    assert result.errors == [error]


@pytest.mark.parametrize("z", ["ZXX|1", "Z01|1|2", "ZPI|"])
def test_a_z_segment_is_tolerated_and_listed(z: str) -> None:
    result = validate(_adt(_MSH, _EVN, z, _PID, _PV1))
    assert result.ok, result.errors
    assert result.unvalidated_segments == ((z[:3], 3),)


_ADT_INSURANCE = (
    "MSH|^~\\&|A|B|C|D|20260101||ADT^A01|N1|P|2.5.1\rEVN|A01|20260101\r" + _PID + "\r" + _PV1
)
_ORU = "MSH|^~\\&|A|B|C|D|20260101||ORU^R01^ORU_R01|N1|P|2.5.1\r" + _PID


@pytest.mark.parametrize(
    "message",
    [
        pytest.param(
            _ADT_INSURANCE + "\rIN1|1|PLAN^Plan|INS1\rZIN|1\rIN2|1", id="inside-adt-insurance"
        ),
        pytest.param(
            _ORU + "\rZPI|1\rOBR|1|X||PANEL^Panel\rOBX|1|ST|A||v||||||F", id="after-oru-pid"
        ),
        pytest.param(
            _ORU + "\rOBR|1|X||PANEL^Panel\rOBX|1|ST|A||v||||||F\rZOB|1\rOBX|2|ST|B||v||||||F",
            id="between-obxs",
        ),
    ],
)
def test_a_z_segment_inside_a_group_does_not_break_the_grouping(message: str) -> None:
    result = validate(message)
    assert result.ok, result.errors
    assert len(result.unvalidated_segments) == 1


def test_a_message_type_hl7apy_has_no_structure_for_is_refused() -> None:
    """hl7apy builds an empty tree for ZZZ^Z01 and its validator passes it: nothing was checked."""
    result = validate("MSH|^~\\&|A|B|C|D|20260101||ZZZ^Z01|N1|P|2.5.1\r" + _EVN)
    assert not result.ok
    assert result.errors == [
        "no segment could be validated: hl7apy has no structure for this message type"
    ]


_MFN_M01 = (
    "MSH|^~\\&|A|B|C|D|20260101||MFN^M01^MFN_M01|N1|P|2.5.1\r"
    "MFI|LOC^Location||UPD|||NE\rMFE|MAD|1||LOC1^Loc|CE"
)
_QVR_Q17 = "MSH|^~\\&|A|B|C|D|20260101||QVR^Q17^QVR_Q17|N1|P|2.5.1\rQPD|Q17^Query|T1"


@pytest.mark.parametrize(
    ("message", "listed"),
    [
        pytest.param(_MFN_M01 + "\rLOC|LOC1^Loc||C", (("LOC", 4),), id="mfn-m01-with-loc"),
        pytest.param(_QVR_Q17 + "\rPID|1\rRCP|I", (("PID", 3),), id="qvr-q17-with-pid"),
        # The ruling exempts per structure, not per slot, so the slot's cardinality is not held.
        pytest.param(
            _MFN_M01 + "\rLOC|LOC1^Loc||C\rLOC|LOC2^Loc||C",
            (("LOC", 4), ("LOC", 5)),
            id="past-the-slot-bound",
        ),
        # Listed in position order alongside the Z-segments.
        pytest.param(
            _MFN_M01 + "\rZLC|1\rLOC|LOC1^Loc||C",
            (("ZLC", 4), ("LOC", 5)),
            id="with-a-z-segment",
        ),
    ],
)
def test_a_defined_segment_in_an_any_hl7_segment_slot_is_not_refused_and_is_listed(
    message: str, listed: tuple[tuple[str, int], ...]
) -> None:
    """hl7apy marks the "any HL7 segment" slot ANYHL7SEGMENT and its grouping never fills it."""
    result = validate(message)
    assert result.ok, result.errors
    assert result.unvalidated_segments == listed


def test_exempted_segments_are_listed_only_when_the_comparison_runs() -> None:
    """A refusal by the comparison itself still lists them; an earlier refusal lists Z alone."""
    refused_here = validate(_MFN_M01 + "\rLOC|1\rFOO|1")
    assert refused_here.errors == ["unknown segment at line 5"]
    assert refused_here.unvalidated_segments == (("LOC", 4),)
    refused_earlier = validate(_MFN_M01 + "\rLOC|1\rZLC|1", expected_version="2.4")
    assert not refused_earlier.ok
    assert refused_earlier.unvalidated_segments == (("ZLC", 5),)


def test_a_bare_defined_id_in_an_any_segment_message_is_refused() -> None:
    """A lone ``ORC`` line, with no field separator, is refused as it is in any other message."""
    result = validate(_MFN_M01 + "\rORC")
    assert not result.ok
    assert result.errors == ["segment ORC at line 4 has no place in this message's structure"]


@pytest.mark.parametrize(
    "extra",
    ["DSC|CONT1|F", "MSA|AA|1", "ERR|1", "QAK|Q1|OK", "MFA|MAD|1|20260101|S^OK"],
    ids=lambda line: line[:3],
)
def test_a_continuation_or_acknowledgment_segment_gets_no_exemption(extra: str) -> None:
    """The slot carries master-file or query data; a continuation pointer or an acknowledgment
    segment dropped from such a message is refused (BACKLOG #5920 step 2)."""
    result = validate(_MFN_M01 + "\r" + extra)
    assert not result.ok
    assert result.errors == [
        f"segment {extra[:3]} at line 4 has no place in this message's structure"
    ]
    assert result.unvalidated_segments == ()


def test_the_envelope_run_that_ends_a_message_keeps_the_exemption() -> None:
    """Some intake paths hand a message over with its batch's trailers or the next batch's header
    still on it (``_ENVELOPE`` names at least three), so that run is not refused."""
    result = validate(_MFN_M01 + "\rBTS|2\rBHS|^~\\&\rFTS|1\rFHS|^~\\&")
    assert result.ok, result.errors
    assert result.unvalidated_segments == (("BTS", 4), ("BHS", 5), ("FTS", 6), ("FHS", 7))


@pytest.mark.parametrize(
    ("tail", "first"), [("^Z", "unrecognised line 5"), ("ORC", "segment ORC at line 5")]
)
def test_a_line_refused_on_its_own_does_not_move_a_trailer_ahead_of_it(
    tail: str, first: str
) -> None:
    """Review round-016ec5b937: a junk or bare line after a correct trailer stays the first refusal
    named, as on origin/main. NEGATIVE CONTROL: on b15c4544f0 errors[0] named the BTS at line 4."""
    result = validate(_MFN_M01 + "\rBTS|1\r" + tail)
    assert not result.ok
    assert result.errors[0].startswith(first), result.errors
    assert not any("BTS" in error for error in result.errors)


@pytest.mark.parametrize("extra", ["BHS|^~\\&", "BTS|2", "FHS|^~\\&", "FTS|1"], ids=lambda s: s[:3])
@pytest.mark.parametrize("after", ["MFE|MAD|2||LOC2^Loc|CE", "ZLC|1"], ids=["MFE", "Z"])
def test_an_envelope_line_inside_a_message_gets_no_exemption(extra: str, after: str) -> None:
    """A batch or file header or trailer with a message line after it frames nothing, and the slot
    carries master-file or query data, so it is refused (BACKLOG #5920 step 2, its envelope half).
    NEGATIVE CONTROL: on origin/main 33870a40944 each passed, listed in unvalidated_segments."""
    result = validate(_MFN_M01 + "\r" + extra + "\r" + after)
    assert not result.ok
    assert f"segment {extra[:3]} at line 4 has no place in this message's structure" in (
        result.errors
    )


@pytest.mark.parametrize(
    "msh_9",
    [
        "MFN^M02^MFN_M01",
        "MFN^M05^MFN_M01",
        "MFN^^MFN_M01",
        "MFN^ ^MFN_M01",
        "MFN^m02^MFN_M01",
        "MFN^M02 ^MFN_M01",
        "MFN^XY1^MFN_M01",
        "MFN^z44^MFN_M01",
    ],
)
def test_a_same_code_borrow_for_an_event_with_its_own_structure_gets_no_exemption(
    msh_9: str,
) -> None:
    """MSH-9.2 is compared (BACKLOG #5920 step 1): MFN_M02 and MFN_M05 are structures of their
    own, so borrowing MFN_M01's slot for either is refused, as is a borrow whose non-Z event is
    not in HL7 table 0003 (empty, blank, lower-case, padded or made up), which fails closed."""
    borrowed = _MFN_M01.replace("MFN^M01^MFN_M01", msh_9)
    result = validate(borrowed + "\rORC|NW|ORD1\r" + _PV1)
    assert not result.ok
    assert result.errors == [
        "segment ORC at line 4 has no place in this message's structure (and 1 more)"
    ]
    assert result.unvalidated_segments == ()


@pytest.mark.parametrize(
    "msh_9",
    [
        "MFN^M01^MFN_M01",
        "MFN^m01^MFN_M01",
        "MFN^M01 ^MFN_M01",
        "MFN^M01",
        "MFN^M01 ",
        "MFN^m01",
        "MFN^ZZZ^MFN_M01",
        "MFN^Z44 ^MFN_M01",
        "MFN^M14^MFN_M01",
    ],
)
def test_the_own_structure_or_one_for_an_event_without_one_keeps_the_exemption(
    msh_9: str,
) -> None:
    """Control for the test above: a message with no MSH-9.3 borrows nothing and keeps it,
    padded or lower-case, as it did before this check; so does the structure MSH-9.1 and MSH-9.2
    name, padded or lower-case in MSH-9.2, a site-defined Z event (the Z test strips trailing
    spaces, so a trailing pad keeps it), and a same-code borrow for a table 0003 event of the
    borrowed structure's letter with no ``MFN_<event>`` structure in hl7apy. The last is a known
    limit: the standard gives M14 the MFN_Znn structure."""
    message = _MFN_M01.replace("MFN^M01^MFN_M01", msh_9)
    result = validate(message + "\rORC|NW|ORD1\r" + _PV1)
    assert result.ok, result.errors
    assert result.unvalidated_segments == (("ORC", 4), ("PV1", 5))


@pytest.mark.parametrize(
    "msh_9",
    [
        "MFN^Zebra^MFN_M01",
        "MFN^Z4^MFN_M01",
        "MFN^Varies^MFN_M01",
        "MFN^A01^MFN_M01",
        "MFN^Q11^MFN_M01",
        "MFN^Z44\x1f^MFN_M01",
        "MFN^Zab^MFN_M01",
        "MFN^Z44\u3000^MFN_M01",
    ],
)
def test_a_same_code_borrow_that_is_no_site_event_or_names_another_family_gets_none(
    msh_9: str,
) -> None:
    """BACKLOG #5920 step 1, the remainder: a Z test now takes only a site-defined event code,
    "Z" and two letters or digits, so ``Zebra`` and ``Z4`` fail it; table 0003's ``Varies`` is a
    placeholder, not an event code; an event of another letter than the borrowed structure's own
    (A01, Q11) is another message's. Only trailing spaces are stripped for the Z test, so a value
    with a control or ideographic character after its code is no Znn code. NEGATIVE CONTROL: on
    origin/main 6901bebc07f each kept the exemption, with ORC and PV1 listed in
    unvalidated_segments."""
    borrowed = _MFN_M01.replace("MFN^M01^MFN_M01", msh_9)
    result = validate(borrowed + "\rORC|NW|ORD1\r" + _PV1)
    assert not result.ok
    assert result.errors == [
        "segment ORC at line 4 has no place in this message's structure (and 1 more)"
    ]
    assert result.unvalidated_segments == ()


@pytest.mark.parametrize(
    ("msh_9", "version", "body", "listed"),
    [
        ("MFN^M01\t^MFN_M01", "2.5.1", _MFN_M01.split("\r", 1)[1] + "\rORC|NW|1", ("ORC", 4)),
        ("MFN^M01\x1f^MFN_M01", "2.5.1", _MFN_M01.split("\r", 1)[1] + "\rORC|NW|1", ("ORC", 4)),
        ("MFN^Z82^MFN_M01", "2.5.1", _MFN_M01.split("\r", 1)[1] + "\rORC|NW|1", ("ORC", 4)),
        ("MFN^Z73^MFN_M01", "2.5.1", _MFN_M01.split("\r", 1)[1] + "\rORC|NW|1", ("ORC", 4)),
        ("QBP^Z74^QBP_Q15", "2.5", "QPD|Z74^Query|Q1\rPID|1||1^^^A||DOE^J\rRCP|I", ("PID", 3)),
        (
            "PGL^Z74^PGL_PC6",
            "2.7",
            "PID|1||1^^^A^MR||DOE^J\rGOL|AD|20260101|G1^Goal|1\rLOC|L1^Loc||C",
            ("LOC", 4),
        ),
    ],
)
def test_a_borrow_main_accepted_keeps_the_exemption(
    msh_9: str, version: str, body: str, listed: tuple[str, int]
) -> None:
    """Manager decisions on b20019, each a refusal at a7fab79 of a message origin/main accepted:
    the own event is stripped of any whitespace, as hl7apy does with no MSH-9.3 (decision 1); a
    Z event a structure under another code is named for (RSP_Z82, QBP_Z73, RTB_Z74) is still a
    site-defined Z event (decision 2); and so is one the version's table 0003 lists, Z74 in 2.7
    (decision 4). NEGATIVE CONTROL: at a7fab79 each was refused."""
    head = "MSH|^~\\&|A|B|C|D|20260101||" + msh_9 + "|N1|P|" + version + "\r"
    result = validate(head + body)
    assert result.ok, result.errors
    assert result.unvalidated_segments == (listed,)


def test_a_master_file_response_borrowing_a_sibling_event_keeps_the_exemption() -> None:
    """Review round-54bec12e16: MFN, MFK, MFQ and MFR share the M events, so a staff master-file
    response under MFR_M01 for M02 keeps the "any HL7 segment" exemption: hl7apy has no MFR_M02,
    and M02 is of MFR_M01's own family by the letter test."""
    message = (
        "MSH|^~\\&|A|B|C|D|20260101||MFR^M02^MFR_M01|N1|P|2.5\r"
        "MSA|AA|Q1\rQRD|20260101|R|I|Q1|||1^RD|STF|MFI|DEPT\r"
        "MFI|STF||UPD|||NE\rMFE|MAD|1||S1^Staff|CE\rSTF|S1|S1^^^A\rPRA|S1"
    )
    result = validate(message)
    assert result.ok, result.errors
    assert result.unvalidated_segments == (("STF", 6), ("PRA", 7))


def test_the_structure_lookup_keeps_no_sender_text() -> None:
    """The MSH-9.2 lookup is cached by version alone, so distinct events add no cache entry."""
    validate_module._structures_and_events.cache_clear()
    for n in range(30):
        validate(_MFN_M01.replace("MFN^M01^MFN_M01", f"MFN^Q{n:02d}^MFN_M01") + "\rORC|NW|1")
    assert validate_module._structures_and_events.cache_info().currsize == 1


@pytest.mark.parametrize(
    ("msh_9", "version", "body", "line"),
    [
        ("QBP^Z44^QBP_Q15", "2.5", "QPD|Z44^Query|Q1\rPID|1||1^^^A||DOE^J\rRCP|I", 3),
        ("QBP^Z44^QBP_Q11", "2.8", "QPD|Z44^Query|Q1\rPID|1||1^^^A||DOE^J\rRCP|I", 3),
        (
            "RSP^Z44^RSP_K11",
            "2.8",
            "MSA|AA|1\rQAK|Q1|OK\rQPD|Z44^Query|Q1\rPID|1||1^^^A||DOE^J",
            5,
        ),
    ],
)
def test_a_site_defined_z_event_borrowing_a_structure_keeps_the_exemption(
    msh_9: str, version: str, body: str, line: int
) -> None:
    """A Z event borrows a structure by design and table 0003 lists none, so the PID in the
    "any HL7 segment" slot is passed and listed, as it was before MSH-9.2 was compared."""
    head = "MSH|^~\\&|A|B|C|D|20260101||" + msh_9 + "|N1|P|" + version + "\r"
    result = validate(head + body)
    assert result.ok, result.errors
    assert result.unvalidated_segments == (("PID", line),)


def test_a_z_event_with_a_structure_of_its_own_gets_no_exemption() -> None:
    """hl7apy's 2.5 has a QBP_Z73 structure, so borrowing QBP_Q15's slot for Z73 is refused, as
    ``MFN^M02^MFN_M01`` is: the Z test comes after the own-structure lookup."""
    head = "MSH|^~\\&|A|B|C|D|20260101||QBP^Z73^QBP_Q15|N1|P|2.5\r"
    result = validate(head + "QPD|Z73^Query|Q1\rPID|1||1^^^A||DOE^J\rRCP|I")
    assert result.errors == ["segment PID at line 3 has no place in this message's structure"]
    assert result.unvalidated_segments == ()


_PGL = "\rPID|1||1^^^A||DOE^J\rGOL|AD|20260101|G1^Goal|1\rLOC|L1^Loc||C"


@pytest.mark.parametrize("msh_9", ["PGL^PC6^PGL_PC6", "PGL^PC7^PGL_PC6"])
def test_a_structure_serving_several_events_keeps_the_exemption_for_each(msh_9: str) -> None:
    """PGL_PC6 serves PC6 to PC8, and hl7apy has no PGL_PC7, so the borrow keeps it. hl7apy's
    2.5 PGL_PC6 has the "any HL7 segment" slot; its 2.5.1 one does not (the control)."""
    head = "MSH|^~\\&|A|B|C|D|20260101||" + msh_9 + "|N1|P|"
    result = validate(head + "2.5" + _PGL)
    assert result.ok, result.errors
    assert result.unvalidated_segments == (("LOC", 4),)
    assert validate(head + "2.5.1" + _PGL).errors == [
        "segment LOC at line 4 has no place in this message's structure"
    ]


@pytest.mark.parametrize("msh_9", ["PGL^P01^PGL_PC6", "PGL^P03^PGL_PC6"])
def test_a_patient_accounting_event_under_a_care_plan_structure_gets_no_exemption(
    msh_9: str,
) -> None:
    """Review round-f872368757: P01 and P03 are patient-accounting events, not PGL_PC6's PCn
    family, so a letter match alone does not keep the exemption; a digit after it differs."""
    head = "MSH|^~\\&|A|B|C|D|20260101||" + msh_9 + "|N1|P|2.5"
    assert validate(head + _PGL).errors == [
        "segment LOC at line 4 has no place in this message's structure"
    ]


_PRR_PC5 = (
    "MSH|^~\\&|A|B|C|D|20260101||PRR^PC5^PRR_PC5|N1|P|2.5.1\rMSA|AA|1\r"
    "QRD|20260101|R|I|Q1|||1^RD|1^Who|RES^Res|DEP^Dep\r" + _PID + "\r"
    "PRB|AD|20260101|P1^Prob|1\rORC|NW|1\rOBR|1|X||PANEL^Panel"
)


def test_a_choice_alternative_slot_passes_without_its_segment() -> None:
    """In PRR_PC5 the slot is one alternative of a choice with OBR, so OBR alone passes."""
    result = validate(_PRR_PC5 + "\rNTE|1")
    assert result.ok, result.errors


def test_a_segment_in_a_nested_slot_can_break_hl7apys_grouping() -> None:
    """A defined segment where PRR_PC5's nested slot sits misplaces what follows it."""
    result = validate(_PRR_PC5 + "\rDG1|1\rNTE|1")
    assert not result.ok
    assert result.errors == ["Missing required child PRR_PC5_PATIENT.PID"]


@pytest.mark.parametrize(
    ("extra", "error"),
    [
        pytest.param("FOO|1", "unknown segment at line 4", id="undefined-id"),
        pytest.param("PRT|1", "unknown segment at line 4", id="id-of-a-later-version"),
        pytest.param("hello world", "unrecognised line 4", id="non-hl7-text"),
    ],
)
def test_an_any_segment_message_still_refuses_what_its_version_does_not_define(
    extra: str, error: str
) -> None:
    result = validate(_MFN_M01 + "\r" + extra)
    assert not result.ok
    assert result.errors == [error]


def test_a_structure_borrowed_through_msh_9_3_gets_no_exemption() -> None:
    """hl7apy groups ``ADT^A01^MFN_M01`` as MFN_M01; its slot must not admit an ADT body."""
    borrowed = _MFN_M01.replace("MFN^M01^MFN_M01", "ADT^A01^MFN_M01")
    result = validate(borrowed + "\r" + _EVN + "\r" + _PID + "\r" + _PV1)
    assert not result.ok
    assert result.errors == [
        "segment EVN at line 4 has no place in this message's structure (and 2 more)"
    ]


def test_a_version_whose_structure_has_no_slot_still_refuses() -> None:
    """hl7apy's 2.4 MFN_M01 has no any-segment slot, so LOC there is still misplaced."""
    message = _MFN_M01.replace("|2.5.1", "|2.4") + "\rLOC|LOC1^Loc||C"
    result = validate(message)
    assert not result.ok
    assert result.errors == ["segment LOC at line 4 has no place in this message's structure"]


def test_a_comparison_that_raises_is_logged_and_refused(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def boom(*_args: object) -> tuple[list[str], list[tuple[str, int]]]:
        raise RuntimeError("synthetic DOE^JANE")

    monkeypatch.setattr(validate_module, "_dropped_lines", boom)
    monkeypatch.setattr(validate_module, "_compare_failures", set())  # logged once per structure
    with caplog.at_level("WARNING", logger=validate_module.logger.name):
        result = validate(_adt(_MSH, _EVN, _PID, _PV1))
        again = validate(_adt(_MSH, _EVN, _PID, _PV1))
    assert not result.ok and not again.ok
    assert result.errors == ["could not compare the parsed tree with the message (RuntimeError)"]
    [record] = [r for r in caplog.records if "dropped-segment check" in r.getMessage()]
    assert record.levelname == "WARNING"
    # The class name only: the exception text can quote message content (CLAUDE.md section 9).
    assert record.exc_info is None
    assert "RuntimeError" in record.getMessage()
    assert "DOE" not in record.getMessage() and "synthetic" not in record.getMessage()


def test_z_segments_do_not_mask_a_refusal() -> None:
    result = validate(_adt(_MSH, "ZAA|1", _EVN, _PID, "FOO|1", _PV1, "ZBB|1", "BAR|1"))
    assert not result.ok
    assert result.errors == ["unknown segment at line 5 (and 1 more)"]
    assert result.unvalidated_segments == (("ZAA", 2), ("ZBB", 7))


def test_empty_lines_are_not_counted() -> None:
    result = validate(_adt(_MSH, "", _EVN, "", _PID, "FOO|1", _PV1))
    assert result.errors == ["unknown segment at line 4"]


@pytest.mark.parametrize("tail", ["   ", "\t", "\xa0"])
def test_trailing_whitespace_the_tolerant_parser_strips_is_not_refused(tail: str) -> None:
    result = validate(_adt(_MSH, _EVN, _PID, _PV1, tail))
    assert result.ok, result.errors


def test_a_line_hl7apy_reads_by_its_first_three_characters_is_still_compared() -> None:
    """hl7apy files ``PIDX|`` as a PID; the tolerant parser forwards it as ``PIDX``, with no PID."""
    # hl7apy skips four characters, then the separator, so PID-3 lands where hl7apy wants it.
    result = validate(_adt(_MSH, _EVN, "PIDX|a|100001^^^HOSP^MR|b|DOE^JANE", _PV1))
    assert not result.ok
    assert result.errors == ["unrecognised line 3"]


@pytest.mark.parametrize(
    "line",
    [
        "Jane Q Doe 555-12-3456",
        "FOO|Jane Q Doe 555-12-3456",
        "ORC|Jane Q Doe 555-12-3456",
        "Z1|Jane Q Doe 555-12-3456",
        "KIM|F",  # a wrapped name fragment that looks like a segment ID
        "DOE|JANE",
    ],
)
def test_the_error_never_echoes_the_dropped_line(line: str) -> None:
    """A dropped line can carry PHI, so the refusal names an ID only when HL7 defines it."""
    result = validate(_adt(_MSH, _EVN, line, _PID, _PV1))
    assert not result.ok, line
    for fragment in ("Jane", "Doe", "555", "KIM", "DOE", "JANE"):
        assert all(fragment not in error for error in result.errors), result.errors


def test_an_earlier_hl7apy_error_is_not_joined_by_a_dropped_line_error() -> None:
    """One conformance error is enough to refuse, as the module docstring says."""
    result = validate(_adt(_MSH, _EVN, "FOO|1", _PV1))
    assert not result.ok
    assert len(result.errors) == 1
    assert "Missing required child ADT_A01.PID" in result.errors[0]


def test_the_generated_valid_corpus_drops_no_line() -> None:
    """No false refusal on any shipped generator's message, two message indexes per trigger.

    Read straight from the tree comparison, so a type whose message hl7apy refuses for another
    reason (the two-block ADT structures, RDE's known mis-grouping) is checked too.
    """
    count = 0
    for code in _core.message_codes():
        for trigger in _core.triggers_for(code):
            for index in (1, 2):
                norm = normalize(_core.generate_message(code, trigger, index)).strip("\r")
                lines = _split_lines(norm)
                parsed = _tolerant_parse(lines.strict_text)
                refusals, exempted = _dropped_lines(lines, parsed)
                assert (refusals, exempted, lines.z_segments) == ([], [], []), (
                    code,
                    trigger,
                    index,
                )
                count += 1
    assert count > 50  # a positive control: the corpus was actually generated


_ROOT = Path(__file__).resolve().parents[1]


def test_the_docs_state_the_z_segment_position() -> None:
    doc = (_ROOT / "docs" / "HL7-VALIDATION.md").read_text(encoding="utf-8")
    assert "**Z-segments are tolerated, unvalidated, and listed.**" in doc
    assert "unvalidated_segments" in doc
    assert "unvalidated_segments" in (validate_module.__doc__ or "")
