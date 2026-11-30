# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Leak-check gaps left after BACKLOG #5532: an id type past the first subcomponent, and IPv6
addresses (BACKLOG #5654, and #5533 item 8's ``_is_mrn_type`` limb).

The MRN-typed check read the id type as written, decoded whole and as its first subcomponent, so
``X&MR`` and a padded ``MR\\X20\\`` passed; and no detector looked for an IPv6 address. The rest of
#5654's subject, escaped tokens, escaped IPv4, escaped SSNs and phones and an id type in the first
subcomponent, was fixed under #5532 and is pinned by ``tests/test_anon_b214_5532.py``.

Every value here is synthetic: made-up ids, and IPv6 addresses assembled from parts.
"""

from __future__ import annotations

from types import ModuleType

import pytest

import messagefoundry_toolkit.anon as engine_anon
import tee.anon as tee_anon
from messagefoundry_toolkit.anon import leak as engine_leak
from messagefoundry_toolkit.anon.rules import DEFAULT_RULES
from tee.anon import leak as tee_leak
from tests.test_anon_core import _NO_SCANNER

_HEAD = "MSH|^~\\&|A|B|C|D|20260101||ADT^A01|M1|P|2.5.1\rPID|1||1^^^H^MR||X^Y"
_LEAKS = pytest.mark.parametrize("leak", [engine_leak, tee_leak], ids=["engine", "tee"])
_SIDES = pytest.mark.parametrize("anon", [engine_anon, tee_anon], ids=["engine", "tee"])


def _zpd(value: str, head: str = _HEAD) -> str:
    return f"{head}\rZPD|1|||{value}"


# --- #5654: an MRN type in any subcomponent, padded or not -----------------------------------------


@_LEAKS
@pytest.mark.parametrize(
    "value",
    [
        "M1^^^H^X&MR",
        "M1^^^H^X&M\\X52\\",
        "M1^^^H^X&Y&MRN",
        "M1^^^H^MR\\X20\\",
        "M1^^^H^\\X20\\MRN",
        "M1^^^H^ MR ",
        "M1^^^H^MR\\H\\",
    ],
    ids=[
        "second-sub",
        "second-sub-escaped",
        "third-sub",
        "padded-hex",
        "lead-pad",
        "spaces",
        "highlighting-dropped",
    ],
)
def test_an_mrn_type_past_the_first_subcomponent_or_padded_is_a_hit(
    leak: ModuleType, value: str
) -> None:
    hits = leak.structural_phi_hits(_zpd(value), {"PID-3", "PID-5"})
    assert any("MRN" in hit and "ZPD-4" in hit for hit in hits), hits


@_LEAKS
@pytest.mark.parametrize(
    "value",
    ["70553^PET&MR^C4", "A1^Smith&mr", "A1^X\\T\\MR"],
    ids=["second-component-sub", "name-sub", "escaped-sub"],
)
def test_an_mr_subcomponent_outside_cx_5_is_no_hit(leak: ModuleType, value: str) -> None:
    """Outside components 5, 7 and 13 only a whole component or its first subcomponent counts,
    so an ``MR`` subcomponent past the first there is text."""
    assert leak.structural_phi_hits(_zpd(value), {"PID-3", "PID-5"}) == []


@_LEAKS
@pytest.mark.parametrize(
    "value",
    [
        "12345^MR",
        "MRN^12345",
        "12345^^^MR",
        "1234^DOE^JOHN^^^MR",
        "A1^^^ MR",
        "A1^^^^X^MR",
        "12345^M\\X52\\",
        "12345^MR\\X00\\",
        "M1^^^H^MR\\X7F\\",
        "M1^^^H^MR\\X9C\\",
        "M1^^^H^MR\\XAD\\",
        "12345^M\\X00\\R",
        "M1^^^H^M\\X00\\R",
        "12345^MR​",
        "12345^﻿MR",
        "12345^M\x00R",
        "12345^MR&L",
        "12345^^^MR&L",
        "12345^MRN&ISO",
    ],
    ids=[
        "second",
        "first-as-type",
        "fourth",
        "xcn-sixth",
        "fourth-padded",
        "sixth",
        "second-escaped",
        "nul-padded",
        "del-padded-cx-5",
        "c1-padded-cx-5",
        "soft-hyphen-padded-cx-5",
        "nul-inside",
        "nul-inside-cx-5",
        "zero-width-padded",
        "bom-padded",
        "raw-nul-inside",
        "second-first-sub",
        "fourth-first-sub",
        "mrn-first-sub",
    ],
)
def test_a_whole_component_mr_anywhere_is_a_hit(leak: ModuleType, value: str) -> None:
    """A component that is ``MR`` or ``MRN`` whole counts in any position, as on main, trimmed of
    whitespace and control characters."""
    hits = leak.structural_phi_hits(_zpd(value), {"PID-3", "PID-5"})
    assert any("MRN" in hit and "ZPD-4" in hit for hit in hits), hits


@_NO_SCANNER
@_SIDES
def test_anonymize_checked_passes_an_unescaped_modality(anon: ModuleType) -> None:
    text = f"{_HEAD}\rOBR|1|ORD1||70553^PET&MR^C4"
    assert anon.anonymize_checked(text, salt="b224-5654-salt-0123456789abcdef-0123456789")


@_LEAKS
def test_an_mr_type_in_a_cx_5_subcomponent_is_still_a_hit(leak: ModuleType) -> None:
    hits = leak.structural_phi_hits(_zpd("ID^^^AUTH^MR&local"), {"PID-3", "PID-5"})
    assert any("MRN" in hit and "ZPD-4" in hit for hit in hits), hits


#: A coded OBR-4 value, not a CX, whose fifth component holds an ``MR`` subcomponent.
#: ``docs/PHI.md`` and the changelog name it as refused.
_CODED_MR_IN_COMPONENT_5 = "OBR|1|ORD1||70553^MRI^C4^^PET&MR"


@_LEAKS
def test_component_5_of_any_field_is_read_as_cx_5(leak: ModuleType) -> None:
    """The check does not know a field's type, so component 5 of the coded field OBR-4 is read
    as CX.5, and an ``MR`` subcomponent there is an MRN-typed hit (BACKLOG #5654)."""
    hits = leak.structural_phi_hits(f"{_HEAD}\r{_CODED_MR_IN_COMPONENT_5}", {"PID-3", "PID-5"})
    assert hits == ["unmapped MRN-typed identifier in OBR-4"], hits


@_LEAKS
@pytest.mark.parametrize(
    "segment",
    ["OBR|1|ORD1||70553^MRI^C4^PET&MR", "OBR|1|ORD1||70553^MRI^C4^^^PET&MR"],
    ids=["component-4", "component-6"],
)
def test_the_same_mr_subcomponent_beside_component_5_is_no_hit(
    leak: ModuleType, segment: str
) -> None:
    """Only components 5, 7 and 13 are read subcomponent by subcomponent, so the neighbours of
    component 5 pass."""
    assert leak.structural_phi_hits(f"{_HEAD}\r{segment}", {"PID-3", "PID-5"}) == []


@_NO_SCANNER
@_SIDES
def test_anonymize_checked_refuses_an_mr_subcomponent_in_component_5(anon: ModuleType) -> None:
    with pytest.raises(anon.LeakError, match=r"MRN-typed identifier in OBR-4(?!\d)"):
        anon.anonymize_checked(
            f"{_HEAD}\r{_CODED_MR_IN_COMPONENT_5}",
            salt="b224-5654-salt-0123456789abcdef-0123456789",
        )


@_LEAKS
@pytest.mark.parametrize("value", ["M1^^^H^X&MRX", "M1^^^H^X&M R", "^^^H^X&MR"])
def test_a_near_miss_or_an_mrn_type_with_no_id_is_no_hit(leak: ModuleType, value: str) -> None:
    assert leak.structural_phi_hits(_zpd(value), {"PID-3", "PID-5"}) == []


_ORDINARY_MR_TEXT = pytest.mark.parametrize(
    "segment",
    [
        "OBR|1|ORD1||70553^MR BRAIN W\\T\\WO CONTRAST^C4",
        "OBX|1|TX|123^MR HEAD\\T\\NECK^L",
        "OBR|1|ORD1||70553^X^C4|||||||||Prior Mr Smith study\\.br\\see notes",
        "OBR|1|ORD1||70553^PET\\T\\MR^C4",
        "OBR|1|ORD1||70553^MR\\T\\CT BRAIN^C4",
        "ZPD|1|||A1^Mr\\S\\Smith",
    ],
    ids=[
        "obr-4-procedure",
        "obx-3-observation",
        "obr-13-note",
        "obr-4-hybrid-modality",
        "obr-4-modality-first",
        "escaped-component-separator",
    ],
)


@_LEAKS
@_ORDINARY_MR_TEXT
def test_the_word_mr_in_ordinary_escaped_text_is_no_mrn(leak: ModuleType, segment: str) -> None:
    """The MRN-typed check never splits a decoded part again, on an escaped delimiter or on
    whitespace, so the word ``MR`` or ``Mr`` in a procedure name or a note is not an id type."""
    hits = leak.structural_phi_hits(f"{_HEAD}\r{segment}", {"PID-3", "PID-5"})
    assert not any("MRN" in hit for hit in hits), hits


@_NO_SCANNER
@_SIDES
@_ORDINARY_MR_TEXT
def test_anonymize_checked_passes_ordinary_mr_text(anon: ModuleType, segment: str) -> None:
    assert anon.anonymize_checked(
        f"{_HEAD}\r{segment}", salt="b224-5654-salt-0123456789abcdef-0123456789"
    )


def test_a_message_subcomponent_read_sees_the_type() -> None:
    """The reading the detector now takes is one the engine's own parser gives."""
    from messagefoundry.parsing.message import Message

    assert Message.parse(_zpd("M1^^^H^X&MR")).field("ZPD-4.5.2") == "MR"


# --- #5654: IPv6 -----------------------------------------------------------------------------------

#: A synthetic routable address in 4000::/3, space IANA has not allocated, so it names no real
#: network. Assembled from parts so no literal sits in this file.
_GLOBAL = ":".join(["4000", "a1", "", "5"])
#: A synthetic routable IPv4 address the guard does not allow: the first address of the reserved
#: class E block, written as the low 32 bits of an IPv6 address (``f000:1``) or dotted, from parts.
_RESERVED_V4_HEX = ":".join(["f000", "1"])
_RESERVED_V4 = ".".join(["240", "0", "0", "1"])


@_NO_SCANNER
@_LEAKS
@pytest.mark.parametrize(
    "written",
    [
        _GLOBAL,
        _GLOBAL.upper(),
        f"host {_GLOBAL}.",
        f"[{_GLOBAL}]:443",
        _GLOBAL.replace(":", "\\X3A\\"),
        "::ffff:" + _RESERVED_V4_HEX,
        "Addr:::ffff:" + _RESERVED_V4_HEX,
        f"x {_GLOBAL}.443",
        f"{_GLOBAL}.Bad",
        f"{_GLOBAL[:-1]}:",
        "::" + _RESERVED_V4,
        f"IP:{_GLOBAL[:-1]}",
        f"Net:{_GLOBAL[:-1]}/32",
        "ff3e:40:" + _GLOBAL.replace("::5", "::1"),
    ],
    ids=[
        "plain",
        "upper",
        "sentence",
        "bracketed",
        "escaped-colons",
        "mapped-hex",
        "label-colon",
        "addr-dot-port",
        "dot-word",
        "list-colon",
        "compatible-routable",
        "label-colon-before-trailing-double",
        "label-colon-and-prefix-length",
        "multicast-with-unicast-prefix",
    ],
)
def test_a_routable_ipv6_address_is_a_hit(leak: ModuleType, written: str) -> None:
    report = leak.leak_report(_zpd(written), rules=DEFAULT_RULES)
    assert f"unmapped {leak.IPV6_REASON} in ZPD-4" in report.structural_hits, report.hits
    assert not any(_GLOBAL in hit for hit in report.hits)


@_NO_SCANNER
@_LEAKS
@pytest.mark.parametrize(
    "written",
    [
        "::1",
        "::",
        "fe80::1",
        "fd12:3456::1",
        "ff02::1",
        "2001:db8::1",
        "::ffff:10.0.0.1",
        "::ffff:a00:1",
        "10:30:45",
        "a:b",
        "::10.0.0.1",
        "3fff::1",
    ],
    ids=[
        "loopback",
        "unspecified",
        "link-local",
        "unique-local",
        "multicast",
        "documentation",
        "mapped-private-dotted",
        "mapped-private-hex",
        "a-time",
        "one-colon",
        "compatible-private",
        "documentation-3fff",
    ],
)
def test_an_allowed_or_non_address_is_no_ipv6_hit(leak: ModuleType, written: str) -> None:
    report = leak.leak_report(_zpd(written), rules=DEFAULT_RULES)
    assert not any(leak.IPV6_REASON in hit for hit in report.hits), report.hits


@_NO_SCANNER
@_SIDES
def test_a_surrogate_is_never_refused_as_an_ipv6_address(anon: ModuleType) -> None:
    """``_fake_like`` writes a capital for each letter of an id, so a mapped PID-3 that holds
    ``::`` can come out as a hex word joined to ``::``. The IPv6 check reads only unmapped
    fields, so no salt makes the anonymizer refuse its own output."""
    raw = f"{_HEAD.split(chr(13))[0]}\rPID|1||SYS::1234^^^H^MR||X^Y"
    for n in range(300):
        anon.anonymize_checked(raw, salt=f"b224-ipv6-salt-{n:04d}-0123456789abcdef")


@_LEAKS
def test_an_ipv6_address_in_a_mapped_field_is_not_read(leak: ModuleType) -> None:
    text = f"{_HEAD.split(chr(13))[0]}\rPID|1||{_GLOBAL}^^^H^MR||X^Y"
    assert not any(leak.IPV6_REASON in hit for hit in leak.structural_phi_hits(text, {"PID-3"}))


def _msh24(value: str) -> str:
    """A message whose header holds ``value`` in MSH-24, its sending network address, after a full
    MSH-7 timestamp with an offset."""
    header = f"MSH|^~\\&|A|B|C|D|20260101120000-0500||ADT^A01|M1|P|2.5.1{'|' * 12}{value}"
    return f"{header}\rPID|1||1^^^H^MR||X^Y"


@_NO_SCANNER
@_LEAKS
@pytest.mark.parametrize(
    "written",
    [f"NET^{_GLOBAL}^DNS", _GLOBAL, _GLOBAL.replace(":", "\\X3A\\")],
    ids=["hd", "bare", "escaped-colons"],
)
def test_a_routable_ipv6_address_in_the_header_is_a_hit(leak: ModuleType, written: str) -> None:
    """The walk skips the header, so an address in MSH-24 passed while a routable IPv4 address
    there was refused by the whole-message scan. The header's fields from MSH-3 on are read for
    an IPv6 address too (BACKLOG #5654)."""
    text = _msh24(written)
    assert text.split("\r")[0].split("|")[23] == written  # MSH-24: field 1 is the separator
    report = leak.leak_report(text, rules=DEFAULT_RULES)
    assert f"unmapped {leak.IPV6_REASON} in MSH-24" in report.structural_hits, report.hits
    assert not any(_GLOBAL in hit for hit in report.hits)


@_NO_SCANNER
@_SIDES
def test_anonymize_checked_refuses_a_routable_ipv6_address_in_the_header(anon: ModuleType) -> None:
    with pytest.raises(anon.LeakError, match="IPv6"):
        anon.anonymize_checked(
            _msh24(f"NET^{_GLOBAL}^DNS"), salt="b224-ipv6-header-0123456789abcdef"
        )


@_NO_SCANNER
@_LEAKS
@pytest.mark.parametrize(
    "written",
    ["NET^2001:db8::1^DNS", "NET^fe80::1^DNS", "NET^fd12:3456::1^DNS", "NET^host.example^DNS"],
    ids=["documentation", "link-local", "unique-local", "a-name"],
)
def test_an_allowed_address_in_the_header_is_no_ipv6_hit(leak: ModuleType, written: str) -> None:
    report = leak.leak_report(_msh24(written), rules=DEFAULT_RULES)
    assert not any(leak.IPV6_REASON in hit for hit in report.hits), report.hits


@_NO_SCANNER
@_SIDES
def test_an_ordinary_header_is_not_refused(anon: ModuleType) -> None:
    """A header's timestamp, version and ids hold no IPv6 address, so reading it refuses nothing."""
    raw = _msh24("")
    out = anon.anonymize_checked(raw, salt="b224-ipv6-header-0123456789abcdef")
    assert out.split("\r")[0] == raw.split("\r")[0]


@_LEAKS
def test_a_rule_on_a_header_field_takes_it_out_of_the_ipv6_read(leak: ModuleType) -> None:
    """A field a rule rewrites holds the rule's output, so the header read skips it as the walk
    skips every mapped field."""
    text = _msh24(f"NET^{_GLOBAL}^DNS")
    assert any(leak.IPV6_REASON in hit for hit in leak.structural_phi_hits(text, set()))
    assert not any(leak.IPV6_REASON in hit for hit in leak.structural_phi_hits(text, {"MSH-24"}))


@_NO_SCANNER
@_SIDES
def test_a_keep_on_a_header_field_leaves_it_in_the_ipv6_read(anon: ModuleType) -> None:
    """A keep rewrites nothing, so the field stays in scope, as a kept body field does."""
    rules = (*anon.DEFAULT_RULES, anon.FieldRule("MSH-24", anon.SurrogateKind.KEEP))
    with pytest.raises(anon.LeakError, match="IPv6 address in MSH-24"):
        anon.anonymize_checked(
            _msh24(f"NET^{_GLOBAL}^DNS"), salt="b224-ipv6-header-0123456789abcdef", rules=rules
        )


@_LEAKS
def test_a_header_field_is_numbered_the_header_way(leak: ModuleType) -> None:
    """Field 1 of the header is the separator, so the read starts at MSH-3, after the encoding
    characters, and names each field by its MSH number."""
    text = f"MSH|^~\\&|{_GLOBAL}|B|C|D|20260101||ADT^A01|M1|P|2.5.1\rPID|1||1^^^H^MR||X^Y"
    assert leak._header_ipv6_hits(text, set()) == [f"unmapped {leak.IPV6_REASON} in MSH-3"]


@_NO_SCANNER
@_SIDES
def test_an_address_after_the_encoding_characters_is_refused(anon: ModuleType) -> None:
    """The anonymizer and the engine's parser take four encoding characters from MSH-2, and no
    rule may rewrite it, so
    text after them reaches the output and is read for an address."""
    raw = f"MSH|^~\\&{_GLOBAL}|A|B|C|D|20260101||ADT^A01|M1|P|2.5.1\rPID|1||1^^^H^MR||X^Y"
    with pytest.raises(anon.LeakError, match="IPv6 address in MSH-2") as refused:
        anon.anonymize_checked(raw, salt="b224-ipv6-header-0123456789abcdef")
    # The refusal says to repair the header, since no rule may rewrite MSH-2.
    assert "No rule can rewrite MSH-2" in str(refused.value)


@_NO_SCANNER
@_SIDES
def test_a_truncation_character_after_the_encoding_characters_is_no_address(
    anon: ModuleType,
) -> None:
    raw = "MSH|^~\\&#|A|B|C|D|20260101||ADT^A01|M1|P|2.7\rPID|1||1^^^H^MR||X^Y"
    anon.anonymize_checked(raw, salt="b224-ipv6-header-0123456789abcdef")


_FULL = ":".join(["4000", "a1", "0", "0", "0", "0", "0", "5"])


@_LEAKS
@pytest.mark.parametrize(
    "written",
    [
        f"Device:{_FULL}",
        "Source:::ffff:" + _RESERVED_V4_HEX,
        f"1.{_GLOBAL}",
        f"{_FULL}:443",
        f"IPv6:{_FULL}:443",
        f"Connect to {_GLOBAL}.443.",
    ],
    ids=[
        "hex-label-full",
        "hex-label-mapped",
        "dotted-prefix",
        "full-colon-port",
        "label-and-port",
        "dot-port-and-sentence-dot",
    ],
)
def test_a_label_or_port_joined_to_an_address_is_dropped(leak: ModuleType, written: str) -> None:
    assert leak._has_routable_ipv6(written, lambda ip: True)


@_LEAKS
@pytest.mark.parametrize("written", ["fd00:1::5", "fe80:1::1", "fe80::1:5"])
def test_a_well_formed_allowed_address_is_not_shortened(leak: ModuleType, written: str) -> None:
    """The label and port drops run only when nothing parses, so an allowed address is never read
    as the routable one its tail would make."""
    assert not leak._has_routable_ipv6(written, lambda ip: True)


@_LEAKS
@pytest.mark.parametrize(
    "written",
    ["ff3e::8000:1", "Note::", "std::bad_alloc", "00:1A:2B:FF:FE:3C:4D:5E", "1:2:3:4:5:6:7:8:9"],
)
def test_the_refusals_phi_md_names_hold(leak: ModuleType, written: str) -> None:
    """docs/PHI.md section 9 says these refuse though they hold no routable address: every
    P-flagged multicast address, a hex word joined to ``::``, a colon-written EUI-64, and nine
    colon-separated hex groups, read as an address and a ``:port``."""
    assert leak._has_routable_ipv6(written, lambda ip: True)


@_LEAKS
def test_a_long_hex_run_is_scanned_in_linear_time(leak: ModuleType) -> None:
    """A hex-encoded payload is one long run of candidate characters. The run is matched whole,
    so the scan does not backtrack over it; the old pattern took seconds at 60 KB."""
    import time

    def seconds(repeats: int) -> float:
        payload = "0123456789ABCDEF" * repeats + "::"
        started = time.perf_counter()
        assert not leak._has_routable_ipv6(payload, lambda ip: True)
        return time.perf_counter() - started

    # Four times the input takes about four times as long when the scan is linear, sixteen when
    # it is quadratic, which took seconds at 320 KB. The bound sits between them: ``small * 10``
    # decides it, and the 0.25 s floor only covers a noisy runner's sub-millisecond timings.
    small, large = seconds(5_000), seconds(20_000)
    assert large < max(small * 10, 0.25)


# --- #5654 closing steps 3 (c), 7 (c) and 8 (d) ----------------------------------------------------

#: A full-width form of :data:`_GLOBAL`: each ASCII character moved to its fullwidth twin.
_GLOBAL_FULLWIDTH = "".join(chr(ord(c) + 0xFEE0) for c in _GLOBAL)


@_NO_SCANNER
@_LEAKS
@pytest.mark.parametrize(
    "written",
    [
        f"fe80::1.{_GLOBAL}",
        f"fe80::1.2.{_GLOBAL}",
        f"::1.{_GLOBAL}",
        f"fe80::1.{_FULL}",
        f"fd00::5.fe80::1.{_GLOBAL}",
        f"x.fe80::1.{_GLOBAL}",
        "fe80::1.2::3",
        f"x:1.2.{_GLOBAL}",
        _GLOBAL_FULLWIDTH,
        _GLOBAL.replace(":", "\uff1a"),
        "a:b.c.d::1",
        "fe80::1.bead::",
        "\uff46e80::1",
    ],
    ids=[
        "after-link-local",
        "after-link-local-and-a-group",
        "after-loopback",
        "full-after-link-local",
        "after-two-allowed",
        "label-then-allowed",
        "reserved-after-link-local",
        "one-colon-label-and-groups",
        "fullwidth",
        "fullwidth-colons",
        "dot-cut-reserved",
        "dot-cut-hex-word",
        "written-reading-of-a-folded-allowed",
    ],
)
def test_an_address_joined_by_a_dot_or_written_fullwidth_is_a_hit(
    leak: ModuleType, written: str
) -> None:
    """Closing steps 3 (c) and 7 (c): the run parsed whole to the allowed address before the dot,
    so the routable one after it was never read; and the run pattern is ASCII, so a fullwidth
    address held no run at all. The last three are docs/PHI.md section 9's examples of a piece a
    dot cuts and of a written reading that refuses though its folded reading is allowed."""
    report = leak.leak_report(_zpd(written), rules=DEFAULT_RULES)
    assert f"unmapped {leak.IPV6_REASON} in ZPD-4" in report.structural_hits, report.hits


@_NO_SCANNER
@_LEAKS
@pytest.mark.parametrize(
    "written",
    [
        "fe80::1.fd00::5",
        "fe80::1.2",
        "1.2.3::a",
        "fe80\uff1a\uff1a1",
        "::ffff:10.0.0.1",
        "::\u2460",
        _GLOBAL.replace(":", "\\XEFBC9A\\"),
        _GLOBAL.replace(":", "\\MFF1A\\"),
    ],
    ids=[
        "two-allowed",
        "version-after",
        "version-before",
        "fullwidth-allowed",
        "mapped-private",
        "circled-loopback",
        "hex-escaped-fullwidth-colon",
        "multibyte-escaped-fullwidth-colon",
    ],
)
def test_allowed_addresses_joined_by_a_dot_are_no_hit(leak: ModuleType, written: str) -> None:
    """Near-miss controls: the pieces are judged as any run is, so allowed ones stay allowed. The
    last three are docs/PHI.md section 9's passes: a circled digit that folds to loopback, and a
    fullwidth colon written as a hex or multi-byte escape, which no reading makes a colon."""
    report = leak.leak_report(_zpd(written), rules=DEFAULT_RULES)
    assert not any(leak.IPV6_REASON in hit for hit in report.hits), report.hits


@_LEAKS
def test_a_dot_joined_run_is_cut_in_linear_time(leak: ModuleType) -> None:
    """Each group of a run is visited once, so many dot-joined allowed addresses stay cheap."""
    import time

    def seconds(repeats: int) -> float:
        payload = "fe80::1." * repeats
        started = time.perf_counter()
        assert not leak._has_routable_ipv6(payload, lambda ip: True)
        return time.perf_counter() - started

    # Large enough that a quadratic cut, sixteen times slower at four times the input, exceeds
    # ``small * 10``, which is the bound that decides.
    small, large = seconds(20_000), seconds(80_000)
    assert large < max(small * 10, 0.25)


_KEPT_SALT = "b224-kept-header-0123456789abcdef"
_PHONE = "-".join(["202", "555", "0188"])
_SSN = "-".join(["123", "45", "6789"])


def _header_with(field: int, value: str) -> str:
    fields = ["MSH", "^~\\&", "A", "B", "C", "D", "20260101", "", "ADT^A01", "M1", "P", "2.5.1"]
    fields[field - 1] = value
    return "|".join(fields) + "\rPID|1||1^^^H^MR||X^Y"


@_NO_SCANNER
@_SIDES
@pytest.mark.parametrize(
    ("field", "kind", "value", "shape"),
    [
        (6, "MRN", f"F1^^^{_PHONE}", _PHONE),
        (4, "ID", f"F1^^^H&{_SSN}&L^PI", _SSN),
        (5, "SSN", f"987654321^^^SSA^SS^{_PHONE}", _PHONE),
        (6, "ID", f"F1^^^{_GLOBAL}", _GLOBAL),
    ],
    ids=["mrn-phone", "id-ssn-subcomponent", "ssn-phone", "id-ipv6"],
)
def test_a_shape_a_rule_keeps_in_a_header_field_is_refused(
    anon: ModuleType, field: int, kind: str, value: str, shape: str
) -> None:
    """Closing step 8 (d): the kept-component scan walked every line but the header, so a shape in
    a component an identifier rule keeps on a header field passed."""
    path = f"MSH-{field}"
    rules = (
        *(rule for rule in anon.DEFAULT_RULES if rule.path != path),
        anon.FieldRule(path, getattr(anon.SurrogateKind, kind)),
    )
    raw = _header_with(field, value)
    # The control: the surrogate really keeps the shape, so a pass would emit it.
    assert shape in anon.anonymize(raw, salt=_KEPT_SALT, rules=rules)
    with pytest.raises(anon.LeakError) as caught:
        anon.anonymize_checked(raw, salt=_KEPT_SALT, rules=rules)
    text = str(caught.value)
    assert f"{anon.leak.KEPT_COMPONENT} in {path}" in text
    assert shape not in text


@_NO_SCANNER
@_SIDES
def test_a_header_field_a_rule_keeps_with_no_shape_passes(anon: ModuleType) -> None:
    """The near-miss control: a kept header component with no shape in it is no hit."""
    rules = (*anon.DEFAULT_RULES, anon.FieldRule("MSH-6", anon.SurrogateKind.MRN))
    anon.anonymize_checked(_header_with(6, "F1^^^HOSP^MR"), salt=_KEPT_SALT, rules=rules)


# --- A dashed SSN or a phone in a header field no rule rewrites (item A, PR 3186 finding 1) ---


_HEADER_SHAPES = pytest.mark.parametrize(
    ("field", "value", "shape"),
    [
        (4, "123-45-6789", "SSN"),
        (4, "FAC^123\\X2D\\45\\X2D\\6789", "SSN"),
        (5, "555-555-0199", "phone"),
        (6, "(555) 555-0199", "phone"),
        (2, "^~\\&123-45-6789", "SSN"),
    ],
    ids=["msh-4-ssn", "msh-4-ssn-escaped", "msh-5-phone", "msh-6-paren-phone", "msh-2-tail-ssn"],
)


@_NO_SCANNER
@_SIDES
@_HEADER_SHAPES
def test_a_shape_in_a_header_field_no_rule_rewrites_is_refused(
    anon: ModuleType, field: int, value: str, shape: str
) -> None:
    """The walk skips the header, so a dashed SSN or a phone in ``MSH-4`` passed while the same
    value in any other unmapped field was refused (BACKLOG #5654)."""
    raw = _header_with(field, value)
    with pytest.raises(anon.LeakError, match=f"{shape}-shaped value in MSH-{field}") as caught:
        anon.anonymize_checked(raw, salt=_KEPT_SALT)
    assert value not in str(caught.value)


@_NO_SCANNER
@_SIDES
def test_a_keep_on_a_header_field_leaves_it_in_the_shape_read(anon: ModuleType) -> None:
    """A keep rewrites nothing, so a kept header field is still read for a shape, as a kept body
    field is (item B)."""
    rules = (*anon.DEFAULT_RULES, anon.FieldRule("MSH-4", anon.SurrogateKind.KEEP))
    with pytest.raises(anon.LeakError, match="SSN-shaped value in MSH-4"):
        anon.anonymize_checked(_header_with(4, "123-45-6789"), salt=_KEPT_SALT, rules=rules)


@_LEAKS
def test_a_rule_on_a_header_field_takes_it_out_of_the_shape_read(leak: ModuleType) -> None:
    """A field a rule rewrites holds the rule's output, so the header read skips it; what the
    rule keeps past component 1 is read by the kept-component scan instead."""
    text = _header_with(4, "123-45-6789")
    assert leak._header_shape_hits(text, set()) == ["unmapped SSN-shaped value in MSH-4"]
    assert leak._header_shape_hits(text, {"MSH-4"}) == []


@_NO_SCANNER
@_SIDES
def test_a_header_with_no_shape_passes(anon: ModuleType) -> None:
    """The near-miss control: a dated control id and a dashed version are no shape."""
    anon.anonymize_checked(_header_with(10, "2026-01-01-0001"), salt=_KEPT_SALT)


# --- A dashed SSN or a phone written with a dash other than ``-`` (PR 3186 finding 3) ----------


# Each value's fourth character is a dash, so a cut at it by a ``-`` field separator still leaves
# a shape whose other dash is the one under test.
_DASHED = {
    "ssn-fullwidth-hyphen": "123\uff0d45\uff0d6789",
    "phone-fullwidth-hyphen": "555\uff0d555\uff0d0199",
    "ssn-fullwidth-hyphen-highlight": "123\uff0d45\uff0d67\\H\\89",
    "ssn-hyphen": "123\u201045\u20106789",
    "ssn-non-breaking-hyphen": "123\u201145\u20116789",
    "ssn-en-dash": "123\u201345\u20136789",
    "ssn-minus-sign": "123\u221245\u22126789",
    "phone-fullwidth-digits-em-dash": "\uff15\uff15\uff15-555\u20140199",
    "ssn-modifier-minus": "123\u02d745\u02d76789",
    "ssn-hyphen-bullet": "123\u204345\u20436789",
    "ssn-swung-dash": "123\u205345\u20536789",
    "ssn-heavy-minus": "123\u279645\u27966789",
}


@_NO_SCANNER
@_SIDES
@pytest.mark.parametrize("value", list(_DASHED.values()), ids=list(_DASHED))
def test_a_shape_a_consumer_shows_dashed_is_refused(anon: ModuleType, value: str) -> None:
    """A consumer that folds compatibility characters shows a fullwidth hyphen as ``-``, and a
    reader sees any Unicode dash or the minus sign as one, so the shape detectors read each
    reading that way too (BACKLOG #5654)."""
    with pytest.raises(anon.LeakError, match="shaped value in ZPD-4"):
        anon.anonymize_checked(_zpd(value), salt=_KEPT_SALT)


@_LEAKS
@pytest.mark.parametrize("value", list(_DASHED.values()), ids=list(_DASHED))
def test_a_cut_shape_with_another_dash_is_a_hit(leak: ModuleType, value: str) -> None:
    """The cut-shape check reads a line the same way, so a shape the field separator ``-`` cuts
    is found whatever dash its other parts use."""
    text = (
        "MSH-^~\\&-A-B-C-D-20260101--ADT^A01-M1-P-2.5.1\rPID-1--1^^^H^MR--X^Y"
        f"\rZZZ-1-{value[:3]}-{value[4:]}"
    )
    hits = leak.structural_phi_hits(text, {"PID-3", "PID-5"})
    assert any("cut by the field separator" in hit for hit in hits), hits


@_LEAKS
def test_a_header_field_names_each_reason_once(leak: ModuleType) -> None:
    """Two phone patterns share one reason, so a field holding both shapes is one hit."""
    text = _header_with(4, "555-555-0199 (555) 555-0199")
    assert leak._header_shape_hits(text, set()) == ["unmapped phone-shaped value in MSH-4"]


@_NO_SCANNER
@_SIDES
@pytest.mark.parametrize(
    "sep", ["\uff0d", "\u2013", "\u2212"], ids=["fullwidth", "en-dash", "minus"]
)
def test_a_shape_a_dash_like_field_separator_cuts_is_refused(anon: ModuleType, sep: str) -> None:
    """A field separator a reader takes for a dash cuts a shape as ``-`` does, so the line is also
    read with it written ``-`` (BACKLOG #5654)."""
    lines = (
        f"MSH{sep}^~\\&{sep}A{sep}B{sep}C{sep}D{sep}20260101{sep}{sep}ADT^A01{sep}M1{sep}P{sep}2.5.1",
        f"PID{sep}1{sep}{sep}1^^^H^MR{sep}{sep}X^Y",
        f"ZPD{sep}1{sep}123{sep}45{sep}6789",
    )
    with pytest.raises(anon.LeakError, match="SSN-shaped value across ZPD"):
        anon.anonymize_checked("\r".join(lines), salt=_KEPT_SALT)


@_NO_SCANNER
@_SIDES
def test_a_shape_in_msh_2_takes_the_msh_2_advice_alone(anon: ModuleType) -> None:
    """No rule may rewrite MSH-2, so its refusal does not also advise extending the rule map."""
    with pytest.raises(anon.LeakError) as caught:
        anon.anonymize_checked(_header_with(2, "^~\\&123-45-6789"), salt=_KEPT_SALT)
    assert "No rule can rewrite MSH-2" in str(caught.value)
    assert "Extend the rule map" not in str(caught.value)
