# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5912 closing steps 6, 9, 11 and 22: the SOAP fault classifier's Body anchor steps over
a Body start tag inside markup, a code element holding only whitespace reads as one that holds no
code, the fallback reuses the first-child read's Fault close-tag search where that search
stepped over no markup, and terminated comment or processing-instruction text inside the code
does not decide the Sender or Receiver class (with the step 21 re-read gate that follows from
it). Synthetic replies only."""

from __future__ import annotations

import re
from typing import Any

import pytest

from messagefoundry.transports import soap
from messagefoundry.transports.base import NegativeAckError
from messagefoundry.transports.soap import _classify_soap, _fault_code
from tests.test_soap_fault_scan_linear import _ref_fault_code


def _outcome(failure: object) -> str:
    if failure is None:
        return "delivered"
    if isinstance(failure, NegativeAckError):
        assert failure.permanent
        return failure.code
    return "transient"


# --- step 6: the Body anchor steps over a Body start tag inside markup ----------------------------

#: Each reply puts a Body start tag inside markup ahead of a Header that holds a Fault-named
#: element or a WS-Security code, and a real Body that holds a Receiver fault. Before the fix the
#: Body start tag inside markup was the anchor, so what the Header held decided the reply.
_BODY_TAG_IN_MARKUP_BEFORE_THE_HEADER = {
    "header-client-fault": (
        "<!-- <soap:Body> --><soap:Envelope><soap:Header><x:Fault><faultcode>soap:Client"
        "</faultcode></x:Fault></soap:Header><soap:Body><soap:Fault><faultcode>soap:Server"
        "</faultcode></soap:Fault></soap:Body></soap:Envelope>",
        "soap-sender",
    ),
    "header-wssecurity-code": (
        "<soap:Envelope><soap:Header><!-- <soap:Body> --><x:Note>FailedAuthentication</x:Note>"
        "</soap:Header><soap:Body><soap:Fault><faultcode>soap:Server</faultcode></soap:Fault>"
        "</soap:Body></soap:Envelope>",
        "wssecurity",
    ),
    "cdata-body-tag": (
        "<soap:Envelope><soap:Header><![CDATA[<soap:Body>]]><x:Fault><faultcode>soap:Client"
        "</faultcode></x:Fault></soap:Header><soap:Body><soap:Fault><faultcode>soap:Server"
        "</faultcode></soap:Fault></soap:Body></soap:Envelope>",
        "soap-sender",
    ),
}


@pytest.mark.parametrize(
    ("body", "unanchored"),
    list(_BODY_TAG_IN_MARKUP_BEFORE_THE_HEADER.values()),
    ids=list(_BODY_TAG_IN_MARKUP_BEFORE_THE_HEADER),
)
def test_a_body_start_tag_inside_markup_is_not_the_anchor(
    body: str, unanchored: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The real Body's Receiver fault decides, on 200 and 500. Control: with the plain Body
    pattern patched in for the outside-markup one, the Body start tag inside markup is the anchor
    again and the Header decides, as before the fix."""
    assert _outcome(_classify_soap(200, body)) == "transient"
    assert _outcome(_classify_soap(500, body)) == "transient"
    assert _fault_code(body) == "soap:Server"
    monkeypatch.setattr(soap, "_BODY_OUTSIDE_MARKUP_RE", soap._BODY_RE)
    assert _outcome(_classify_soap(200, body)) == unanchored


def test_with_every_body_start_tag_inside_markup_the_whole_reply_is_searched() -> None:
    """A Body start tag only inside markup is no Body, so the Fault search reads the reply whole,
    as it reads one with no Body start tag, and the reply still reads as a fault."""
    body = "<!-- <soap:Body> --><soap:Fault><faultcode>soap:Client</faultcode></soap:Fault>"
    assert _outcome(_classify_soap(200, body)) == "soap-sender"


# --- step 9: a whitespace-only code element reads as one that holds no code -----------------------

#: Replies that differ only in whether the first-child code element is empty or holds only
#: whitespace. Before the fix the empty one fell back to the earlier search and the blank one did
#: not, so the two read differently.
_EMPTY_AND_BLANK = {
    "faultcode-after-a-commented-value": (
        "<soap:Body><soap:Fault><!-- <x:Value>soap:Server</x:Value> --><faultcode>{}</faultcode>"
        "</soap:Fault></soap:Body>"
    ),
    "value-after-a-commented-value": (
        "<env:Body><env:Fault><!-- <x:Value>env:Receiver</x:Value> --><env:Code><env:Value>{}"
        "</env:Value></env:Code></env:Fault></env:Body>"
    ),
}


@pytest.mark.parametrize("shape", list(_EMPTY_AND_BLANK.values()), ids=list(_EMPTY_AND_BLANK))
@pytest.mark.parametrize("blank", [" ", "\n\t ", "\r\n"])
def test_a_blank_code_element_reads_as_an_empty_one(shape: str, blank: str) -> None:
    """Control: the empty element's reading, which the fallback decides."""
    empty, spaced = shape.format(""), shape.format(blank)
    assert _outcome(_classify_soap(200, empty)) == "transient"
    assert _fault_code(spaced) == _fault_code(empty)
    assert _outcome(_classify_soap(200, spaced)) == _outcome(_classify_soap(200, empty))


# --- step 11: the fallback reuses the close-tag search where no markup was stepped over -----------


class _CountingPattern:
    """A stand-in for a compiled pattern that records each ``search`` call's range."""

    def __init__(self, pattern: re.Pattern[str]) -> None:
        self._pattern = pattern
        self.searches: list[tuple[int, int]] = []

    def search(self, string: str, pos: int = 0, endpos: int | None = None) -> Any:
        end = len(string) if endpos is None else endpos
        self.searches.append((pos, end))
        return self._pattern.search(string, pos, end)

    def match(self, string: str, pos: int = 0, endpos: int | None = None) -> Any:
        return self._pattern.match(string, pos, len(string) if endpos is None else endpos)


#: Replies whose first child yields no code, so the fallback runs; none holds markup.
_FALLBACK_NO_MARKUP = {
    "faultstring-first": (
        "<soap:Body><soap:Fault><faultstring>busy</faultstring><faultcode>soap:Server"
        "</faultcode></soap:Fault></soap:Body>" + "<x/>" * 50
    ),
    "reason-first": (
        "<env:Body><env:Fault><env:Reason><env:Text>busy</env:Text></env:Reason><env:Code>"
        "<env:Value>env:Receiver</env:Value></env:Code></env:Fault></env:Body>"
    ),
    "no-close-tag": "<Fault><faultstring>busy</faultstring><faultcode>Server</faultcode>",
}


@pytest.mark.parametrize("body", list(_FALLBACK_NO_MARKUP.values()), ids=list(_FALLBACK_NO_MARKUP))
def test_the_fallback_does_not_rescan_for_the_fault_close_tag(
    body: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Where the first-child read's close-tag search stepped over no markup, its Fault close tag
    is the fallback's, so no plain ``_FAULT_END_RE`` scan runs past the Fault start tag. Control:
    the code read is a Receiver one, which only the fallback finds in these shapes."""
    expected = _fault_code(body)
    assert soap._RECEIVER_RE.search(expected), "the shape must reach the fallback's code"
    counting = _CountingPattern(soap._FAULT_END_RE)
    monkeypatch.setattr(soap, "_FAULT_END_RE", counting)
    assert _fault_code(body) == expected
    fault = soap._FAULT_RE.search(body)
    assert fault is not None
    gt = body.index(">", fault.end() - 1)
    # At most the bounded search of the Fault start tag's own text, never one past its end.
    assert all(end <= gt + 1 for _, end in counting.searches), counting.searches


def test_the_fallback_still_ends_at_a_close_tag_inside_markup() -> None:
    """Where the close-tag search stepped over markup, the fallback's range still ends at the first
    plain Fault close tag, as before #5912 (the shape the changelog names)."""
    body = (
        "<soap:Fault><faultstring>busy</faultstring><!-- </soap:Fault> -->"
        "<faultcode>soap:Server</faultcode>"
    )
    assert _fault_code(body) == ""
    assert _outcome(_classify_soap(200, body)) == "soap-fault"


def test_a_close_tag_inside_the_fault_start_tag_still_ends_the_fallback_range() -> None:
    """The earlier search's range starts where the Fault's name ends, so a Fault close tag inside
    the start tag's own text ends it, as before."""
    body = "<Fault </Fault><faultstring>x</faultstring><faultcode>soap:Server</faultcode>"
    assert _fault_code(body) == ""


def test_a_leading_xml_declaration_keeps_the_plain_body_anchor(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Review round 2: a reply that opens with an XML declaration and holds no other markup ahead
    of the Body reads the plain Body start tag, without the Python-level step-over. Control: the
    reply still reads its Body's Receiver fault."""
    body = (
        '<?xml version="1.0"?><soap:Envelope><soap:Header><x:Fault><faultcode>soap:Client'
        "</faultcode></x:Fault></soap:Header><soap:Body><soap:Fault><faultcode>soap:Server"
        "</faultcode></soap:Fault></soap:Body></soap:Envelope>"
    )
    assert _outcome(_classify_soap(200, body)) == "transient"
    calls: list[object] = []
    original = soap._search_outside_markup

    def counting(pattern: Any, *args: Any, **kwargs: Any) -> Any:
        calls.append(pattern)
        return original(pattern, *args, **kwargs)

    monkeypatch.setattr(soap, "_search_outside_markup", counting)
    assert _outcome(_classify_soap(200, body)) == "transient"
    assert soap._BODY_OUTSIDE_MARKUP_RE not in calls


def test_a_body_tag_inside_the_xml_declaration_still_takes_the_step_over() -> None:
    """A Body start tag inside the declaration itself is not taken as the anchor."""
    body = (
        '<?xml version="1.0" <soap:Body> ?><soap:Envelope><soap:Header><x:Fault><faultcode>'
        "soap:Client</faultcode></x:Fault></soap:Header><soap:Body><soap:Fault><faultcode>"
        "soap:Server</faultcode></soap:Fault></soap:Body></soap:Envelope>"
    )
    assert _outcome(_classify_soap(200, body)) == "transient"


# --- step 22: comment and processing-instruction text inside a code element does not decide -----

#: Each code element holds terminated comment or processing-instruction text that names a class
#: the code itself does not, and the outcome once that text is left out. Before the fix the
#: classifier searched the raw code text, so the markup's class word decided, or came first.
_MARKUP_TEXT_IN_THE_CODE = {
    "soap11-server-with-a-client-comment": (
        "<soap:Fault><faultcode>soap:Server<!-- was Client --></faultcode></soap:Fault>",
        "transient",
    ),
    "soap12-receiver-with-a-sender-pi": (
        "<env:Fault><env:Code><env:Value>env:Receiver<?note Sender?></env:Value></env:Code>"
        "</env:Fault>",
        "transient",
    ),
    "fallback-server-with-a-client-comment": (
        "<soap:Fault><faultstring>busy</faultstring><faultcode>soap:Server<!-- Client -->"
        "</faultcode></soap:Fault>",
        "transient",
    ),
    # The other direction: a code that names no class is unrecognized, so permanent, even where
    # a comment inside it names one.
    "unrecognized-code-with-a-server-comment": (
        "<soap:Fault><faultcode>soap:Busy<!-- Server --></faultcode></soap:Fault>",
        "soap-fault",
    ),
}


@pytest.mark.parametrize(
    ("body", "outcome"),
    list(_MARKUP_TEXT_IN_THE_CODE.values()),
    ids=list(_MARKUP_TEXT_IN_THE_CODE),
)
def test_markup_text_inside_the_code_does_not_decide_the_class(
    body: str, outcome: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #5912 closing step 22: ``soap:Server<!-- was Client -->`` read as Sender. For these
    shapes ``_fault_code`` returns the raw text, markup included. Control: the same body with the
    strip patched out reads the other outcome, so each shape exercises the fix."""
    raw = _fault_code(body)
    assert "<!--" in raw or "<?" in raw
    with monkeypatch.context() as patch:
        patch.setattr(soap, "_scan_markup", lambda text: (text, False))
        assert _outcome(_classify_soap(200, body)) != outcome, "the shape must exercise the fix"
    assert _outcome(_classify_soap(200, body)) == outcome
    assert _outcome(_classify_soap(500, body)) == outcome


#: Text the step 22 strip keeps, and its outcome: a CDATA section is character data, and an
#: opener with no terminator is read as text, as the first-child read reads it.
_TEXT_THE_STRIP_KEEPS = {
    "cdata-held-receiver": (
        "<Fault><faultcode><![CDATA[soap:Server]]></faultcode></Fault>",
        "transient",
    ),
    "cdata-held-sender-beside-a-receiver": (
        "<Fault><faultcode>soap:Server<![CDATA[ Client ]]></faultcode></Fault>",
        "soap-sender",
    ),
    # The class word is in the unterminated opener's text, so it decides only if that is kept.
    "unterminated-comment-holding-the-class": (
        "<Fault><faultcode>soap:Busy<!-- Server </faultcode></Fault>",
        "transient",
    ),
}


@pytest.mark.parametrize(
    ("body", "outcome"), list(_TEXT_THE_STRIP_KEEPS.values()), ids=list(_TEXT_THE_STRIP_KEEPS)
)
def test_cdata_and_unterminated_markup_still_decide_the_class(body: str, outcome: str) -> None:
    assert _outcome(_classify_soap(200, body)) == outcome


def test_a_class_word_in_a_comment_does_not_stop_the_step_21_re_read() -> None:
    """Review round-8acd52a87c: the closing step 21 re-read was skipped where the raw text named a
    class, so a class word inside a terminated comment stopped it and the Server code past the
    commented own close tag was never read. Control: the same reply with a plain comment re-reads
    to the same code."""
    body = (
        "<soap:Fault><faultcode><!-- Client --><!-- </faultcode> -->soap:Server</faultcode>"
        "</soap:Fault>"
    )
    control = body.replace("<!-- Client -->", "<!-- x -->")
    assert _fault_code(control) == "soap:Server"
    assert _fault_code(body) == "soap:Server" == _ref_fault_code(body)
    assert _outcome(_classify_soap(200, body)) == "transient"


#: The strip's stated limits, as the ``_classify_soap`` docstring states them: a comment holding
#: a ``</`` is cut there, and its text before it can still decide; one holding another ``<``
#: empties the code, so the fault reads as unrecognized.
_BEYOND_THE_STRIP = {
    "comment-holding-the-own-close": (
        "<faultcode>soap:Server<!-- Client </faultcode> --></faultcode>",
        "soap-sender",
    ),
    "comment-holding-a-tag": ("<faultcode>soap:Server<!-- see <b> --></faultcode>", "soap-fault"),
}


@pytest.mark.parametrize(
    ("code", "outcome"), list(_BEYOND_THE_STRIP.values()), ids=list(_BEYOND_THE_STRIP)
)
def test_a_comment_holding_a_tag_open_is_beyond_the_strip(code: str, outcome: str) -> None:
    assert _outcome(_classify_soap(200, f"<soap:Fault>{code}</soap:Fault>")) == outcome
