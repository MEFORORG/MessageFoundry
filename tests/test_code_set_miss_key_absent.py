# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5320, the failing-test half: a code-set or reference-set lookup miss never puts the
looked-up key into the error's text.

``tests/test_code_set_miss_text.py`` pins the fix in detail, but it imports the miss classes the fix
added, so on the unfixed code it cannot be collected, which is not a red on the defect. This file
uses only names that were public before the fix (``CodeSet``, ``CodeSetError``, ``ReferenceSet``),
so it runs on both sides of it. Measured red on ``b4b1f7694eb^`` (all three tests fail there on the
key in the text) and green after. Synthetic data only.
"""

from __future__ import annotations

import traceback

import pytest

from messagefoundry.config.code_sets import CodeSet, CodeSetError
from messagefoundry.config.reference import ReferenceSet

#: A synthetic, MRN-shaped key; it must appear in no rendering of the error.
KEY = "SYN771204"


def _rendered(exc: BaseException) -> str:
    """The text a stored error column, an event or a log line could carry for ``exc``."""
    return "\n".join([str(exc), repr(exc), "".join(traceback.format_exception(exc))])


def test_a_translate_miss_keeps_the_key_out_of_its_text() -> None:
    with pytest.raises(CodeSetError) as caught:
        CodeSet("syn_diets", {"A": "Apple"}).translate(KEY)
    text = _rendered(caught.value)
    assert "syn_diets" in text
    assert KEY not in text


def test_an_item_lookup_miss_keeps_the_key_out_of_its_text() -> None:
    with pytest.raises(KeyError) as caught:
        _ = CodeSet("syn_diets", {"A": "Apple"})[KEY]
    text = _rendered(caught.value)
    assert "syn_diets" in text
    assert KEY not in text


def test_a_reference_set_miss_keeps_the_key_out_of_its_text() -> None:
    with pytest.raises(KeyError) as caught:
        _ = ReferenceSet("syn_npi", {"1234567893": "Synthetic Clinic"})[KEY]
    text = _rendered(caught.value)
    assert "syn_npi" in text
    assert KEY not in text
