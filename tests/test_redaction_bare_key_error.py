# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #8269 (engine PR 3109 finding 40): ``safe_exc`` never renders the key of a plain
mapping lookup miss.

``mapping[key]`` raises a builtin ``KeyError`` whose one argument is the key itself, and in a
Router or Handler that key is usually a message field. A bare identifier no pattern recognises
passed ``safe_text`` whole. Synthetic data only (CLAUDE.md section 9).
"""

from __future__ import annotations

import pytest

from messagefoundry.redaction import codec_safe_line, safe_exc

MRN = "SYN900044"


def _lookup_miss(key: object) -> KeyError:
    table: dict[object, str] = {}
    try:
        table[key]
    except KeyError as exc:
        return exc
    raise AssertionError("the lookup did not miss")


@pytest.mark.parametrize(
    ("key", "shown"),
    [
        (MRN, "KeyError: a key of 9 characters"),
        ("A", "KeyError: a key of 1 character"),
        (900123456, "KeyError: a key of type int"),
        ((MRN, 1), "KeyError: a key of type tuple"),
    ],
)
def test_a_lookup_miss_renders_the_key_shape_only(key: object, shown: str) -> None:
    text = safe_exc(_lookup_miss(key))
    assert text == shown
    assert MRN not in text and "900123456" not in text


def test_the_engines_own_key_error_sentences_keep_their_text() -> None:
    # The engine raises KeyError with a sentence, at least for an absent segment; that is prose,
    # not a key, and keeps its words.
    assert safe_exc(KeyError("cannot set absent segment PID")) == (
        "KeyError: 'cannot set absent segment PID'"
    )


def test_a_key_error_subclass_and_an_empty_one_are_unchanged() -> None:
    class _Named(KeyError):
        pass

    assert safe_exc(KeyError()) == "KeyError"
    assert MRN in safe_exc(_Named(MRN))  # a subclass carries its own text, as before


@pytest.mark.parametrize("key", [f"{MRN} ", f" {MRN}", f"\t{MRN}\r\n"])
def test_a_padded_key_is_not_prose(key: str) -> None:
    # Review round 1: edge whitespace, as a padded or fixed-width field carries, made any key read
    # as prose and pass whole. Only whitespace between words makes a sentence.
    text = safe_exc(_lookup_miss(key))
    assert text == f"KeyError: a key of {len(key)} characters"
    assert MRN not in text


def test_the_sandbox_workers_report_renders_the_key_shape_too() -> None:
    # Review round 1: a Router or Handler run in a sandbox worker reports its error through
    # codec_safe_line, and the parent quotes that report, so a miss there must not quote the key.
    text = codec_safe_line(_lookup_miss(MRN))
    assert text == "KeyError: a key of 9 characters"
    assert codec_safe_line(KeyError("cannot set absent segment PID")) == (
        "KeyError: 'cannot set absent segment PID'"
    )
