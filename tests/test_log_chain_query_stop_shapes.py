# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #4813: credential shapes the write-time log chain printed past a query value.

``CredentialQueryScrubFilter`` runs before ``CredentialScrubFilter``, and its value stops before a
separator only where a credential label with a quoted value follows (BACKLOG #3002). Three label
shapes did not stop it, so the value ran over the label to its opening quote, and the quoted value
printed on every configured sink while ``scrub_credentials`` alone hid it: a label with more than six
dotted or hyphenated prefix segments, a ``MEFOR_`` name behind a dotted or hyphenated prefix, and a
label after a separator that is a non-ASCII letter. The fourth shape the row names, a token-family
label quoted before its "=", is ``tests/test_secretscrub_quoted_token_key.py``'s. Every value here
is synthetic."""

from __future__ import annotations

import logging

import pytest

from messagefoundry import logging_setup
from messagefoundry.logging_setup import _install_phi_filters
from messagefoundry.secretscrub import CREDENTIAL_PLACEHOLDER, scrub_credentials
from tests._growth import _growth_between

_HEAD, _TAIL = "pw-Qz_D-84", "pw-Qz_E-85"


def _through_the_chain(text: str) -> str:
    handler = logging.NullHandler()
    _install_phi_filters(handler)
    record = logging.LogRecord("t", logging.ERROR, __file__, 1, "%s", (text,), None)
    assert handler.filter(record)
    return record.getMessage()


#: ``(label, separator)``: each printed the quoted value through the chain before this change.
_SHAPES = (
    ("a.b.c.d.e.f.g.password", ";"),
    ("a-b-c-d-e-f-g-h-secret", ","),
    ("cfg.x.y.z.w.v.u.t.api_key", "|"),
    ("x.MEFOR_DB_DSN", ";"),
    ("svc-MEFOR_STORE_DSN", "/"),
    ("password", "é"),
    ("client_secret", "ß"),
)


@pytest.mark.parametrize(("label", "sep"), _SHAPES, ids=ascii)
def test_a_query_value_stops_before_these_labels_on_the_chain(label: str, sep: str) -> None:
    line = f'retry token=qtk-1{sep}{label}="{_HEAD} {_TAIL}" for svc'
    # The control: the credential scrub alone already hid both pieces, so the chain is the defect.
    alone = scrub_credentials(line)
    assert _HEAD not in alone and _TAIL not in alone, alone
    out = _through_the_chain(line)
    assert _HEAD not in out and _TAIL not in out, out
    assert "qtk-1" not in out, out


def test_a_mefor_name_after_a_non_ascii_separator_is_hidden_on_the_chain() -> None:
    """The query value takes the non-ASCII separator, so the name follows its placeholder and
    ``_MEFOR_SECRET`` finds its ``\\b``. ``scrub_credentials`` alone still prints this value, since
    ``_MEFOR_SECRET`` keeps ``\\b`` for the reason its comment gives; the chain no longer does."""
    line = f'retry token=qtk-1éMEFOR_DB_PW="{_HEAD} {_TAIL}" for svc'
    out = _through_the_chain(line)
    assert _HEAD not in out and _TAIL not in out and "qtk-1" not in out, out


@pytest.mark.parametrize(
    "line",
    (
        # Past the bound, joined by underscores alone: the credential scrub reads no such label, so
        # stopping would only print the label run. Hidden whole, as before.
        'token=qtk-1;a_b_c_d_e_f_g_password="v w"',
        # A MEFOR_ name glued on by "_": no word boundary, so no pass reads it as a label.
        'token=qtk-1;X_MEFOR_DB_DSN="v w"',
        # No quote after the label: the query value runs on and is hidden whole, as before.
        "token=qtk-1;a.b.c.d.e.f.g.password=v",
        "token=qtk-1épassword=v",
    ),
    ids=ascii,
)
def test_a_query_value_with_no_readable_label_outside_it_is_hidden_whole(line: str) -> None:
    """The narrowing control: where no pass would read the label, the stop does not fire."""
    out = logging_setup._scrub_credential_query(line)
    assert out.startswith(f"token={CREDENTIAL_PLACEHOLDER}"), out
    assert "qtk-1" not in out and out.count("=") <= 2, out


#: A separator then a near-miss label: a deep dotted prefix and a word one letter short, so the
#: lookahead walks its whole reach at every separator and then fails.
_COST_UNIT = ";a.b.c.d.e.f.g.h.i.j.passwor"


def test_the_widened_stop_grows_linearly_in_line_length() -> None:
    """The prefix walk is unbounded over "." and "-" segments now. It still starts only at a
    separator and ends at the next one, so walks from two separators cannot overlap."""

    def line(n: int) -> str:
        return "token=" + (_COST_UNIT * (n // len(_COST_UNIT) + 1))[:n]

    for apply in (logging_setup._scrub_credential_query, _through_the_chain):
        growth = _growth_between(apply, line(2048), line(16384), rounds=5)
        assert growth < 24.0, f"{apply.__name__} grew {growth:.1f}x for 8x the length"
