# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The lines code review found printing a value ``origin/main`` hid, after BACKLOG #3038 step 5,
#4813, #6131 and #6297 widened the credential scrub, each pinned on every surface it printed on.

Two mechanisms. The bare-token pass (BACKLOG #6131) ran inside each reading the masked tails'
control and the unions compare, and one token hidden two ways flipped those comparisons; it runs
once now, over the reading they chose (``secretscrub._hide_bare_tokens``). And the reading before
these changes is not idempotent: a second or third handler hid words its first printed, where the
new readings left the line stable, so a later handler printed them; a line whose new reading prints
a word the settled reading before hides now takes the reading before
(``secretscrub._prints_a_word_settling_hides``). Every value here is synthetic, built from parts."""

from __future__ import annotations

from collections.abc import Callable

import pytest

from messagefoundry import secretscrub as scrub_mod
from messagefoundry.logging_setup import _scrub_credential_query, _shipped_reading, sink_readings
from messagefoundry.secretscrub import scrub_credentials
from messagefoundry.support.redact import redact_log_line
from tests._growth import _growth_between
from tests.test_secretscrub_quoted_token_key import _MAX_GROWTH, _SPAN

_JWT = ".".join(
    ("eyJ" + "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", "eyJ" + "zdWIiOiJ4In0", "sig" + "Q1w2E3")
)
_VAULT = "hv" + "s." + "Zq7Kv9Wm3Tx5Pn2Rb8Hd4Gf6"


def _handler(n: int) -> Callable[[str], str]:
    return lambda text: sink_readings(text)[n]


#: Each surface by name. A handler is the chain one configured handler runs over the record the
#: handler before it left.
_SURFACES: dict[str, Callable[[str], str]] = {
    "scrub": scrub_credentials,
    "handler 1": _handler(0),
    "handler 2": _handler(1),
    "handler 3": _handler(2),
    "settled": lambda text: _shipped_reading(text) or "",
    "bundle": redact_log_line,
}
_EVERY = tuple(_SURFACES)
_LATER = ("handler 2", "handler 3", "settled")


#: ``(line, value, surfaces)``: the review measured each value printing on a surface where
#: ``origin/main`` hid it, and ``surfaces`` are where ``origin/main`` hides it (measured 2026-12-01).
_LINES = (
    # The bare token inside the tails' readings flipped the masked-tails control.
    ("token=b'" + _JWT + "' password=b'Sec ret9'", "Sec ret9", _EVERY),
    ('Authorization: Digest username="uq1", nonce="nq1", response="' + _JWT + '"', "nq1", _EVERY),
    # ... and turned off the camelCase union's item-4 guard.
    (_JWT + " accessToken=Abc9;w=1,userPwd='Sec_77;PWD='", "Sec_77", _EVERY),
    # ... and flipped the query filter's own control.
    ("GET /cb?code=b'vq1 vq2'&id_token=b'" + _JWT + "'", "vq1 vq2", ("handler 1", *_LATER)),
    # A MEFOR_ stop after a dot let a token's plain value run over a later label.
    ('token=a.MEFOR_Y="vq2",pass: vq6-vq7', "vq6-vq7", ("handler 1", *_LATER)),
    # The bundle replaced the token before its long-base64 sweep read the run glued in front.
    ('AccountKey\\"=  vq0+' + _JWT, "vq0", ("bundle",)),
    # A token's characters took a label glued on by "_", which a later handler read.
    ("secret = vq0.password' = " + _VAULT + "vq3_pass = {vq4}vq5", "vq5", _LATER),
    # Later handlers: the reading before eroded these, the new readings left them stable.
    (
        "'token'=Bearer {vq0}vq1,x.MEFOR_DB_DSN: " + _JWT + '\xe9pass"="vq4\' vq5"',
        "vq4",
        ("handler 3", "settled"),
    ),
    (
        "\\'secret\\'=Bearer \"vq0\n\"authorization\" = 'vq2 vq3'+a-b-c-d-e-f-g-token=Bearer {vq4' vq5",
        "vq0",
        _LATER,
    ),
    (
        'authorization=Bearer \'vq0 vq1_\\"password\\": Bearer vq2\nAuthorization=\\"vq4 vq5\\"',
        "vq2",
        _LATER,
    ),
)


@pytest.mark.parametrize(("line", "value", "surfaces"), _LINES, ids=ascii)
def test_no_surface_prints_a_value_the_code_before_hid(
    line: str, value: str, surfaces: tuple[str, ...]
) -> None:
    assert surfaces
    printed = [name for name in surfaces if value in _SURFACES[name](line)]
    assert not printed, (line, printed)


def test_the_query_filter_keeps_its_tailed_reading_beside_a_bare_token() -> None:
    out = _scrub_credential_query("GET /cb?code=b'vq1 vq2'&id_token=b'" + _JWT + "'")
    assert "vq1 vq2" not in out, out


def test_without_the_settle_check_a_later_handler_prints(monkeypatch: pytest.MonkeyPatch) -> None:
    """THE POSITIVE CONTROL: with the check that compares against the settled reading before taken
    out, at least one of the later-handler lines above prints on a later handler again."""
    monkeypatch.setattr(scrub_mod, "_prints_a_word_settling_hides", lambda *a, **k: False)
    later = _LINES[-3:]
    assert later
    printed = [line for line, value, _s in later if value in _SURFACES["handler 3"](line)]
    assert printed, "with the settle check out no later handler printed, so this cannot see one"


def test_the_settle_checks_skip_an_over_long_line_and_count_as_fired() -> None:
    """Failed on 4b6657994f0 (Lander hold on PR 3543, item 3): the settle checks read a 64 KB line
    up to ``_SETTLE_PASSES`` times in the logging filters, 0.33 s and 0.20 s a call on a dev box.
    Past ``_SETTLE_MAX_CHARS`` neither reads it: the union's check answers True, and the bare-token
    pass leaves a token with a label glued after it as it found it. The bound is loose, about a
    fifth of that box's time for the three calls of each, so a slow runner does not flake."""
    import time

    unit = "'token'=Bearer {v0}v1,pass\"=\"v4' v5\";" + _VAULT + "pass = {v}w "
    line = (unit * (65536 // len(unit) + 1))[:65536]
    assert len(line) > scrub_mod._SETTLE_MAX_CHARS
    placeholder = scrub_mod.CREDENTIAL_PLACEHOLDER
    folded = scrub_mod._gate_fold(line)
    start = time.perf_counter()
    for _ in range(3):
        assert scrub_mod._prints_a_word_settling_hides(
            line, line, placeholder, None, None, new_dsn_readings=True
        )
        assert scrub_mod._hide_bare_tokens(line, placeholder, folded, tails=True) == line
    took = time.perf_counter() - start
    assert took < 0.3, f"the settle checks took {took:.2f}s on a 64 KB line"


def test_an_unglued_bare_token_past_the_settle_cap_is_still_hidden() -> None:
    """Failed on this change's first commit for item 3 (code review): past ``_SETTLE_MAX_CHARS``
    the bare-token pass printed every token, which the head before the cap hid at any length. A
    token no label may be glued to is hidden there; one ending in a label word, as
    ``<token>pass = {v}w``, prints, as on ``origin/main``, since hiding it took the label ``w``
    needs on a later handler."""
    filler = " body=" + "lorem ipsum " * 800
    line = "upstream replied with " + _VAULT + " ok;" + filler
    assert len(line) > scrub_mod._SETTLE_MAX_CHARS
    for n, out in enumerate([scrub_credentials(line), *sink_readings(line)]):
        assert _VAULT not in out, (n, out[:200])
    glued = "upstream replied with " + _VAULT + "pass = {v}w;" + filler
    assert _VAULT in scrub_credentials(glued)


def test_the_settle_check_grows_linearly_in_line_length() -> None:
    """The check reads a line up to ``_SETTLE_PASSES`` more times, each pass linear; a line built of
    quoted token keys whose values run into one another takes it on every unit."""
    for shape, unit in (
        ("eroding token keys", "'token'=Bearer {v0}v1,pass\"=\"v4' v5\";"),
        ("escaped labels", "\\'secret\\'=Bearer \"v0 \"authorization\" = 'v2 v3';"),
    ):

        def build(n: int, unit: str = unit) -> str:
            return (unit * (n // len(unit) + 1))[:n]

        assert len(build(_SPAN[1])) < scrub_mod._SETTLE_MAX_CHARS
        growth = _growth_between(scrub_credentials, build(_SPAN[0]), build(_SPAN[1]), rounds=5)
        assert growth < _MAX_GROWTH, f"{shape} grew {growth:.1f}x for 8x the length"
