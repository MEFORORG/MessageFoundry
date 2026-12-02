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


def test_a_long_line_settles_in_the_handlers_passes() -> None:
    """Failed on 4b6657994f0 (Lander hold on PR 3543, item 3): a 64 KB line that keeps changing
    settled in all ``_SETTLE_PASSES`` passes inside the logging filters, about 12 times one pass of
    the reading before on a dev box. Past ``_SETTLE_MAX_CHARS`` it settles in
    ``_LONG_SETTLE_PASSES``, about 4 times. Timed against one pass on the same box, so the bound
    is a ratio, and the best of three rounds, so a slow or busy runner does not flake."""
    import time

    from tests.test_secretscrub_token_key_decided_once import _WORST_HEAD, _WORST_UNIT

    line = (_WORST_HEAD + _WORST_UNIT * (65536 // len(_WORST_UNIT) + 1))[:65536]
    assert len(line) > scrub_mod._SETTLE_MAX_CHARS
    placeholder = scrub_mod.CREDENTIAL_PLACEHOLDER

    def best(call: Callable[[], object]) -> float:
        times = []
        for _ in range(3):
            start = time.perf_counter()
            call()
            times.append(time.perf_counter() - start)
        return min(times)

    one = best(
        lambda: scrub_mod._reading_before_token_key(
            line, placeholder, scrub_mod._gate_fold(line), None, None, new_dsn_readings=True
        )
    )
    settle = best(
        lambda: scrub_mod._settled_before(line, placeholder, None, None, new_dsn_readings=True)
    )
    assert settle < 7 * one, f"the settle took {settle / one:.1f} passes' time on a 64 KB line"


#: Each line past ``_SETTLE_MAX_CHARS`` with a value a reading this change added hides: a JSON
#: escaped label (BACKLOG #6297), a bare token (#6131) and a token key quoted before "=" (#3038
#: step 5). A cap that turned the readings off on long text printed the first two (code review of
#: this repair, rounds one and two).
_LONG_FILLER = " body=" + "lorem ipsum " * 800
_LONG_LINES = (
    ('upstream said {\\"password\\": \\"Zq7secretval\\"}' + _LONG_FILLER, "Zq7secretval"),
    ("upstream replied with " + _VAULT + " ok;" + _LONG_FILLER, _VAULT),
    ("cfg 'token'=vqSecret9 next" + _LONG_FILLER, "vqSecret9"),
)


@pytest.mark.parametrize(("line", "value"), _LONG_LINES)
def test_the_readings_stay_on_past_the_settle_cap(line: str, value: str) -> None:
    assert len(line) > scrub_mod._SETTLE_MAX_CHARS
    outs = [scrub_credentials(line), *sink_readings(line), redact_log_line(line)]
    # The scrubber, three sink readings and the log redactor; the floor is the lint's guard.
    assert len(outs) >= 5
    assert len(outs) == 5
    printed = [n for n, out in enumerate(outs) if value in out]
    assert not printed, printed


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
