# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #3038 step 5: the readings a comparison reads take the token-key union together.

``secretscrub._token_key_union`` falls back to the reading before it line by line, and three
comparers read two readings each and keep one: ``secretscrub._scrub_credentials`` (the masked
tails' control), ``logging_setup._scrub_credential_query`` and ``support/redact.py``'s
``redact_log_line``. Where one of the two took the union and the other fell back, the comparison
read a union reading against the code before, kept the reading without the tails, and that printed
what the code before hid (code review, round three: ``Fn4`` below).
``secretscrub.token_key_decided_once`` says how they are decided once now. Every value here is
synthetic."""

from __future__ import annotations

import time
from collections.abc import Callable

import pytest

from messagefoundry import logging_setup
from messagefoundry import secretscrub as scrub_mod
from messagefoundry.logging_setup import _scrub_credential_query, sink_readings
from messagefoundry.redaction import _REDACT_WINDOW
from messagefoundry.secretscrub import scrub_credentials
from messagefoundry.support.redact import redact_log_line
from tests._pem_fixture import b64_run, pem_block
from tests.test_secretscrub_later_handlers import _SURFACES

#: The round-three line: the tailed reading took the union and the one without the tails fell
#: back, so the control kept the one without the tails and ``Fn4`` printed. ``origin/main`` hides
#: it on every surface here (measured 2026-12-01).
_ROUND_THREE = "MEFOR_DB=b'Cg3 Fn4' secret\\\"=Ek5"


@pytest.mark.parametrize("surface", sorted(_SURFACES))
def test_the_two_readings_take_the_token_key_union_together(surface: str) -> None:
    """Failed before this change on scrub and handlers 1 to 3 and the settled reading."""
    out = _SURFACES[surface](_ROUND_THREE)
    assert "Fn4" not in out, out
    assert "Cg3" not in out, out


def _fall_back_where(
    monkeypatch: pytest.MonkeyPatch, where: Callable[[str, object], bool]
) -> list[str]:
    """Make the union fall back on a reading ``where`` names, by its text and its ``read``, as its
    settle check does on a line it would erode, and return the texts it fell back on. A search of
    160,000 seeded lines found no shipped line where the query filter or the bundle read the two
    fallbacks apart, so the test forces one."""
    real = scrub_mod._prints_a_word_settling_hides
    fired: list[str] = []

    def forced(
        kept: str, text: str, placeholder: str, read: object, *a: object, **k: object
    ) -> bool:
        if where(text, read):
            fired.append(text)
            return True
        return real(kept, text, placeholder, read, *a, **k)  # type: ignore[arg-type]

    monkeypatch.setattr(scrub_mod, "_prints_a_word_settling_hides", forced)
    return fired


#: ``(comparer, line, where)``: each line takes a bytes tail on its first value and a token key
#: quoted before "=" after it, which the union reads and the code before does not, and ``where``
#: falls back on the tailed reading alone. Each failed before this change: the comparer kept the
#: reading without the tails, and ``vq1`` printed.
_COMPARERS: tuple[tuple[str, Callable[[str], str], str, Callable[[str, object], bool]], ...] = (
    (
        "scrub_credentials",
        scrub_credentials,
        "MEFOR_DB=b'vq1 vq2' token\"=vq3 vq4",
        lambda text, read: read is scrub_mod._same,
    ),
    (
        "_scrub_credential_query",
        _scrub_credential_query,
        "GET /cb?code=b'vq1 vq2'&token\"=vq3 vq4",
        lambda text, read: "xxx" in text,
    ),
    (
        "redact_log_line",
        redact_log_line,
        "password=b'vq1 vq2' token\"=vq3 vq4",
        lambda text, read: "xxx" in text,
    ),
)


@pytest.mark.parametrize(
    ("name", "comparer", "line", "where"), _COMPARERS, ids=[c[0] for c in _COMPARERS]
)
def test_each_comparer_reads_the_union_once_where_one_reading_falls_back(
    monkeypatch: pytest.MonkeyPatch,
    name: str,
    comparer: Callable[[str], str],
    line: str,
    where: Callable[[str, object], bool],
) -> None:
    assert "vq1" not in comparer(line), name
    fired = _fall_back_where(monkeypatch, where)
    out = comparer(line)
    # The control: the forced fallback fired, so the union was reached and left.
    assert fired, name
    assert "vq1" not in out, (name, out)


def test_a_fallback_inside_a_nested_call_reaches_the_outer_decision() -> None:
    """``token_key_decided_once`` runs its readings again with the union off for all of them, and
    a nested call's fallback is the outer call's too."""
    calls: list[bool] = []

    def inner() -> str:
        scrub_mod._TOKEN_KEY_FELL_BACK.get().append(True)  # type: ignore[union-attr]
        return "inner"

    def outer() -> str:
        calls.append(scrub_mod._TOKEN_KEY_UNION_ON.get())
        if scrub_mod._TOKEN_KEY_UNION_ON.get():
            return scrub_mod.token_key_decided_once(inner)
        return "off"

    assert scrub_mod.token_key_decided_once(outer) == "off"
    assert calls == [True, False]
    assert scrub_mod._TOKEN_KEY_UNION_ON.get()
    assert scrub_mod._TOKEN_KEY_FELL_BACK.get() is None


def test_the_settle_pass_count_is_the_shipped_readings() -> None:
    """``secretscrub`` copies ``logging_setup``'s pass count rather than importing it, since that
    module imports this one; the copy must stay equal to what it copies."""
    assert scrub_mod._SETTLE_PASSES == logging_setup._SHIPPED_READING_MAX_PASSES
    assert scrub_mod._LONG_SETTLE_PASSES == logging_setup.SHIPPED_HANDLER_COUNT
    assert scrub_mod._SETTLE_MAX_CHARS == logging_setup.LOG_FIELD_READ_MAX


#: A unit on which every settle :func:`scrub_credentials` reaches runs all ``_SETTLE_PASSES``
#: passes: the line keeps changing on each pass of the reading before, and it holds a bare token,
#: so the token pass's two settles run too. Found by a seeded search over label and quote pieces,
#: with this token in it.
_JWS = ".".join(("eyJ" + "hbGciOiJIUzI1NiJ9", "eyJ" + "zdWIiOiJ4In0", "sig" + "Q1w2E3"))
_WORST_UNIT = (
    "\n1980-01-01'token'=" + _JWS + " token\"= MEFOR_X=}\n'token'=,token\"=1980-01-01token'="
    "\\'session:DOE1980-01-01='x''password='}\n'}'token'=Bearer "
)
#: A bytes tail at the head of the line, so both readings of the masked tails' control run and
#: :func:`token_key_decided_once` runs them again with the union off.
_WORST_HEAD = "MEFOR_DB=b'vq1 vq2' "
#: The redaction window the chain clamps a record to before any pass reads it.
_CLAMP = _REDACT_WINDOW
#: Generous on purpose: it is here to catch a pass that went quadratic, which on this line would
#: take minutes, not to measure the cost (measured 2026-12-02 at about 0.9 seconds on a
#: developer box).
_CEILING_SECONDS = 10.0


#: Each length with the passes every settle on it runs: the clamp, past
#: ``secretscrub._SETTLE_MAX_CHARS``, settles in the handlers' passes (Lander hold on PR 3543,
#: item 3), and half that bound in all of them. Half, so the scrubbed text the bare-token pass
#: settles, which is longer than the line, stays under the bound too.
_SETTLE_LENGTHS = (
    (_CLAMP, scrub_mod._LONG_SETTLE_PASSES),
    (scrub_mod._SETTLE_MAX_CHARS // 2, scrub_mod._SETTLE_PASSES),
)


@pytest.mark.parametrize(("length", "expected"), _SETTLE_LENGTHS)
def test_a_clamp_length_line_that_runs_every_settle_pass_stays_under_its_ceiling(
    monkeypatch: pytest.MonkeyPatch, length: int, expected: int
) -> None:
    line = (_WORST_HEAD + _WORST_UNIT * (length // len(_WORST_UNIT) + 1))[:length]
    passes: list[int] = []
    reran: list[bool] = []
    real_decide = scrub_mod.token_key_decided_once

    def decide(readings: Callable[[], object]) -> object:
        def watched() -> object:
            reran.append(scrub_mod._TOKEN_KEY_UNION_ON.get())
            return readings()

        return real_decide(watched)

    depth = [0]
    real_settle = scrub_mod._settled_before
    real_reading = scrub_mod._reading_before_token_key

    def settle(*a: object, **k: object) -> str:
        passes.append(0)
        depth[0] += 1
        try:
            return real_settle(*a, **k)  # type: ignore[arg-type]
        finally:
            depth[0] -= 1

    def reading(*a: object, **k: object) -> str:
        if depth[0]:
            passes[-1] += 1
        return real_reading(*a, **k)  # type: ignore[arg-type]

    with monkeypatch.context() as patch:
        patch.setattr(scrub_mod, "_settled_before", settle)
        patch.setattr(scrub_mod, "_reading_before_token_key", reading)
        patch.setattr(scrub_mod, "token_key_decided_once", decide)
        scrub_credentials(line)
    # The controls: the readings ran again with the union off, the line reaches settles, and
    # every one runs the full count.
    assert reran == [True, False], reran
    assert passes, "the line reached no settle, so it times nothing"
    assert all(count == expected for count in passes), passes
    started = time.perf_counter()
    scrub_credentials(line)
    took = time.perf_counter() - started
    assert took < _CEILING_SECONDS, f"{took:.2f}s for {len(line)} characters"


#: A PRIVATE KEY block after a bytes tail, then a token key quoted before "=": the key-block
#: mask's comparison read the union on one side and fell back on the other, so the first handler
#: kept the unmasked reading and printed both body lines, which ``origin/main`` masks (code review
#: of this change, round one; measured 2026-12-01). Synthetic, built at run time.
_KEY_BODY = (b64_run(3038, 32), b64_run(6131, 30))
_KEY_LINE = "MEFOR_X=b'\n" + pem_block("PRIVATE KEY", "\n", *_KEY_BODY) + ' token\\"=vq3 vq4'


def test_the_key_block_mask_reads_the_union_once() -> None:
    readings = sink_readings(_KEY_LINE)
    # The floors: both body lines to look for, and every handler's reading, so an empty walk
    # cannot pass. Only the first reading tests the key mask: on handlers 2 and 3 the MEFOR_X
    # value runs over the escaped newline and hides the body whatever the mask does.
    assert len(_KEY_BODY) >= 2
    assert len(readings) >= 3, readings
    for n, out in enumerate(readings, start=1):
        printed = [body for body in _KEY_BODY if body in out]
        assert not printed, (n, out)
