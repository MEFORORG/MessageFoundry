# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #3038 step 5 and BACKLOG #4813's quoted token label: a token-family key quoted before
"=", as in ``'token'=v`` or ``"session"=v``, is read as a label.

``_BEARER`` and ``_LABEL_HEAD`` read a quoted token key before ":" only, so the value printed on every
surface, and a plain value before such a label ran over it (``token=a;"token"="v w"``). The "=" form
reads only under :func:`messagefoundry.secretscrub._token_key_union`, which keeps a character only
where the reading before printed it too; ``_BEARER`` in that module says why. Every value here is
synthetic, joined from parts so no credential-shaped literal sits in this file."""

from __future__ import annotations

import logging
import random
import re
from collections.abc import Callable

import pytest

from messagefoundry import secretscrub as scrub_mod
from messagefoundry.logging_setup import _install_phi_filters, sink_readings
from messagefoundry.secretscrub import scrub_credentials
from messagefoundry.support.redact import redact_log_line
from tests._growth import _growth_between

_VALUE = "".join(("zq", "7", "tk", "Vx", "42"))

#: The token family as ``_TOKEN_WORDS`` spells it, and a prefixed and a mixed-case spelling.
_TOKEN_KEYS = (*scrub_mod._TOKEN_WORDS, "access_token", "Authorization")
#: The quoted-key shapes before "=": a JSON or dict key, a key quoted on its closing side alone, and
#: one with space around the "=".
_SHAPES = ("'{key}'={value}", '"{key}"={value}', "{key}'={value}", '{{"{key}" = {value}}}')


def _through_the_chain(text: str) -> str:
    handler = logging.NullHandler()
    _install_phi_filters(handler)
    record = logging.LogRecord("t", logging.ERROR, __file__, 1, "%s", (text,), None)
    assert handler.filter(record)
    return record.getMessage()


_SURFACES: tuple[tuple[str, Callable[[str], str]], ...] = (
    ("scrub_credentials", scrub_credentials),
    ("write-time chain", _through_the_chain),
    # The third configured handler, which runs the chain over what the first two left: the
    # reading before is not idempotent, so one pass alone missed what a later handler printed.
    ("third handler", lambda text: sink_readings(text)[-1]),
    ("support bundle", redact_log_line),
)


@pytest.mark.parametrize("key", _TOKEN_KEYS)
@pytest.mark.parametrize("shape", _SHAPES)
def test_a_token_key_quoted_before_equals_is_read_as_a_label(shape: str, key: str) -> None:
    """Failed on every surface before this change: the value printed verbatim."""
    line = shape.format(key=key, value=_VALUE)
    assert len(_SURFACES) >= 3
    printed = [name for name, apply in _SURFACES if _VALUE in apply(line)]
    assert not printed, (line, printed)
    assert key in scrub_credentials(line), "the label must survive so a reader sees which one"


@pytest.mark.parametrize("quote", ("'", '"'))
def test_a_plain_value_stops_before_a_later_quoted_token_key(quote: str) -> None:
    """BACKLOG #4813's quoted token label on the log chain: the query filter's value and this
    module's both ran over ``;token'=`` and printed the quoted value. The support bundle's own first
    layer still runs over it, as before; the comment on that module's ``_BEARER`` says why."""
    for line in (f'token=a;"token"="{_VALUE} w"', f'token=a;token{quote}="{_VALUE} w"'):
        for name, apply in _SURFACES[:2]:
            assert _VALUE not in apply(line), (name, line, apply(line))


def test_a_brace_opened_value_after_a_quoted_token_key_is_not_swallowed() -> None:
    """The lines the comment on ``_CREDENTIAL_KV`` protects: a session or token label followed by a
    "{" loses only the "{" and keeps the rest of the line, with "=" as with ":"."""
    for line in ("'session'={\"u\": 1} next=ok", '"token"={a} tail'):
        out = scrub_credentials(line)
        assert out.endswith(line[line.index("{") + 1 :].split(maxsplit=1)[-1]), out


def test_a_line_with_no_quoted_token_key_takes_no_token_key_union(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The union runs only on a line ``_reads_token_key`` admits, so an ordinary credential line
    keeps its cost, and every such line reads as the code before this change."""
    calls: list[str] = []
    real = scrub_mod._token_key_union

    def spy(text: str, *args: object, **kwargs: object) -> str | None:
        calls.append(text)
        return real(text, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(scrub_mod, "_token_key_union", spy)
    for line in ("token=abc", "'token': 'v'", "password='a b'", "session = x"):
        scrub_credentials(line)
    assert not calls, calls
    scrub_credentials("'token'=v")
    assert calls == ["'token'=v"]


def test_a_line_the_probe_refuses_reads_the_same_without_the_new_form() -> None:
    """``_one_reading`` takes the token-key union only on a line ``_reads_token_key`` admits, which
    is safe only if every pattern reads a refused line the same with the "=" form and without it.
    Checked on every refused line of a corpus dense with quoted keys before ":" and "="."""
    corpus = _lines(3000, 6131)
    refused = [line for line in corpus if not scrub_mod._reads_token_key(line)]
    assert len(refused) > 200, len(refused)

    def before_sub(
        pattern: re.Pattern[str], repl: Callable[[re.Match[str]], str], text: str, _t: object
    ) -> str:
        return scrub_mod._pre_token_key(pattern).sub(repl, text)

    placeholder = scrub_mod.CREDENTIAL_PLACEHOLDER
    for line in refused:
        assert scrub_mod._run(line, placeholder, None) == scrub_mod._run(
            line, placeholder, None, before_sub
        ), line


# --- The differential: no surface prints a value the reading before this step hid --------------

_LABELS = (
    *("password", "pwd", "secret", "client_secret", "token", "api_key", "session"),
    *("authorization", "Authorization", "bearer_token", "private_key", "encryption_key"),
    *("MEFOR_A", "x_password", "code", "accessToken", "Bearer"),
    *("'token'", '"token"', "'session'", '"api_key"', '"authorization"', "'bearer'"),
    *('"password"', "'private_key'"),
)
_ASSIGNMENTS = ("=", ": ", " = ", "'=", '"=', "=Bearer ", "=Basic ", "' = ", '":')
_SEPARATORS = (";", "&", ",", "|", "/", " ", ".", "=", ":", "-", "_", "; ", "+", "(", "%2C")


def _lines(count: int, seed: int) -> list[str]:
    """``count`` lines of one to four label, assignment, value units, dense with quoted token keys,
    with ``vq`` atoms as values."""
    rng = random.Random(seed)
    lines = []
    for _ in range(count):
        parts = []
        for n in range(0, 2 * rng.randint(1, 4), 2):
            a, b = f"vq{n}", f"vq{n + 1}"
            value = rng.choice(
                (a, f"{a}-{b}_x", f"'{a} {b}'", f'"{a} {b}"', "{" + f"{a} {b}" + "}")
                + (f"'{a} {b}", f'"{a}', f"{a},{b}", f"'{a}'", f"{a}={b}", f"{a}:{b}")
                + ("{" + f"{a}' {b}" + "}", f'"{a}\' {b}"', f"'{a} {b}='", f"pg://u:{a}'{b}@h")
            )
            label = rng.choice(_LABELS)
            assign = " " if label == "Bearer" else rng.choice(_ASSIGNMENTS)
            parts.append(f"{label}{assign}{value}")
            parts.append(rng.choice(_SEPARATORS))
        lines.append("".join(parts[:-1]))
    return lines


_ATOM = re.compile(r"vq\d+(?!\d)")


def _prints(atom: str, text: str) -> bool:
    return re.search(re.escape(atom) + r"(?!\d)", text) is not None


def _reading_before(monkeypatch: pytest.MonkeyPatch) -> None:
    """The module as it read before this step: each label pattern through ``_pre_token_key``, and
    no line sent to the token-key union."""
    for name in ("_MEFOR_SECRET", "_BEARER", "_AUTH_SCHEME", "_CREDENTIAL_KV", "_KEY_MATERIAL"):
        monkeypatch.setattr(scrub_mod, name, scrub_mod._pre_token_key(getattr(scrub_mod, name)))
    monkeypatch.setattr(scrub_mod, "_reads_token_key", lambda text: False)


def _differential(
    monkeypatch: pytest.MonkeyPatch,
    corpus: list[str],
    shipped: Callable[[pytest.MonkeyPatch], None],
) -> tuple[list[str], int]:
    """``(atoms the reading ``shipped`` sets up prints and the reading before hid, count the other
    way)``."""
    with monkeypatch.context() as patch:
        shipped(patch)
        new = {name: [apply(line) for line in corpus] for name, apply in _SURFACES}
    with monkeypatch.context() as patch:
        _reading_before(patch)
        old = {name: [apply(line) for line in corpus] for name, apply in _SURFACES}
    newly: list[str] = []
    hidden = 0
    for name, _apply in _SURFACES:
        for line, before, after in zip(corpus, old[name], new[name], strict=True):
            for atom in set(_ATOM.findall(line)):
                if _prints(atom, after) and not _prints(atom, before):
                    newly.append(f"{name}: {atom} in {line!r} -> {after!r}")
                hidden += _prints(atom, before) and not _prints(atom, after)
    return newly, hidden


def test_no_surface_prints_a_value_the_reading_before_hid(monkeypatch: pytest.MonkeyPatch) -> None:
    """On 3,000 label-dense lines, on all three surfaces. A wider run of the same idea, 80,000 lines
    on two seeds with escaped quotes, deep labels and bare tokens mixed in, printed none either, and
    hid about 23,000 atoms the reading before printed (measured 2026-12-01). Not a proof over all
    text: a later pass reads this module's output, and the union guards only that output."""
    newly, hidden = _differential(monkeypatch, _lines(3000, 3038), lambda patch: None)
    assert not newly, f"{len(newly)} value atoms newly printed, first: {newly[:3]}"
    assert hidden > 0, "the new reading hid nothing the old printed, so nothing was compared"


def test_the_differential_sees_the_reading_applied_without_its_union(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """THE POSITIVE CONTROL. The same reading applied alone, with no union, is the trade the earlier
    Builder measured; the differential above must see it print a value."""

    def alone(patch: pytest.MonkeyPatch) -> None:
        patch.setattr(scrub_mod, "_reads_token_key", lambda text: False)

    newly, _hidden = _differential(monkeypatch, _lines(3000, 3038), alone)
    assert newly, "with the union taken out the differential found nothing, so it cannot see one"


#: The span and growth bound the module's other growth arms use: 8x the length, linear near 8.
#: Both ends under ``secretscrub._SETTLE_MAX_CHARS``, so the long end still runs the settle checks.
_SPAN = (1000, 8000)
_MAX_GROWTH = 24.0


def test_the_token_key_union_grows_linearly_in_line_length() -> None:
    """Three traced readings run on a line the probe admits, on text an attacker can influence: a
    line of nothing but quoted token keys, so every reading has a match per key to trace, and one
    long value under one."""
    for shape, build in (
        ("many keys", lambda n: "'token'=b;" * (n // 10)),
        ("long value", lambda n: "'session'=" + "pS" * (n // 2) + '"'),
    ):
        growth = _growth_between(scrub_credentials, build(_SPAN[0]), build(_SPAN[1]), rounds=5)
        assert growth < _MAX_GROWTH, f"the union on {shape} grew {growth:.1f}x for 8x the length"
