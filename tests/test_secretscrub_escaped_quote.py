# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #6297: a backslash-escaped quote in a credential value, or a JSON document nested inside
a JSON string, no longer prints the value.

Two shapes printed: ``{"password": "ab\\"cd<V>"}`` printed the tail after the escaped quote, since
the double-quoted value stopped at it, and ``{"cfg": "{\\"password\\": \\"<V>\\"}"}`` printed whole,
since no label pattern read ``password\\"`` as a label or ``\\"<V>\\"`` as a value. The double-quoted
value now takes a backslash and the character after it as one unit, the label head takes an escaped
quote, and an escaped quote opens a value. These readings apply only under
:func:`messagefoundry.secretscrub._token_key_union`, which keeps a character only where the reading
before printed it too.

ONE SHAPE STILL PRINTS, IN THE SUPPORT BUNDLE ONLY: the first, an escaped quote inside a plain
double-quoted value. The bundle's own copy of the value patterns in
:mod:`messagefoundry.support.redact` runs first and hides only ``"ab\\"``, so the shared scrub never
sees the tail. Giving that copy the same escape unit hid it, and on 80,000 label-dense lines printed
37 atoms the bundle hid before (measured 2026-12-01), so the copy is unchanged. And on a line where
the escape readings would make the bundle print a word its reading without them hid,
``redact_log_line`` keeps that reading without them, so on that line a nested JSON value prints in
the bundle, as it did before this change.

Every value here is synthetic, joined from parts so no credential-shaped literal sits in this
file."""

from __future__ import annotations

import random
import re
from collections.abc import Callable
from functools import partial

import pytest

from messagefoundry import secretscrub as scrub_mod
from messagefoundry.secretscrub import scrub_credentials
from messagefoundry.support.redact import redact_log_line
from tests._growth import _growth_between
from tests.test_secretscrub_quoted_token_key import (
    _MAX_GROWTH,
    _SPAN,
    _SURFACES,
    _differential,
    _through_the_chain,
)

_VALUE = "".join(("Zq", "7K", "v9", "Wm"))
_LABELS = ("password", "private_key", "client_secret", "token", "api_key")


@pytest.mark.parametrize("label", _LABELS)
@pytest.mark.parametrize(
    "shape",
    (
        '{{"{label}": "{value}"}}',
        '{{"cfg": "{{\\"{label}\\": \\"{value}\\"}}"}}',
        '{{"cfg": "{{\\"{label}\\": \\"ab\\\\\\"{value}\\"}}"}}',
        '{{"cfg": "{{\\"{label}\\":\\"{value}\\", \\"user\\": \\"bob\\"}}"}}',
    ),
    ids=("plain", "nested", "nested-escaped-quote-inside", "nested-then-a-sibling"),
)
def test_a_value_in_a_nested_json_string_is_hidden_on_every_surface(shape: str, label: str) -> None:
    """Failed before this change on every surface for the nested shapes, which printed the value
    whole. The plain shape is the control: it was hidden before and still is."""
    line = shape.format(label=label, value=_VALUE)
    assert len(_SURFACES) >= 3
    printed = [name for name, apply in _SURFACES if _VALUE in apply(line)]
    assert not printed, (line, printed)


@pytest.mark.parametrize("label", ("password", "private_key", "client_secret"))
@pytest.mark.parametrize(
    "shape", ('{{"{label}": "ab\\"cd{value}"}}', '{label}="ab\\"cd{value}"'), ids=("json", "kv")
)
def test_an_escaped_quote_inside_a_value_does_not_end_it(shape: str, label: str) -> None:
    """Failed before this change on both surfaces: the value stopped at the escaped quote and the
    tail printed. The support bundle still prints it; the module docstring says why."""
    line = shape.format(label=label, value=_VALUE)
    for name, apply in (("scrub_credentials", scrub_credentials), ("chain", _through_the_chain)):
        assert _VALUE not in apply(line), (name, line, apply(line))


def test_the_text_after_an_escaped_value_survives() -> None:
    """An escaped backslash closes the value at the quote after it, and a nested sibling key after
    the value is left alone."""
    assert scrub_credentials('{"password": "ab\\\\", "user": "bob"}').endswith('"user": "bob"}')
    nested = '{"cfg": "{\\"password\\": \\"' + _VALUE + '\\", \\"user\\": \\"bob\\"}"}'
    assert '\\"user\\": \\"bob\\"' in scrub_credentials(nested)


def _bundle_run_ons() -> tuple[str, ...]:
    from tests.test_secretscrub_bare_token import _JWE, _TOKENS

    run_on = "MEFOR_D:\\\"''"
    return (
        "password='bearer vq2 vq3'&" + run_on + _JWE + ';password = {vq4}Ck2_-token\\" = \\"vq6\\"',
        'failed token="basic vq2 vq3"+api_key\\"='
        + _TOKENS["github-classic"]
        + '_password=vq4,Ck2;secret\'="vq6 vq7",vq8',
        "upstream rejected auth: digest vq2, nc=vq3;password={}Ck2-password\\': b'vq6 vq7'",
        'token="basic vq2"-' + _TOKENS["gitlab"] + ';password=vq4,Ck2-secret\\": \\"vq6\\" vq7',
        "failed " + _JWE + ';secret\': {vq2}Ck2_-secret\\" = "vq4 vq5"',
    )


@pytest.mark.parametrize("at", range(5))
def test_the_bundle_prints_no_word_its_reading_without_the_escapes_hid(at: int) -> None:
    """Failed on round four of this change: a run-on value met a later label holding an escaped
    quote, the bundle's own first layer and member mask read the label the escape reading wrote,
    and ``Ck2`` printed, which ``origin/main``'s bundle hid. ``redact_log_line`` now keeps the
    reading without the escapes where the escape reading prints a value word it hid, label words
    and label prefixes left out of that count; a label prefix it hid is masked in the escape
    reading instead. A value word spelled as a label word is not compared, a known miss."""
    line = _bundle_run_ons()[at]
    assert "Ck2" not in redact_log_line(line), (line, redact_log_line(line))


def test_a_label_word_alone_does_not_send_the_bundle_to_the_reading_without_escapes() -> None:
    """Failed on round five's first commit: the escape reading printed the label ``session``,
    which the reading without it masked, so the bundle kept that reading and printed ``Ck2``, which
    the escape reading and ``scrub_credentials`` hide (code review, round five)."""
    from tests.test_secretscrub_bare_token import _TOKENS

    line = "failed " + _TOKENS["github-classic"] + ';password=vq4,vq5 session\\" = \\"Ck2\\"'
    assert "Ck2" not in scrub_credentials(line)
    assert "Ck2" not in redact_log_line(line), redact_log_line(line)


def test_a_prefixed_label_word_does_not_send_the_bundle_to_the_reading_without_escapes() -> None:
    """Failed on round five's second commit: the prefix ``client`` of a label the escape reading
    wrote counted as a printed value word, and the bundle printed ``Ck2``."""
    line = 'failed ;password=vq4,vq5 client_secret\\" = \\"Ck2\\"'
    assert "Ck2" not in redact_log_line(line), redact_log_line(line)


@pytest.mark.parametrize("glue", ["_", "."])
@pytest.mark.parametrize(("label", "sep"), [("token", " = "), ("secret", ":"), ("password", "=")])
def test_an_atom_the_escape_reading_made_a_label_prefix_stays_hidden(
    glue: str, label: str, sep: str
) -> None:
    """Failed on 4b6657994f0 (Lander hold on PR 3543, item 1): the escape reading wrote ``Ck2``
    as the prefix of a label, _value_words left a prefix word out, so the bundle kept that reading
    and printed ``Ck2``, which the reading without the escapes masked. The reading without them
    prints ``vq6`` here, so neither reading alone hides both."""
    line = ";pwd=A,B pwd={}Ck2" + glue + label + '\\"' + sep + '\\"vq6\\"'
    out = redact_log_line(line)
    assert "Ck2" not in out, (line, out)
    assert "vq6" not in out, (line, out)


@pytest.mark.parametrize(
    ("line", "atoms"),
    [
        (';pwd=A,B \\tFn4-Fn4.secret\\":\\"Ek5\\"secret\\"=', ("Fn4", "Ek5")),
        ('pwd={};pwd=A,B  \\nvq6_vq6_password\\"=\\"Ek5\\"', ("vq6", "Ek5")),
        (';pwd=A,B pwd={}\\nCk2_token\\" = \\"vq6\\"', ("Ck2", "vq6")),
    ],
)
def test_a_label_prefix_after_an_escape_is_masked_too(line: str, atoms: tuple[str, ...]) -> None:
    """Failed on this repair's first commit (code review): the mask matched raw word runs, which
    read ``\\tFn4`` as ``tFn4`` where ``_words`` reads ``Fn4``, so a copy after an escape printed;
    and the prefix reading did too, so ``\\nCk2_token`` sent the line to the reading without the
    escapes, which printed ``vq6``. Both now read an escape as a break."""
    assert len(atoms) >= 2
    out = redact_log_line(line)
    printed = [atom for atom in atoms if atom in out]
    assert not printed, (line, out)


# --- The differential: on a generated corpus, no surface prints a value the reading before hid --

_ESCAPED_LABELS = (
    *('\\"password\\"', '\\"token\\"', '\\"private_key\\"', '\\"session\\"', '"secret"'),
    *("password", "token", "'api_key'", '"authorization"', "MEFOR_A", "client_secret\\"),
)
_ESCAPED_ASSIGNMENTS = (": ", "=", ":", " = ", "=Bearer ", ': \\"', '\\":')
_ESCAPED_SEPARATORS = (", ", ";", "&", " ", "}", "\\n", '\\"', "|", "\\\\", "/")


def _escaped_lines(count: int, seed: int) -> list[str]:
    """``count`` lines of one to four label, assignment, value units dense with escaped quotes and
    backslashes, with ``vq`` atoms as values."""
    rng = random.Random(seed)
    lines = []
    for _ in range(count):
        parts = []
        for n in range(0, 2 * rng.randint(1, 4), 2):
            a, b = f"vq{n}", f"vq{n + 1}"
            value = rng.choice(
                (f'"{a}\\"{b}"', f'\\"{a} {b}\\"', f'\\"{a}\\\\\\"{b}\\"', f'"{a}\\\\"', f"{a}")
                + (f'"{a} \\" {b}"', f"'{a}\\'{b}'", f'\\"{a}', f'"{a}\\', f'{{{a}\\"{b}}}')
                + (f'"{a}"', f"'{a} {b}'", f'\\\\"{a}"')
            )
            parts.append(f"{rng.choice(_ESCAPED_LABELS)}{rng.choice(_ESCAPED_ASSIGNMENTS)}{value}")
            parts.append(rng.choice(_ESCAPED_SEPARATORS))
        lines.append("".join(parts[:-1]))
    return lines


def test_no_surface_prints_a_value_the_reading_before_hid(monkeypatch: pytest.MonkeyPatch) -> None:
    """On 3,000 lines dense with escaped quotes, on all three surfaces. A wider run, 80,000
    label-dense lines on two seeds with escaped quotes mixed in, printed none either (measured
    2026-12-01). Not a proof over all text: a later pass reads this module's output."""
    newly, hidden = _differential(monkeypatch, _escaped_lines(3000, 6297), lambda patch: None)
    assert not newly, f"{len(newly)} value atoms newly printed, first: {newly[:3]}"
    assert hidden > 0, "the new reading hid nothing the old printed, so nothing was compared"


def test_the_differential_sees_the_escape_forms_applied_without_their_union(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """THE POSITIVE CONTROL. The escape forms applied alone, with no union, print a value the
    reading before hid (10 atoms on this corpus, measured 2026-12-01); the differential above must
    see that, or its clean result says nothing."""

    def alone(patch: pytest.MonkeyPatch) -> None:
        patch.setattr(scrub_mod, "_reads_token_key", lambda text: False)

    newly, _hidden = _differential(monkeypatch, _escaped_lines(3000, 6297), alone)
    assert newly, "with the union taken out the differential found nothing, so it cannot see one"


def test_a_line_the_probe_refuses_reads_the_same_without_the_escape_forms() -> None:
    """``_one_reading`` takes the union only on a line ``_reads_token_key`` admits, which is safe
    only if every pattern reads a refused line the same with the escape forms and without them.
    Checked on every refused line of the escape-dense corpus, with the quotes stripped from part of
    it so the probe refuses some lines that still hold a backslash."""
    corpus = _escaped_lines(3000, 62)
    corpus += [line.replace('"', "").replace("'", "") for line in corpus[:1000]]
    refused = [line for line in corpus if not scrub_mod._reads_token_key(line)]
    assert sum("\\" in line for line in refused) > 200, len(refused)

    def before_sub(
        pattern: re.Pattern[str], repl: Callable[[re.Match[str]], str], text: str, _t: object
    ) -> str:
        return scrub_mod._pre_token_key(pattern).sub(repl, text)

    placeholder = scrub_mod.CREDENTIAL_PLACEHOLDER
    for line in refused:
        assert scrub_mod._run(line, placeholder, None) == scrub_mod._run(
            line, placeholder, None, before_sub
        ), line


@pytest.mark.parametrize("name", ("_BEARER", "_CREDENTIAL_KV", "_KEY_MATERIAL", "_MEFOR_SECRET"))
def test_no_late_reading_survives_either_reading_before(name: str) -> None:
    """Each swap in ``_LATE_FRAGMENTS`` is a plain string replace, so a fragment moved or reordered
    in a pattern would silently stay in the readings the union compares against. Every fragment the
    shipped pattern holds must be gone from both readings before."""
    pattern: re.Pattern[str] = getattr(scrub_mod, name)
    for before in (scrub_mod._pre_token_key(pattern), scrub_mod._pre_camel(pattern)):
        for fragment, _plain in scrub_mod._LATE_FRAGMENTS:
            if fragment != _plain:
                assert fragment not in before.pattern, (name, fragment)


#: The patterns BACKLOG #6297 widened.
_WIDENED = ("_CREDENTIAL_KV", "_KEY_MATERIAL", "_BEARER")


def _runs(head: str, unit: str) -> Callable[[int], str]:
    return lambda n: head + unit * (n // len(unit))


@pytest.mark.parametrize(
    ("shape", "build"),
    (
        ("escape pairs, never closed", _runs('{"password": "', "a\\b")),
        ("escaped quotes, never closed", _runs('{"password": "', 'a\\"')),
        ("escaped value, never closed", _runs('{"cfg": "{\\"password\\": \\"', "a\\\\b")),
        ("nested escapes, never closed", _runs('password\\": \\"', '\\\\\\"a')),
        ("escaped labels", _runs("", 'password\\":\\"a\\",')),
        ("backslash run after a label", _runs('token="', "\\")),
    ),
)
def test_the_escape_readings_grow_linearly_in_line_length(
    shape: str, build: Callable[[int], str]
) -> None:
    """On text an attacker can influence: each shape walks the escape unit across the whole line,
    on the shared scrub (which runs the union) and on each widened pattern alone."""
    short, long = build(_SPAN[0]), build(_SPAN[1])
    subjects: list[tuple[str, Callable[[str], object]]] = [
        ("scrub_credentials", scrub_credentials),
        *((name, partial(getattr(scrub_mod, name).sub, "x")) for name in _WIDENED),
        ("the support bundle", redact_log_line),
    ]
    for subject, call in subjects:
        growth = _growth_between(call, short, long, rounds=5)
        assert growth < _MAX_GROWTH, f"{subject} on {shape} grew {growth:.1f}x"
