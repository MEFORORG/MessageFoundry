# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #6131: a self-identifying token with no label in front of it, a three-segment JWT, a
HashiCorp Vault token or a GitHub, GitLab or Slack token, is hidden by the credential scrub.

Every pattern in :mod:`messagefoundry.secretscrub` found a credential by its label, and the admission
gate held no word such a token carries, so a library error echoing one bare would print it on every
surface. Each value here is synthetic and built from parts at import time, so no token-shaped literal
sits in this file."""

from __future__ import annotations

import logging
import re
from collections.abc import Callable

import pytest

from messagefoundry import secretscrub as scrub_mod
from messagefoundry.logging_setup import _install_phi_filters, _shipped_reading, sink_readings
from messagefoundry.secretscrub import CREDENTIAL_PLACEHOLDER, scrub_credentials
from messagefoundry.support.redact import redact_log_line
from tests._growth import _growth_between

_B62 = "".join(("Zq7", "Kv9", "Wm3", "Tx5", "Pn2", "Rb8", "Hd4", "Gf6", "Lc1", "Js0", "Yu5", "Ae3"))
_JWT = ".".join(
    (
        "eyJ" + "hbGciOiJIUzI1NiJ9",
        "eyJ" + "zdWIiOiJ6cTd0azQyIn0",
        "sig" + _B62[:24] + "_-x",
    )
)
_TOKENS = {
    "jwt": _JWT,
    "jwt-unsigned": _JWT.rsplit(".", 1)[0] + ".",
    "vault-service": "hv" + "s." + _B62 + "_-" + _B62[:10],
    "vault-batch": "hv" + "b." + _B62,
    "github-classic": "gh" + "p_" + _B62[:36],
    "github-oauth": "gh" + "o_" + _B62[:36],
    "github-fine-grained": "github" + "_pat_" + _B62[:22] + "_" + _B62[:30] + _B62[:29],
    "gitlab": "gl" + "pat-" + _B62[:20],
    "slack": "xo" + "xb-" + "1234-" + _B62[:24],
}
#: A five-segment JWE, hidden whole; ``secretscrub._BARE_TOKEN`` says which JWE shapes print.
_JWE = _JWT + ".ct" + _B62[:12] + ".tag" + _B62[:8]
#: Where a bare token arrives in log text: alone, in prose, after a colon, quoted, in a URL path.
_CONTEXTS = (
    *("{t}", "upstream rejected {t} at login", "detail:{t}", "'{t}'", "GET /cb/{t}?x=1"),
    # Shapes code review (round two) found printing the token: a traceback, a PHI-shaped word on
    # the line, a non-ASCII letter glued on, and a line dense with labels.
    "Traceback (most recent call last):\nRuntimeError: upstream rejected {t}",
    "password=abc on 2026-11-30 rejected {t}",
    "rejected \xe9{t} at login",
    "credential={{vq0' vq1}}=secret=Bearer 'vq2 vq3=';MEFOR_B_PW: \"vq4 vq5\".password={{vq6}}vq7 {t}",
)


def _through_the_chain(text: str) -> str:
    handler = logging.NullHandler()
    _install_phi_filters(handler)
    record = logging.LogRecord("t", logging.ERROR, __file__, 1, "%s", (text,), None)
    assert handler.filter(record)
    return record.getMessage()


_SURFACES: tuple[tuple[str, Callable[[str], str]], ...] = (
    ("scrub_credentials", scrub_credentials),
    ("write-time chain", _through_the_chain),
    ("support bundle", redact_log_line),
)


def _secret_part(name: str, token: str) -> str:
    """The part of ``token`` that must not print: all of it but its well-known prefix."""
    return token[3:] if name.startswith("jwt") else token[5:]


@pytest.mark.parametrize("name", sorted(_TOKENS))
@pytest.mark.parametrize("context", _CONTEXTS)
def test_a_bare_self_identifying_token_is_hidden_on_every_surface(context: str, name: str) -> None:
    """Failed before this change on at least ``scrub_credentials`` and the chain for every token,
    and in the bundle for the GitHub tokens, whose ``_`` keeps the long-base64 sweep from reading
    them. The whole of the part after the prefix is absent, and each dot-separated segment of
    it, not only its head."""
    token = _TOKENS[name]
    line = context.format(t=token)
    secret = _secret_part(name, token)
    pieces = [secret, *(piece for piece in secret.split(".") if len(piece) >= 6)]
    assert len(_SURFACES) >= 3
    printed = [
        (surface, piece)
        for surface, apply in _SURFACES
        for out in (apply(line),)
        for piece in pieces
        if piece in out
    ]
    assert not printed, (line, printed)


def test_a_jwe_is_hidden_whole() -> None:
    """Failed on round four of this change, which capped a JWT at two dots, so the ciphertext and
    tag segments of a five-segment JWE printed. A "." is a stop position now, not an end."""
    line = f"upstream rejected {_JWE} at login"
    segments = _JWE.split(".")
    # The floors: five segments to look for, on every surface, so an empty walk cannot pass.
    assert len(segments) >= 5, segments
    assert len(_SURFACES) >= 3
    for surface, apply in _SURFACES:
        out = apply(line)
        printed = [part[3:] for part in segments if part[3:] in out]
        assert not printed, (surface, out)


#: A JWS with a label glued on by ".", after a label whose value runs into the token: the shape
#: code review (round three) found. With any number of segments the token took ``.secret``, and
#: handlers 2 and 3 printed ``Ck2``, which ``origin/main`` printed on neither (measured
#: 2026-12-01; the scrub, the bundle and handler 1 print it on ``origin/main`` too). The token now
#: stops before the label and takes the "." with it.
_GLUED_LABEL = "MEFOR_DB:\\\"''" + _JWT + ".secret:{}Ck2"


def test_a_label_glued_on_by_a_dot_stays_a_label_on_later_handlers() -> None:
    readings = sink_readings(_GLUED_LABEL)
    assert len(readings) == 3
    later = readings[1:]
    assert len(later) >= 2, readings
    printed = [n for n, out in enumerate(later, start=2) if "Ck2" in out]
    assert not printed, (readings, printed)
    assert "Ck2" not in (_shipped_reading(_GLUED_LABEL) or "")
    # The label survives the token pass on the first handler, so a later one reads it.
    assert CREDENTIAL_PLACEHOLDER + "secret=" in readings[0], readings[0]


_RUN_ON = "MEFOR_D:\\\"''"
#: A label glued on by "_" or "-" after a token a run-on value reaches: the shapes code review
#: (round four) found. The token took the label, and handlers 2 and 3 printed ``Ck2``, which
#: ``origin/main`` printed on neither (measured 2026-12-01 at ``d1e54b8bdcf``).
_GLUED_LABELS = (
    'token="basic vq2 vq3"&' + _RUN_ON + _TOKENS["gitlab"] + "P1_secret': {}Ck2;session\" = {}vq6",
    "failed auth: digest vq2, nc=vq3+" + _RUN_ON + _TOKENS["gitlab"] + "P1_secret'={}Ck2",
    "upstream rejected " + _RUN_ON + _JWT + '-MEFOR_X:\\"Ck2\\" vq5 access_token: \\"vq6\\" vq7',
    # A prefixed label after a GitHub token, whose class holds no "_": round five's first commit
    # left ``_client_secret`` behind the placeholder, where no label pattern reads it.
    _RUN_ON + _TOKENS["github-classic"] + "_client_secret={}Ck2",
    _RUN_ON + _TOKENS["github-classic"] + "_db_password={}Ck2",
)


@pytest.mark.parametrize(
    "line",
    _GLUED_LABELS,
    ids=("gitlab-underscore", "gitlab-eq", "jwt-mefor", "github-prefixed", "github-prefixed-2"),
)
def test_a_label_glued_on_by_a_separator_stays_a_label_on_later_handlers(line: str) -> None:
    readings = sink_readings(line)
    later = readings[1:]
    # Handlers 2 and 3 are the ones that printed the label, so both must be read.
    assert len(later) >= 2, readings
    printed = [n for n, out in enumerate(later, start=2) if "Ck2" in out]
    assert not printed, (readings, printed)


@pytest.mark.parametrize(
    ("glued", "kept"),
    (
        (_TOKENS["github-classic"] + "Secret=v", "Secret=v"),
        (_TOKENS["vault-service"] + '_secret\\":\\"v\\"', 'secret\\":\\"v\\"'),
        (_JWT + ".secret: v", "secret: v"),
        (_TOKENS["slack"] + "-MEFOR_X=v", "MEFOR_X=v"),
    ),
    ids=("camel", "escaped-quote", "dotted", "mefor"),
)
def test_a_token_stops_before_a_glued_label(glued: str, kept: str) -> None:
    """Failed on round four for the camelCase, escaped-quote and MEFOR_ shapes, which the token
    took whole. The separator goes with the token, so the label starts at a word boundary."""
    out = scrub_mod._BARE_TOKEN.sub(scrub_mod._bare_token_repl("<p>"), glued)
    assert out == "<p>" + kept, out


def test_a_token_a_glued_label_cuts_below_its_minimum_is_not_read() -> None:
    """A GitHub token of 30 characters with ``Secret`` glued on: round four read the 36 as one
    token. Cut at the label, it is too short to be one, so it prints as it did before the pass."""
    line = "gh" + "p_" + _B62[:30] + "Secret=v"
    assert scrub_mod._BARE_TOKEN.search(line) is None


def test_an_underscore_label_the_label_patterns_never_read_stays_unread() -> None:
    """In ``eyJ<h>.<p>._access_token=`` no label pattern reads ``access_token``: its "_" follows a
    ".", so no prefix segment reaches it. The placeholder keeps the "_", so ``token=`` is not read
    either (code review, round five of this change)."""
    head = _JWT.rsplit(".", 1)[0] + "."
    out = scrub_mod._BARE_TOKEN.sub(scrub_mod._bare_token_repl("<p>"), head + "_access_token=v")
    assert out == "<p>_token=v", out
    glued = _TOKENS["gitlab"] + "_token=v"
    assert scrub_mod._BARE_TOKEN.sub(scrub_mod._bare_token_repl("<p>"), glued) == "<p>token=v"


@pytest.mark.parametrize(
    ("text", "out"),
    (
        (_TOKENS["github-classic"] + "_client_secret=v", "<p>client_secret=v"),
        (_TOKENS["github-classic"] + "_MEFOR_X=v", "<p>_MEFOR_X=v"),
        (f"token {_JWT}. Next", "token <p>. Next"),
        (f"see {_JWT}...", "see <p>..."),
    ),
    ids=("prefixed-label", "mefor-unread", "full-stop", "ellipsis"),
)
def test_what_the_token_leaves_after_it(text: str, out: str) -> None:
    """A prefixed label keeps its prefix and loses the "_" before it, so it reads; a ``MEFOR_``
    name glued on by "_", which ``_MEFOR_SECRET`` never read, keeps the "_"; a "." no token
    character follows stays out of a JWT (code review, round five of this change)."""
    assert scrub_mod._BARE_TOKEN.sub(scrub_mod._bare_token_repl("<p>"), text) == out


def test_the_escape_switch_keeps_what_the_passes_find_by_identity() -> None:
    """``without_escape_readings`` applies ``_pre_escape``'s form of each pattern. The key-block
    pass and the member masks are found by identity, so they must hold no escape fragment, and each
    tailed pattern's form must still hold its tails, or a strip of them would change nothing
    unseen."""
    for pattern in (
        scrub_mod._PRIVATE_KEY_BLOCK,
        scrub_mod._CONNECTION_STRING_MEMBER,
        scrub_mod._CONNECTION_STRING_FIRST_MEMBER,
    ):
        assert scrub_mod._pre_escape(pattern) is pattern
    tailed = (scrub_mod._BEARER, scrub_mod._MEFOR_SECRET, scrub_mod._CREDENTIAL_KV)
    for pattern in (*tailed, scrub_mod._KEY_MATERIAL):
        swapped = scrub_mod._pre_escape(pattern)
        for fragment in scrub_mod._SHIPPED_TAILS[id(pattern)]:
            assert fragment in swapped.pattern, fragment[:40]
    assert any(scrub_mod._pre_escape(p) is not p for p in tailed), "the switch changes nothing"


def test_the_stop_words_are_the_label_families() -> None:
    """``_BARE_STOP_WORDS`` is written out for the ReDoS scan; this holds it to the lists."""
    words = scrub_mod._BARE_STOP_WORDS.removeprefix("(?i:").removesuffix(")").split("|")
    expected = scrub_mod._CREDENTIAL_WORDS + scrub_mod._TOKEN_WORDS + scrub_mod._KEY_LABEL_WORDS
    assert sorted(words) == sorted(re.escape(word) for word in expected)


def test_a_jws_is_still_hidden_whole() -> None:
    """A three-segment JWS is hidden whole, the label glued after it left in place, on every
    surface."""
    segments = _JWT.split(".")
    # The floors: three segments to look for, on every surface, so an empty walk cannot pass.
    assert len(segments) >= 3, segments
    assert len(_SURFACES) >= 3
    for surface, apply in _SURFACES:
        out = apply(_GLUED_LABEL)
        printed = [part for part in segments if part[3:] in out]
        assert not printed, (surface, out)
        assert "secret" in out, (surface, out)
    out = scrub_credentials(f"upstream rejected {_JWT}")
    assert out == f"upstream rejected {CREDENTIAL_PLACEHOLDER}", out


#: A JWS whose header segment is 36 characters, past the support bundle's 24-character base64
#: sweep, and whose payload and signature are shorter than that sweep reads.
_LONG_HEADER_JWT = ".".join(
    ("eyJ" + "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", "eyJ" + "zdWIiOiJ6cSJ9", "sig" + _B62[:13])
)


@pytest.mark.parametrize(
    "line",
    [
        "upstream rejected {} at login",
        "2026-12-02 10:00:00 WARNING upstream rejected {}",
        "user=bob password=b'v w' upstream rejected {}",
    ],
    ids=["plain", "timestamped", "beside-a-masked-tail"],
)
def test_a_jws_with_a_long_header_is_hidden_whole_on_the_support_bundle(line: str) -> None:
    """The bundle's long-base64 sweep ran before the bare-token pass, so it hid a header of 24 or
    more characters alone, and the pass no longer read what was left as a token: the payload and
    signature printed. Every segment must be gone."""
    segments = _LONG_HEADER_JWT.split(".")
    # The floor: three segments to look for, so an empty walk cannot pass.
    assert len(segments) >= 3, segments
    assert len(segments[0]) == 36 and all(len(part) < 24 for part in segments[1:]), segments
    # The positive control: every segment is in the line before redaction, so the check below
    # finds a segment the redaction leaves.
    raw = line.format(_LONG_HEADER_JWT)
    assert all(part in raw for part in segments), raw
    out = redact_log_line(raw)
    printed = [part for part in segments if part in out]
    assert not printed, out
    # The floor: the line is still there, with the token's placeholder in it.
    assert "upstream rejected" in out and "[REDACTED]" in out, out


def test_base64_glued_on_a_long_header_jws_stays_hidden_on_the_support_bundle() -> None:
    """Base64 glued on before the token by ``+`` or ``/``, too short for the sweep alone, was
    hidden as one run with the token's header; hiding the token too must not print it."""
    glued = "Ab3/Cd4+" + _LONG_HEADER_JWT
    out = redact_log_line(f"upstream rejected {glued} at login")
    assert not [word for word in ("Ab3", "Cd4") if word in out], out
    assert not [part for part in _LONG_HEADER_JWT.split(".") if part in out], out
    assert out.startswith("upstream rejected ") and out.endswith(" at login"), out


def test_the_text_around_a_bare_token_survives() -> None:
    out = scrub_credentials(f"upstream rejected {_JWT} at login")
    assert out == f"upstream rejected {CREDENTIAL_PLACEHOLDER} at login", out


#: Text that looks a little like a token and is not one, which must pass untouched: prose, a dotted
#: identifier and a path holding one of the prefixes, a version string, a short prefixed word, a
#: base64 file name with one dot, and a prefix glued inside a longer word.
_NOT_TOKENS = (
    "the eyJ prefix marks a JWT header",
    "loaded com.example.eyJunk.Widget from the jar",
    "/data/eyJhbGciOiJIUzI1NiJ9.json",
    "engine 1.2.3 started on eyJ-host",
    "hvs.short is not a vault token",
    "the hvs.toggle setting is on",
    "ghp_short and gho_ are prefixes only",
    "xoxb- is a Slack bot prefix",
    "a glpat- token goes in the header",
    "mygithub_pat_settings and theghp_" + _B62[:36] + " stay",
    "run abc" + _B62[:36] + " finished",
)


@pytest.mark.parametrize("line", _NOT_TOKENS)
def test_text_that_only_looks_like_a_token_is_left_alone(line: str) -> None:
    assert scrub_credentials(line) == line


#: The span and growth bound the module's other growth arms use: 8x the length, linear near 8.
#: Both ends under ``secretscrub._SETTLE_MAX_CHARS``, so the long end settles in every pass.
_SPAN = (1000, 8000)
_MAX_GROWTH = 24.0


def _runs(unit: str) -> Callable[[int], str]:
    return lambda n: (unit * (n // len(unit) + 1))[:n]


def test_the_bare_token_pattern_grows_linearly_in_line_length() -> None:
    """The pattern runs on text an attacker can influence. Each shape is built so that a start
    without the anchor would walk to the end of the run and fail: a hyphenated run of JWT headers
    with no dot, a run of short dotted ``eyJ`` segments, a Vault prefix run, and a GitHub run too
    short at every start. THE POSITIVE CONTROL is the same pattern with its leading anchor removed,
    on the hyphenated run, which must grow quadratically, or this box cannot tell the two apart."""
    shipped = scrub_mod._BARE_TOKEN
    for shape, build in (
        ("hyphenated headers", _runs("eyJabcdefgh-")),
        ("dotted segments", _runs("eyJabcdefgh.x.")),
        ("vault prefixes", _runs("hvs.ab")),
        ("github prefixes", _runs("ghp_ab")),
        ("glued base64 tail", lambda n: "hvs." + "A" * 24 + _runs("/ab+cd=")(n)),
    ):
        growth = _growth_between(
            lambda text: shipped.sub("x", text), build(_SPAN[0]), build(_SPAN[1]), rounds=5
        )
        assert growth < _MAX_GROWTH, f"{shape} grew {growth:.1f}x for 8x the length"
        whole = _growth_between(scrub_credentials, build(_SPAN[0]), build(_SPAN[1]), rounds=5)
        assert whole < _MAX_GROWTH, f"scrub_credentials on {shape} grew {whole:.1f}x"
    anchor = scrub_mod._BARE_RUN_ANCHOR
    assert anchor in shipped.pattern
    control = re.compile(shipped.pattern.replace(anchor, ""), shipped.flags)
    control_growth = _growth_between(
        lambda text: control.sub("x", text),
        _runs("eyJabcdefgh-")(512),
        _runs("eyJabcdefgh-")(4096),
        rounds=5,
    )
    assert control_growth > _MAX_GROWTH, (
        f"the unanchored control grew only {control_growth:.1f}x, so this box cannot tell"
    )


# --- The differential: no surface prints a value the reading without the pass hid ---------------


def _token_lines(count: int, seed: int) -> list[str]:
    """Label-dense lines from the quoted-token-key corpus, each with bare tokens glued on, quoted
    or standing beside a label, so a token meets a label pass and a masked tail."""
    import random

    from tests.test_secretscrub_quoted_token_key import _lines

    rng = random.Random(seed)
    tokens = sorted((*_TOKENS.values(), _JWE))
    glue = ("{t} ", "b'{t}' ", "{t}_", "{t}-", "{t}=", "'{t}'", "{t};", "{t}\n", " {t}")
    out = []
    for line in _lines(count, seed):
        at = rng.randrange(len(line) + 1)
        out.append(line[:at] + rng.choice(glue).format(t=rng.choice(tokens)) + line[at:])
    return out


def _without_the_pass(patch: pytest.MonkeyPatch) -> None:
    from messagefoundry.support import redact as redact_mod

    patch.setattr(scrub_mod, "_hide_bare_tokens", lambda out, *a, **k: out)
    patch.setattr(redact_mod, "_BARE_TOKEN", re.compile(r"(?!)"))


def test_no_surface_prints_a_value_the_reading_without_the_pass_hid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """On 2,000 lines, on scrub, the chain's first and third handlers and the bundle. Code review
    found the pass, then run inside every reading, printing what the masked tails' control and the
    unions hid; ``secretscrub._hide_bare_tokens`` says how."""
    from tests.test_secretscrub_quoted_token_key import _ATOM, _SURFACES, _prints

    corpus = _token_lines(2000, 6131)
    assert len(_SURFACES) >= 4
    with monkeypatch.context() as patch:
        _without_the_pass(patch)
        before = {name: [apply(line) for line in corpus] for name, apply in _SURFACES}
    newly = [
        f"{name}: {atom} in {line!r} -> {after!r}"
        for name, apply in _SURFACES
        for line, old in zip(corpus, before[name], strict=True)
        for after in (apply(line),)
        for atom in set(_ATOM.findall(line))
        if _prints(atom, after) and not _prints(atom, old)
    ]
    assert not newly, f"{len(newly)} value atoms newly printed, first: {newly[:3]}"


def test_the_bare_differential_sees_the_pass_without_its_settle_check(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """THE POSITIVE CONTROL. With ``_settled_before`` reading nothing past the first pass, so the
    settle checks compare one pass only, the pass prints a value a later handler hid without it;
    the differential above must see that, or its clean result says nothing."""
    from tests.test_secretscrub_quoted_token_key import _ATOM, _SURFACES, _prints

    corpus = _token_lines(2000, 6131)
    with monkeypatch.context() as patch:
        _without_the_pass(patch)
        before = {name: [apply(line) for line in corpus] for name, apply in _SURFACES}
    monkeypatch.setattr(scrub_mod, "_settled_before", lambda text, *a, **k: text)
    newly = [
        atom
        for name, apply in _SURFACES
        for line, old in zip(corpus, before[name], strict=True)
        for after in (apply(line),)
        for atom in set(_ATOM.findall(line))
        if _prints(atom, after) and not _prints(atom, old)
    ]
    assert newly, "with the settle check out the differential found nothing, so it cannot see one"


@pytest.mark.parametrize(
    "glued",
    (_TOKENS["github-classic"] + "Secret=v", _TOKENS["gitlab"] + "Token=abc"),
    ids=("github", "gitlab"),
)
def test_a_token_cut_at_a_capital_is_still_hidden(glued: str) -> None:
    """Failed on round five's second commit: the settle check counted the label word the capital
    stop left standing alone as newly printed, fell back, and the whole token printed."""
    out = scrub_credentials("x " + glued)
    assert glued[6:20] not in out, out
