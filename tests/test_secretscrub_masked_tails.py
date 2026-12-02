# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The masked tails of BACKLOG #5546, #5547, #5548 and #5550: shapes whose value the credential
passes printed, and which each pass now writes back masked, character for character.

Each shape below printed its value on all three surfaces before the tails: ``scrub_credentials``,
``redact_log_line`` and the filter chain ``_install_phi_filters`` installs. The mask-only invariant,
the refused shapes and the guard controls are in ``tests/test_log_redaction_secret_domain.py``,
beside the differential they extend. ``KNOWN_RESIDUALS`` is the exception: shapes that still
print, pinned so a fix reads red. Every value here is synthetic.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable

import pytest

from messagefoundry import secretscrub as scrub_mod
from messagefoundry.logging_setup import _install_phi_filters
from messagefoundry.secretscrub import scrub_credentials
from messagefoundry.support.redact import redact_log_line
from tests._growth import _growth_between
from tests._pem_fixture import b64_run, pem_block, pem_marker


def _through_the_installed_chain(line: str) -> str:
    """``line`` as a record's message through every filter ``_install_phi_filters`` installs."""
    handler = logging.NullHandler()
    _install_phi_filters(handler)
    record = logging.LogRecord("mefor.test", logging.ERROR, __file__, 1, "%s", (line,), None)
    assert handler.filter(record)
    return record.getMessage()


def _through_the_chain_as_a_traceback(line: str) -> str:
    """``line`` as an exception's message, so it reaches the chain as rendered ``exc_text``."""
    handler = logging.NullHandler()
    _install_phi_filters(handler)
    try:
        raise RuntimeError(line)
    except RuntimeError as exc:
        record = logging.LogRecord(
            "mefor.test", logging.ERROR, __file__, 1, "failed", (), (type(exc), exc, None)
        )
    assert handler.filter(record)
    return record.exc_text or ""


SURFACES: tuple[tuple[str, Callable[[str], str]], ...] = (
    ("scrub_credentials", scrub_credentials),
    ("redact_log_line", redact_log_line),
    ("installed chain", _through_the_installed_chain),
    ("chain traceback", _through_the_chain_as_a_traceback),
)

#: A synthetic token68 credential: base64 of no real user or password.
_BASIC = b64_run(1, 18) + "=="
#: A synthetic base64 run for a key body, and a short padded last line that no long-run sweep
#: reaches. Generated, as ``tests/_pem_fixture.py`` says why.
_KEY_LINE = b64_run(2, 70)
_KEY_LAST = b64_run(3, 8) + "=="


def _key_block(words: str, sep: str) -> str:
    return pem_block(f"{words} PRIVATE KEY", sep, _KEY_LINE, _KEY_LINE[::-1], _KEY_LAST)


#: The RFC 7616 section 3.9.1 request header, with the example values replaced by synthetic ones.
_DIGEST = (
    'Authorization: Digest username="zqUserMf", realm="zq-realm@example.invalid", '
    'uri="/zq/index.html", algorithm=SHA-256, nonce="Zq7NonceVal9xLj2Kd", nc=00000001, '
    'cnonce="Zq7CnonceVal4wPm8", qop=auth, response="zq0d1e2a3d4b5e6e7f8a9", '
    'opaque="Zq7OpaqueVal3Hs"'
)

#: Each red shape, with the value atoms none of the surfaces may print.
RED_SHAPES: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("5546-json", '{"Authorization": "Basic ' + _BASIC + '"}', (_BASIC[:-2],)),
    ("5546-dict-repr", "{'Authorization': 'Basic " + _BASIC + "'}", (_BASIC[:-2],)),
    ("5546-bearer", '{"authorization": "Bearer ' + _BASIC + '"}', (_BASIC[:-2],)),
    ("5547-single", "password=b'zqv1 zqv2'", ("zqv1", "zqv2")),
    ("5547-double", 'token=b"zqv1 zqv2"', ("zqv1", "zqv2")),
    ("5547-key", "private_key=b'zqv1 zqv2'", ("zqv1", "zqv2")),
    ("5547-mefor", "MEFOR_STORE_PW=b'zqv1 zqv2'", ("zqv1", "zqv2")),
    (
        "5548-digest",
        _DIGEST,
        ("zqUserMf", "Zq7NonceVal9xLj2Kd", "Zq7CnonceVal4wPm8", "zq0d1e2a3d4b5e6e7f8a9"),
    ),
    ("5550-rsa", _key_block("RSA", "\n"), (_KEY_LINE, _KEY_LINE[::-1], _KEY_LAST[:-2])),
    ("5550-openssh", _key_block("OPENSSH", "\n"), (_KEY_LINE, _KEY_LINE[::-1], _KEY_LAST[:-2])),
    ("5550-rsa-escaped", _key_block("RSA", "\\n"), (_KEY_LINE, _KEY_LINE[::-1], _KEY_LAST[:-2])),
    (
        "5550-openssh-escaped",
        _key_block("OPENSSH", "\\n"),
        (_KEY_LINE, _KEY_LINE[::-1], _KEY_LAST[:-2]),
    ),
)


@pytest.mark.parametrize("surface", SURFACES, ids=[name for name, _ in SURFACES])
@pytest.mark.parametrize(
    ("line", "atoms"), [s[1:] for s in RED_SHAPES], ids=[s[0] for s in RED_SHAPES]
)
def test_no_value_of_a_red_shape_prints(
    line: str, atoms: tuple[str, ...], surface: tuple[str, Callable[[str], str]]
) -> None:
    name, apply = surface
    # An atom the line does not hold could never print, so the absence below would prove nothing.
    assert len(atoms) >= 1
    assert all(atom in line for atom in atoms), (line, atoms)
    out = apply(line)
    printed = [atom for atom in atoms if atom in out]
    assert not printed, f"{name} printed {printed} from {line!r}: {out!r}"


#: The exact write-back, through ``scrub_credentials``: the line keeps its length and its quotes,
#: whitespace and HL7 delimiters, and every other tail character reads "x".
EXACT: tuple[tuple[str, str], ...] = (
    (
        '{"Authorization": "Basic ' + _BASIC + '"}',
        '{"Authorization=<redacted> ' + "x" * len(_BASIC) + '"}',
    ),
    ("password=b'zqv1 zqv2'", "password=<redacted>'xxxx xxxx'"),
    ('token=b"zqv1 zqv2"', 'token=<redacted>"xxxx xxxx"'),
    ("MEFOR_STORE_PW=b'zqv1 zqv2'", "MEFOR_STORE_PW=<redacted>xxxx xxxx'"),
    (
        pem_block("RSA PRIVATE KEY", "\\n", "ab+/cd=="),
        pem_block("RSA PRIVATE KEY", "\\n", "xxxxxxxx"),
    ),
)


@pytest.mark.parametrize(("line", "expected"), EXACT)
def test_the_tail_is_written_back_masked_character_for_character(line: str, expected: str) -> None:
    assert scrub_credentials(line) == expected


#: Blocks that hold no private key, which the key-block pass leaves exactly as it found them.
NOT_A_PRIVATE_KEY = (
    pem_block("CERTIFICATE", "\n", _KEY_LINE),
    pem_block("PUBLIC KEY", "\n", _KEY_LINE),
    pem_block("PGP PRIVATE KEY BLOCK", "\n", _KEY_LINE),
)


@pytest.mark.parametrize("block", NOT_A_PRIVATE_KEY)
def test_a_certificate_or_public_key_block_is_left_alone(block: str) -> None:
    assert scrub_mod.mask_private_key_blocks(block) == block
    assert scrub_credentials(block) == block


def test_a_cut_short_key_block_is_masked_only_to_a_line_boundary() -> None:
    """A block cut off by a driver or a clamp has no END marker. Its whole lines are masked, and a
    last line that does not end where a line ends is left as the text left it."""
    head = pem_marker("BEGIN", "EC PRIVATE KEY") + "\n" + _KEY_LINE + "\n"
    assert (
        scrub_mod.mask_private_key_blocks(head + "Zq7w")
        == head.replace(_KEY_LINE, "x" * len(_KEY_LINE)) + "x" * 4
    )
    cut = head + "Zq7w rest of the line"
    assert scrub_mod.mask_private_key_blocks(cut) == cut.replace(_KEY_LINE, "x" * len(_KEY_LINE))


#: The tail grammar's shapes, each about ``length`` long, built to make its walk run longest.
_TAIL_GROWTH_SHAPES: tuple[Callable[[int], str], ...] = (
    lambda length: '"authorization": "Basic ' + "a." * (length // 2) + "=" * 8,
    lambda length: "password=b'" + "a " * (length // 2),
    lambda length: 'Authorization: Digest username="u"' + ', a="b:c"' * (length // 10) + ";",
    lambda length: pem_marker("BEGIN", "RSA PRIVATE KEY") + "\\nab" * (length // 4) + "==x",
)

#: The bound the timing arms in the secret-domain suite use, for 8x the length.
_MAX_GROWTH = 24.0


def test_the_tails_grow_linearly_in_line_length() -> None:
    """Relative growth, not an absolute budget: each tail's worst walk at 16 KB over its walk at 2 KB,
    for 8x the length, against a backtracking control timed the same way in the same run."""
    for shape in _TAIL_GROWTH_SHAPES:
        growth = _growth_between(scrub_credentials, shape(2048), shape(16384), rounds=5)
        assert growth <= _MAX_GROWTH, f"{shape(24)!r} grew {growth:.1f}x for 8x the length"
    control = re.compile(r"(?:a|\.)*+=(?:(?:a|\.)*)*b")
    control_growth = _growth_between(
        lambda text: control.search(text), "a." * 256, "a." * 2048, rounds=3
    )
    assert control_growth > _MAX_GROWTH, f"the control grew only {control_growth:.1f}x"


# --- The follow-up to round 3 of the review (BACKLOG #5546 to #5550) -------------------------------

#: A tee field holding a control character beside a tail. The field scrub reads without the tails,
#: so its plain result still shows the tail's value, ``v`` and ``w`` or the Digest ``nonce`` and
#: ``response``. The write-time chain masks that value over the raw field, read with its controls
#: as spaces or removed, so the field ships ``[redacted]`` whole rather than show a word the chain
#: hides. Each shipped scrubbed, as the base text, until that check.
_TEE_FIELDS: tuple[str, ...] = (
    "password=b'v\x01w'",
    "user=bob password=b'v w'\x07",
    'Authorization: Digest username="u\x01", nonce="n", response="r"',
)


@pytest.mark.parametrize("value", _TEE_FIELDS)
def test_a_tee_field_with_a_control_and_a_tail_ships_redacted_whole(
    value: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The audit tee's field scrub reads without the tails, so its plain result shows the value a
    tail masks. The chain the handler runs takes the tails, so the field ships ``[redacted]``
    whole rather than a word the chain hides."""
    from messagefoundry.store.audit_tee import _FIELD_REDACTED, _scrub_field

    assert _scrub_field(value) == _FIELD_REDACTED
    assert '"actor": "[redacted]"' in _shipped_tee_line(monkeypatch, {"actor": value})


def test_a_tee_field_whose_encoded_json_hides_more_ships_redacted_whole() -> None:
    """This field was a case of the test above, shipping ``{"Authorization=<redacted> dXNl=="}``,
    until BACKLOG #6297. ``json.dumps`` writes its quotes escaped, and the chain the handler runs
    over that encoded line printed the value whole before then; it now reads the escaped label and
    hides the value. The plain result still shows ``dXNl==``, so the field scrub's own check, that it
    ship no word the chain hides from the encoded line, holds the whole field back. The plain
    result printing that tail is not fixed: the same field single-quoted, which ``json.dumps`` does
    not escape, still ships ``{'Authorization=<redacted> dXNl=='}``."""
    from messagefoundry.store.audit_tee import _FIELD_REDACTED, _scrub_field

    assert _scrub_field('{"Authorization": "Basic dXNl=="}\x01') == _FIELD_REDACTED


#: A field holding a backslash-escaped quote in a value, then a Digest header whose ``response`` and
#: ``nonce`` the write-time chain masks over the raw field. The control is what sends the field
#: through the field scrub; each placement is one the tee would otherwise ship scrubbed.
_ESCAPED_QUOTE_DIGEST = (
    'pwd="Ab3\\"Cd4";Authorization: Digest username="u", response="Rq7Kp2", nonce="Nz8Wd3"'
)


@pytest.mark.parametrize(
    "value",
    [
        _ESCAPED_QUOTE_DIGEST + "\x01",
        "\x01" + _ESCAPED_QUOTE_DIGEST,
        _ESCAPED_QUOTE_DIGEST.replace("username", "\x01username"),
    ],
    ids=["control-last", "control-first", "control-inside"],
)
@pytest.mark.parametrize("field", ["actor", "detail"])
def test_a_tee_field_never_ships_a_word_the_log_chain_hides(
    value: str, field: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Before the escaped-quote reading the field scrub and the chain disagreed on this field, so
    it shipped as ``[redacted]`` whole. Once they agree the field would ship scrubbed, and the
    Digest values the chain masks over the raw field must not ship in the audit record. Read on
    every sink the shipped tee line reaches."""
    from messagefoundry.logging_setup import sink_readings

    line = _shipped_tee_line(monkeypatch, {field: value})
    # The floor: the field ships hidden whole, not the line from before the field scrub.
    assert f'"{field}": "[redacted]' in line, line
    for reading in sink_readings(line):
        assert "Rq7Kp2" not in reading and "Nz8Wd3" not in reading, reading


def test_a_tee_field_ending_in_a_label_still_hides_what_the_chain_hides(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A field ending in a credential label takes the next key into its value on the scrubbed
    line, so hiding the field whole shows that key. The key is no field's text, so the field
    still ships hidden whole rather than with the Digest values (code review of the repair)."""
    from messagefoundry.logging_setup import sink_readings

    actor = 'Authorization: Digest username="u\x01", response="Rq7Kp2", nonce="Nz8Wd3" password='
    line = _shipped_tee_line(monkeypatch, {"actor": actor, "client": "c1"})
    assert '"actor": "[redacted]"' in line and '"client": "c1"' in line, line
    for reading in sink_readings(line):
        assert "Rq7Kp2" not in reading and "Nz8Wd3" not in reading, reading


@pytest.mark.parametrize("glue", ["\x7f", "​", " "])
def test_a_control_outside_c0_does_not_hide_a_tee_field_whole(glue: str) -> None:
    """The chain spells DEL, a zero-width space or a line separator as ``\\uXXXX``, glued to the
    word after it, so read as a word that spelling made ``smith`` look hidden and the field shipped
    whole (code review of the repair). No sink hides ``smith``."""
    from messagefoundry.store.audit_tee import _FIELD_REDACTED, _scrub_field

    out = _scrub_field(f"password=hunter2\x01 bob{glue}smith")
    assert out != _FIELD_REDACTED and "smith" in out and "hunter2" not in out, out


_DIGEST = 'Authorization: Digest username="u", response="Rq7Kp2", nonce="Nz8Wd3"'


def test_a_field_hidden_whole_that_would_show_another_fields_text_ships_scrubbed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """On the scrubbed line, the segment-shaped ``NK1|`` in ``channel_id`` takes the rest of the
    line into one hidden span, the ``detail`` with it. Hiding ``channel_id`` whole ends that span,
    so ``detail``'s ``eyJ`` would show on a sink, and the scrubbed line ships instead. The Digest
    values the chain bar flagged then ship as they did before it, a known residual."""
    from messagefoundry.logging_setup import sink_readings

    fields: dict[str, str | None] = {
        "channel_id": _DIGEST + "\x01" + _DIGEST + "NK1|1|DOE^JANE",
        "client": "password=b'v w'",
        "detail": "secret: token=^ eyJ\x0b token=^ eyJ\x07",
    }
    line = _shipped_tee_line(monkeypatch, fields)
    assert '"channel_id": "Authorization=<redacted>' in line, line
    for reading in sink_readings(line):
        assert "eyJ" not in reading, reading


def test_a_field_hidden_whole_ships_where_the_line_before_the_scrub_would_have(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Where every candidate fails, the line with the barred field hidden whole ships in place of
    the line from before the field scrub, since it shows no word that line hides on any sink."""
    from messagefoundry.logging_setup import sink_readings

    fields: dict[str, str | None] = {
        "actor": " password=" + _DIGEST + "password=b'v w'\x01",
        "client": '"NK1|1|DOE^JANE' + _DIGEST + "\x0b",
    }
    line = _shipped_tee_line(monkeypatch, fields)
    assert '"actor": "[redacted]"' in line, line
    for reading in sink_readings(line):
        assert "Rq7Kp2" not in reading and "Nz8Wd3" not in reading, reading


def _shipped_tee_line(monkeypatch: pytest.MonkeyPatch, fields: dict[str, str | None]) -> str:
    """The tee line ``emit_audit_tee`` hands the audit logger for a record with ``fields``."""
    from messagefoundry.store import audit_tee

    lines: list[str] = []

    class _Capture:
        def info(self, line: str) -> None:
            lines.append(line)

    monkeypatch.setattr(audit_tee, "audit_logger", _Capture())
    monkeypatch.setattr(audit_tee, "ensure_logger_sink", lambda _logger: None)
    record: dict[str, str | None] = {
        "actor": "alice",
        "detail": "ok",
        "client": None,
        "channel_id": None,
        **fields,
    }
    audit_tee.emit_audit_tee(
        action="auth.login_failed",
        ts=1.0,
        row_id=1,
        seq=1,
        row_hash="0" * 64,
        **record,
    )
    (line,) = lines
    return line


def test_the_filter_less_json_formatter_branch_is_mask_only_against_the_phi_pass() -> None:
    """The ``exc_info`` branch of a filter-less ``JsonFormatter`` writes the PHI pass's reading of
    the clamped traceback, or that reading with characters written as "x". It compared the key-block
    mask through credential passes it never runs, which let the masked body keep a "+" and drop a
    placeholder the PHI pass wrote (found by code review)."""
    import json

    from messagefoundry.logging_setup import JsonFormatter
    from messagefoundry.redaction import redact_untrusted

    escaped = "\\n"
    message = (
        "{token:"
        + pem_marker("BEGIN", "PRIVATE KEY")
        + escaped
        + "+19800505"
        + escaped
        + pem_marker("END", "PRIVATE KEY")
    )
    try:
        raise RuntimeError(message)
    except RuntimeError as exc:
        record = logging.LogRecord(
            "mefor.test", logging.ERROR, __file__, 1, "failed", (), (type(exc), exc, None)
        )
    formatter = JsonFormatter()
    shipped = json.loads(formatter.format(record))["exception"]
    assert record.exc_info is not None and record.exc_info[0] is not None
    base = redact_untrusted(formatter.formatException(record.exc_info))
    assert scrub_mod._mask_only(base, shipped), (base[-60:], shipped[-60:])


#: Residual shapes of BACKLOG #5547 and #5548 that ``secretscrub``'s RESIDUALS comment names, with
#: the value atoms each still prints. All but ``5547-colon`` wait on the comparison falling back per
#: tail, which that comment says why. ``5547-colon`` is refused by the grammar itself: the label-head
#: guard keeps ":" out of ``_BYTES_CHARS``.
KNOWN_RESIDUALS: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("5547-padding", "password=b'zqPadVal1=='", ("zqPadVal1",)),
    ("5547-hex-escape", "token=b'zqv1\\x8fzqv2'", ("zqv1", "zqv2")),
    ("5547-colon", "password=b'zqv1:zqv2'", ("zqv1", "zqv2")),
    (
        "5548-dict-repr",
        "{'Authorization': 'Digest username=\"zqUserMf\", response=\"zq0d1e2a3d4b5e6e7f8a9\"'}",
        ("zqUserMf", "zq0d1e2a3d4b5e6e7f8a9"),
    ),
    (
        "5548-unquoted-first",
        'Authorization: Digest username=zqUserMf, response="zq0d1e2a3d4b5e6e7f8a9"',
        ("zq0d1e2a3d4b5e6e7f8a9",),
    ),
    (
        "5548-absolute-uri",
        'Authorization: Digest username="zqUserMf", uri="https://h.example.invalid/zq", '
        'response="zq0d1e2a3d4b5e6e7f8a9"',
        ("zqUserMf", "zq0d1e2a3d4b5e6e7f8a9"),
    ),
    (
        "5548-trailing-punctuation",
        'Authorization: Digest username="zqUserMf", response="zq0d1e2a3d4b5e6e7f8a9".',
        ("zqUserMf", "zq0d1e2a3d4b5e6e7f8a9"),
    ),
)


@pytest.mark.parametrize("surface", SURFACES, ids=[name for name, _ in SURFACES])
@pytest.mark.parametrize(
    ("line", "atoms"), [s[1:] for s in KNOWN_RESIDUALS], ids=[s[0] for s in KNOWN_RESIDUALS]
)
def test_a_known_residual_shape_still_prints(
    line: str, atoms: tuple[str, ...], surface: tuple[str, Callable[[str], str]]
) -> None:
    """A pin, so a fix shows up here as a red: then move the shape to :data:`RED_SHAPES` and take it
    out of the RESIDUALS comment. A red here means the reading changed, not that a leak opened."""
    name, apply = surface
    # With no atom both checks below hold whatever the scrub prints, so the pin would prove nothing.
    assert len(atoms) >= 1
    assert all(atom in line for atom in atoms), (line, atoms)
    out = apply(line)
    assert all(atom in out for atom in atoms), f"{name} no longer prints {atoms}: {out!r}"


def test_the_query_filter_registers_its_tails_for_the_strip_check() -> None:
    from messagefoundry import logging_setup

    assert scrub_mod._SHIPPED_TAILS[id(logging_setup._CREDENTIAL_QUERY_RE)] == (
        scrub_mod._KV_TAILS,
        scrub_mod._BYTES_PROBE,
    )


def test_a_respelled_query_tail_fails_loudly(monkeypatch: pytest.MonkeyPatch) -> None:
    """A query pattern whose tail fragment is spelled differently from secretscrub's is not stripped
    by ``_without_tails``, so the query filter's comparison would compare a reading with itself. The
    registration makes the strip raise instead. The respelled pattern takes the shipped one's
    registration, as an edit to the pattern's source would."""
    from messagefoundry import logging_setup

    shipped = logging_setup._CREDENTIAL_QUERY_RE
    # The same optional possessive group, spelled with a counted repeat rather than "?+".
    assert scrub_mod._KV_TAILS.endswith(")?+")
    respelled_tail = scrub_mod._KV_TAILS[:-2] + "{0,1}+"
    respelled = re.compile(
        shipped.pattern.replace(scrub_mod._KV_TAILS, respelled_tail, 1), shipped.flags
    )
    assert scrub_mod._KV_TAILS not in respelled.pattern
    assert respelled.sub("", "token=b'zqv1 zqv2'") == shipped.sub("", "token=b'zqv1 zqv2'")
    monkeypatch.setitem(
        scrub_mod._SHIPPED_TAILS, id(respelled), scrub_mod._SHIPPED_TAILS[id(shipped)]
    )
    monkeypatch.setattr(logging_setup, "_CREDENTIAL_QUERY_RE", respelled)
    with pytest.raises(ValueError, match="to strip"):
        logging_setup._scrub_credential_query("token=b'zqv1 zqv2'")
