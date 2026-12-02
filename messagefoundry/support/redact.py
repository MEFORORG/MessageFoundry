# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Lightweight, PHI/secret-aware redaction for support-bundle log lines (#49).

The support bundle ships a tail of the app log. Even though MessageFoundry never logs full message
bodies at INFO+ (PHI.md §1), a log line can still carry a stray HL7 fragment, a bearer token, a
``MEFOR_*`` secret value, or an embedded base64/``mfb64:`` blob — none of which belong in a file an
operator emails to support. This module scrubs those **patterns** out of each line.

It is deliberately a small regex pass, **not** the full HL7-shaped ``anon`` package in the
``messagefoundry-toolkit`` distribution: the goal is "don't leak a secret or a body into the
support zip", not deterministic de-identification.
Stdlib ``re`` only — no dependency, no engine state — so it stays usable from the offline CLI.

The PHI pass is **delegated to the shared engine redactor** (:func:`messagefoundry.redaction.redact`, also
pure stdlib ``re``) so bundled logs get exactly the same HL7-segment / field-run / DOB / multi-token-name
coverage as stored ``last_error``/log lines — instead of a second, narrower copy that drifts out of sync
(DELTA-07). That includes the structured-shape passes for FHIR JSON, DICOM tag dumps and XML (BACKLOG
#1711). They run per LINE here, so a pretty-printed structure split across lines is scrubbed only
where a line carries its own label; the write-time filter in ``logging_setup.py`` sees the whole
record and is the primary control for a log this engine wrote. This module adds the **secret** markers the engine redactor does not carry — at least
``mfb64:`` bodies, ``MEFOR_*`` values, bearer/authorization tokens, ``password=``/``PWD=``/``secret=``
pairs, key material (``private_key=``, ``encryption_key=``), an inline DSN password, and a long base64
run as the backstop. A credential label may carry a dotted/underscored/hyphenated prefix
(``client_secret=``, ``bearer_token=``) — see ``_LABEL_PREFIX``.

**The credential stage reads two vocabularies**: this module's own copy of the credential patterns,
then :func:`messagefoundry.secretscrub.scrub_credentials` (BACKLOG #2694). What that buys, what it
does not, and why the copy stays, are stated once, above :func:`redact_log_line`. Two more of
secretscrub's own patterns then run over the whole line, its connection-string member mask (BACKLOG
#5030) and its widened DSN reading (BACKLOG #5386); :func:`redact_log_line` states the order.

**The credential VOCABULARY is derived from the engine, not hand-chosen here.**
``tests/test_log_redaction_secret_domain.py`` reads the engine's own registry of credential settings —
``config/wiring.py::_SECRET_SETTING_KEYS`` and ``config/settings.py::_FILE_SECRET_KEYS`` — and requires
every name in it to be either redacted by this module or listed in that file's exclusion table with a
stated reason. A credential setting added to the engine that this module cannot see therefore reds the
suite rather than shipping as a silent hole (BACKLOG #1475).

**Which patterns exist is not a claim to be read off this docstring.** Every pattern
:func:`redact_log_line` applies is derived by AST in ``tests/test_log_redaction_secret_domain.py`` and
must be claimed by a named secret family there, so adding one without a fixture reds the suite. That
guard exists because this module shipped a redactor that redacted nothing while the suite was green
(BACKLOG #1183): ``_BEARER`` consumed the word ``Bearer`` as its own value match and emitted the token
after it, and the one assertion covering it passed only because its chosen token was pure alphanumeric
and the unrelated long-base64 sweep caught it. Every fixture token now carries a hyphen and an
underscore so it cannot be reached by that sweep.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable

from messagefoundry.redaction import redact as _redact_phi
from messagefoundry.secretscrub import _BARE_TOKEN as _SHARED_BARE_TOKEN
from messagefoundry.secretscrub import (
    _BEARER_TAILS,
    _BYTES_PROBE,
    _CONNECTION_STRING_FIRST_MEMBER,
    _CONNECTION_STRING_MEMBER,
    _CREDENTIAL_WORDS,
    _ESCAPE_SEQUENCE,
    _KEY_LABEL_WORDS,
    _KEY_LINE,
    _KEY_SEPARATOR,
    _KV_TAILS,
    _MEFOR_GLUED_BRANCH,
    _MEFOR_TAILS,
    _MEMBER_ALNUM_MASK,
    _SHIPPED_TAILS,
    _TOKEN_WORDS,
    _bare_token_repl,
    _braced_tail,
    _dsn_password_repl,
    _keep_key_marker,
    _mask_member,
    _mask_only,
    _same,
    _without_tails,
    _words,
    could_read_an_escape,
    could_take_a_tail,
    scrub_credentials,
    scrub_credentials_without_tails,
    token_key_decided_once,
    without_bare_tokens,
    without_escape_readings,
)
from messagefoundry.secretscrub import _DSN_PASSWORD as _SHARED_NARROW_DSN_PASSWORD
from messagefoundry.secretscrub import _PRIVATE_KEY_BLOCK as _SHARED_PRIVATE_KEY_BLOCK
from messagefoundry.secretscrub import _WIDE_DSN_PASSWORD as _SHARED_DSN_PASSWORD

__all__ = [
    "key_body_mask_from",
    "mask_key_body_lines",
    "redact_log_line",
    "redact_log_record",
    "redact_log_text",
    "split_log_lines",
    "REDACTION_PLACEHOLDER",
]

#: What every scrubbed span is replaced with (so a reviewer sees redaction happened, not a blank).
REDACTION_PLACEHOLDER = "[REDACTED]"

# A base64 binary-carriage marker (ADR 0028) and the embedded blob that follows it: definitely a body.
_MFB64 = re.compile(r"mfb64:v1:[A-Za-z0-9+/=]+")

# An optional dotted / underscored / hyphenated PREFIX on a credential label, so a snake_case label
# reaches the keyword at its tail.
#
# ``\b`` DOES NOT FIRE AFTER AN UNDERSCORE, because ``_`` is a word character. Without this prefix the
# label patterns below could only ever match a credential word standing alone — which is not how this
# engine names its credentials. ``client_secret``, ``bearer_token``, ``basic_password``,
# ``ad_bind_password`` and ``tls_key_password`` are all real identifiers in this tree, and every one of
# them survived the redactor verbatim (BACKLOG #1183, re-verified 2026-09-06). The engine's own setting
# vocabulary was the shape its log redactor could not see.
#
# Each segment must END in a separator, so the prefix cannot cross a space, a ";" in an ODBC string or
# any other delimiter — it widens the LABEL only, never the value span. It is spliced into group 1 of
# both patterns below so ``_keep_label`` still prints the whole label a reviewer needs to see.
#
# THE REPETITION BOUND IS LOAD-BEARING AND IT IS NOT TASTE. Unbounded (``*``) this is QUADRATIC in line
# length, on log text an attacker can influence. ``_`` suppresses ``\b``, but "." and "-" do not, so an
# N-segment dotted or hyphenated run offers N word-boundary start positions and the group re-walks the
# remaining O(N) segments from each one. Measured on this interpreter over 20 passes of one ~6 KB
# hyphen-and-dot run: 1.5 ms for the pre-change pattern, 827 ms unbounded, 11 ms at ``{0,6}``. **Base64url
# uses "-", so a JWT echoed in an upstream error is exactly the bad shape**, which makes this reachable
# rather than theoretical on ``GET /logs/tail`` and in the support bundle. Cost grows LINEARLY with the
# bound (8 ms at 4, 11 at 6, 14 at 8), so six is bought cheaply.
#
# WHAT THE BOUND COSTS, stated because it fails SILENTLY in one direction: a label with more than six
# prefix segments joined by UNDERSCORES is not matched, since ``_`` offers no later start position to
# retry from. A dotted or hyphenated label of any depth still matches, for the same ``\b`` reason that
# makes it expensive. Six is 3x the longest real label this fixes (``ad_bind_password``,
# ``tls_key_password`` — two prefix segments each) and nothing in this tree comes close.
_LABEL_PREFIX = r"(?:[A-Za-z0-9]+[._-]){0,6}"

# Where a label may start: at a word boundary, or right after a percent-encoded character, whose
# trailing hex digit leaves no boundary before a glued label (BACKLOG #2999). Why, what it costs,
# and why ``_MEFOR_SECRET`` keeps ``\b``, are stated once, on the same constant in
# ``messagefoundry/secretscrub.py``.
_LABEL_START = r"(?:\b|(?<=%[0-9A-Fa-f]{2}))"

# The quoted and braced value fragments (BACKLOG #1685). ``_ODBC_BRACED`` and the overrun are
# ``_CREDENTIAL_KV``'s only, and its quoted value is ``_KV_QUOTED_VALUE``, whose fast path is the plain
# quoted form; no pattern uses the plain form on its own.
# ``_MEFOR_SECRET``, ``_BEARER`` and ``_KEY_MATERIAL`` take the GUARDED forms, which refuse at least
# the measured shapes of a closer that belongs to someone else -- a later label's quote, a quote
# inside a DSN password -- and fall back to the plain class: ``token='abc, password='p w'`` would
# otherwise print "p w". The guarded quoted form
# leaves its closer in the text, as the plain classes always did, because a later pass needs it there.
# Every guard, why the closer stays, and why ``_BEARER`` takes no brace form, are stated once, on the
# same fragments in ``messagefoundry/secretscrub.py``. One difference, at least: BACKLOG #6297's escape
# unit is not here, so a double-quoted value here still ends at an escaped quote and, in
# ``password="ab\"cd<V>"``, the bundle prints ``cd<V>``. The unit applied to this copy with no union
# printed 37 value atoms the bundle hid before, on 80,000 label-dense lines (measured 2026-12-01).
_ODBC_BRACED = r"\{(?:[^}]|\}\})*+\}(?!\})"
_ODBC_BRACED_OVERRUN = r"\{[^\r\n]*"
_GUARDED_QUOTED_VALUE = (
    "'(?:[^'\"{\\s:=]++|(?::(?!//)|=|[^\\S\r\n])++(?!'))++(?='(?!\\s*+[:=]))"
    '|"(?:[^\'"{\\s:=]++|(?::(?!//)|=|[^\\S\r\n])++(?!"))++(?="(?!\\s*+[:=]))'
)
_GUARDED_BRACED_VALUE = r"\{(?:[^}'\"\r\n]|\}\})*+\}(?!\})"
_GUARDED_BRACED_NO_SPACE = r"\{(?:[^}'\"\s]|\}\})*+\}(?!\})"

# Where an UNQUOTED value stops early: just before a credential label whose value is a closed, guarded
# quote. Without it a plain value ran on across a separator into a LATER label and ended at that
# label's opening quote, so the later pattern never saw its label and the quoted value went into the
# support archive and ``GET /logs/tail``: ``api_token=x;password="v w"`` came out as
# ``api_token=[REDACTED]"v w"``. Why it stops only there (so one pass newly prints label text, and a
# value only in one recorded trade, though a later pass over the changed text can print more), where
# in the label it stops (at the keyword, or at an underscored prefix right after a hard separator),
# why the MEFOR_ branch keeps ``\b``, why it stays linear, and the residuals, are stated once, on the
# same fragments in ``messagefoundry/secretscrub.py``. So are the OPEN DEFECTS this copy shares:
# values a later pass newly prints, on lines with or without a ``MEFOR_`` label. This copy spells the
# keywords the way this module's own patterns do, and folds case on them alone, for the reason given
# at ``_BEARER``.
_LABEL_HEAD = (
    r"(?=(?i:[abceipst]))"
    r"(?:(?i:pass(?:word|wd|phrase)?|pwd|secret|credential|encryption_key(?:s_retired)?|private_key"
    r"|intake_api_key_next)\b['\"]?\s*+[:=]\s*+"
    r"|(?i:bearer|authorization|token|session|api[_-]?key)\b(?:['\"]\s*+:|\s*+[:=])\s*+"
    r"(?:(?i:bearer|basic|digest)\s++)?"
    r")"
)
_MEFOR_LABEL_HEAD = r"\b(?-i:MEFOR_[A-Z0-9_]++)\b['\"]?\s*+[:=]\s*+"
_QUOTED_LABEL = _LABEL_HEAD + r"(?:" + _GUARDED_QUOTED_VALUE + r")"
_MEFOR_QUOTED_LABEL = _MEFOR_LABEL_HEAD + r"(?:" + _GUARDED_QUOTED_VALUE + r")"
# The stop fires before a ``_CREDENTIAL_KV`` label whose braced value holds a space followed only by
# lower case letters and spaces, and the value then takes that label up to the braced value's closer
# (BACKLOG #2966), so ``MEFOR_X=a;PWD={pp ww}`` no longer prints " ww}". Why the closer stays, why
# the braced tail is an allowlist and the label's conditions are what they are, and why the scan stays
# linear, are stated once, on the same fragments in ``messagefoundry/secretscrub.py``. THIS COPY RUNS
# BEFORE THE PHI PASS, and the tail is written back masked, which is the reason for the allowlist; a
# differential that runs the PHI pass after this layer is the measurement for this copy, not the
# write-time one. ``_MFB64`` runs before this layer and writes ``[REDACTED]`` into the braces, which
# the allowlist refuses. The tail is a copy of ``secretscrub``'s, and a test holds the two equal.
_BRACED_HEAD = r"\b(?=(?i:[cps]))(?i:pass(?:word|wd|phrase)?|pwd|secret|credential)\b[:=]"
_SPACED_BRACED_HEAD = r"\{(?:[^{}'\"\s;,&]|\}\})*+"
_SPACED_BRACED_TAIL = (
    r" (?: |(?!(?i:bearer|basic|digest) |(?-i:true|false|null|redacted)(?![a-z]))(?-i:[a-z])++)*+"
)
_BRACED_LABEL = _BRACED_HEAD + _SPACED_BRACED_HEAD + _SPACED_BRACED_TAIL + r"\}(?!\})"
_BRACED_RUN_ON = (
    _BRACED_HEAD
    + _SPACED_BRACED_HEAD
    + r"(?P<braced_tail>"
    + _SPACED_BRACED_TAIL
    + r")(?=\}(?!\}))"
)
_NOT_AT_QUOTED_LABEL = (
    r"(?!" + _QUOTED_LABEL + r"|" + _BRACED_LABEL + r"|" + _MEFOR_QUOTED_LABEL + r")"
)
_HARD_SEPARATOR_BEHIND = r"(?<![A-Za-z0-9._\-])"
_NOT_BEFORE_QUOTED_LABEL = (
    r"(?!(?:"
    + _HARD_SEPARATOR_BEHIND
    + r"\b(?:[A-Za-z0-9]++_){1,6})?"
    + _QUOTED_LABEL
    + r"|"
    + _BRACED_LABEL
    + r"|"
    + _MEFOR_QUOTED_LABEL
    + r")"
)


# ``_CREDENTIAL_KV``'s quoted value: the plain quoted form, except where the quote that would close it
# opens a later label's value. There it takes that label and its value too, through the value's own
# closer, so ``password='abc, private_key='p w q'`` no longer prints "p w q'". When it runs on and
# when it falls back to the plain form's span, what that was measured to cost, and why it stays
# linear, are stated once, on the same fragment in ``messagefoundry/secretscrub.py``. Written as plain
# concatenation, not built by a helper, so ``tests/test_security_static.py`` can resolve this copy and
# scan it.
_RUN_ON_LABEL = (
    r"(?:(?=(?i:[abceipst]))"
    r"(?:(?i:pass(?:word|wd|phrase)?|pwd|secret|credential|encryption_key(?:s_retired)?|private_key"
    r"|intake_api_key_next)\b[^\S\r\n]*+[:=][^\S\r\n]*+"
    r"|(?i:bearer|authorization|token|session|api[_-]?key)\b[^\S\r\n]*+[:=][^\S\r\n]*+"
    r"(?:(?i:bearer|basic|digest)[^\S\r\n]++)?)"
    r"|\b(?-i:MEFOR_[A-Z0-9_]++)\b[^\S\r\n]*+[:=][^\S\r\n]*+)"
)
_SQ_RUN_ON_WALK = r"(?:[^'\r\nA-Za-z0-9]|(?!" + _RUN_ON_LABEL + r"')[A-Za-z0-9]++)*+"
_DQ_RUN_ON_WALK = r"(?:[^\"\r\nA-Za-z0-9]|(?!" + _RUN_ON_LABEL + r"\")[A-Za-z0-9]++)*+"
_RUN_ON_INNER = (
    r"(?:[^'\"{:\r\nA-Za-z0-9\x80-\U0010ffff]|:(?!//)"
    r"|(?!" + _RUN_ON_LABEL + r")(?-i:[A-Za-z0-9])++)*+"
)
_KV_QUOTED_VALUE = (
    r"'[^'\r\n]*+(?<![:=\s])'"
    + r"|'"
    + _SQ_RUN_ON_WALK
    + r"(?:"
    + _RUN_ON_LABEL
    + r"(?=')(?:'"
    + _RUN_ON_INNER
    + r"(?='(?!\s*+[:=])))?+)?+'"
    + r"|\"[^\"\r\n]*+(?<![:=\s])\""
    + r"|\""
    + _DQ_RUN_ON_WALK
    + r"(?:"
    + _RUN_ON_LABEL
    + r"(?=\")(?:\""
    + _RUN_ON_INNER
    + r"(?=\"(?!\s*+[:=])))?+)?+\""
)

# The plain value classes. Each takes its whole natural run when ``_NO_QUOTED_LABEL_AFTER`` shows no
# stop is possible, and otherwise walks the value as tokens -- a run of letters and digits, or one
# other character -- checking the stop in front of each run. Each pattern's terminator set is stated
# once and spliced into all three places. Why the two paths agree, why per run agrees with per
# character, and this copy's one gap, are stated on the same constants in
# ``messagefoundry/secretscrub.py``.
_NO_QUOTED_LABEL_AFTER = r"(?!\s*+[:='\"]|\s++(?i:bearer|basic|digest)\s)"
_PLAIN_TERMINATORS = r"\s'\""  # _MEFOR_SECRET, _BEARER
_KV_TERMINATORS = r"\s'\";,&"  # _CREDENTIAL_KV
_KEY_TERMINATORS = r"\s'\";&"  # _KEY_MATERIAL
_SCHEME_TERMINATORS = r"\s'\",;"  # _AUTH_SCHEME
_PLAIN_VALUE = (
    rf"['\"]?(?:[^{_PLAIN_TERMINATORS}{{]++(?!\{{){_NO_QUOTED_LABEL_AFTER}"
    rf"|(?:(?:{_NOT_AT_QUOTED_LABEL}[A-Za-z0-9]++|[^A-Za-z0-9{_PLAIN_TERMINATORS}])"
    rf"(?:{_NOT_BEFORE_QUOTED_LABEL}[A-Za-z0-9]++|[^A-Za-z0-9{_PLAIN_TERMINATORS}])*+"
    rf"|(?={_BRACED_LABEL}))(?:{_BRACED_RUN_ON})?+)"
)
_PLAIN_KV_VALUE = (
    rf"['\"]?(?:[^{_KV_TERMINATORS}{{]++(?!\{{){_NO_QUOTED_LABEL_AFTER}"
    rf"|(?:(?:{_NOT_AT_QUOTED_LABEL}[A-Za-z0-9]++|[^A-Za-z0-9{_KV_TERMINATORS}])"
    rf"(?:{_NOT_BEFORE_QUOTED_LABEL}[A-Za-z0-9]++|[^A-Za-z0-9{_KV_TERMINATORS}])*+"
    rf"|(?={_BRACED_LABEL}))(?:{_BRACED_RUN_ON})?+)"
)
_PLAIN_KEY_VALUE = (
    rf"['\"]?(?:[^{_KEY_TERMINATORS}{{]++(?!\{{){_NO_QUOTED_LABEL_AFTER}"
    rf"|(?:(?:{_NOT_AT_QUOTED_LABEL}[A-Za-z0-9]++|[^A-Za-z0-9{_KEY_TERMINATORS}])"
    rf"(?:{_NOT_BEFORE_QUOTED_LABEL}[A-Za-z0-9]++|[^A-Za-z0-9{_KEY_TERMINATORS}])*+"
    rf"|(?={_BRACED_LABEL}))(?:{_BRACED_RUN_ON})?+)"
)
_PLAIN_SCHEME_VALUE = (
    rf"['\"]?(?:[^{_SCHEME_TERMINATORS}{{]++(?!\{{){_NO_QUOTED_LABEL_AFTER}"
    rf"|(?:(?:{_NOT_AT_QUOTED_LABEL}[A-Za-z0-9]++|[^A-Za-z0-9{_SCHEME_TERMINATORS}])"
    rf"(?:{_NOT_BEFORE_QUOTED_LABEL}[A-Za-z0-9]++|[^A-Za-z0-9{_SCHEME_TERMINATORS}])*+"
    rf"|(?={_BRACED_LABEL}))(?:{_BRACED_RUN_ON})?+)"
)

# WHY THE CASE FOLD IS SCOPED TO THE ALTERNATION, HERE AND IN THE TWO PATTERNS BELOW. Stated once,
# because all three share it. A global ``(?i)`` folds the SCANNED CHARACTER CLASS as well as the
# keywords, and the scanned class is ``_LABEL_PREFIX``. Only the credential KEYWORDS have a case to
# fold: ``[A-Za-z0-9]`` already spans both cases, and the separators, quotes and value classes have no
# case at all. ``(?i:...)`` around the alternation therefore changes no match and stops paying for the
# fold on the hot scan.
#
# THE MECHANISM IS THE CHARACTER CLASS, NOT A PREFIX OPTIMIZATION, and an earlier draft of this comment
# had it wrong. Measured on this interpreter: ``[A-Za-z0-9]`` compiles to 28 code words plain and 99
# under IGNORECASE, because the fold turns a small CHARSET into a Unicode-folding BIGCHARSET walked at
# every start position — ``_LABEL_PREFIX`` alone costs 74 percent more folded (0.69 ms against 1.20 ms
# on a 6 KB hyphen run). ``_compile_info`` contributes NOTHING here: all three patterns start with a
# zero-width assertion, ``\b`` and since BACKLOG #2999 ``_LABEL_START``, so its INFO flags word reads 0
# both before and after, measured, and again under ``_LABEL_START``. The distinction is load
# bearing rather than pedantic — it is what says WHICH patterns this trick pays on. A pattern with no
# scanned class under the fold gains nothing, which is why ``_AUTH_SCHEME`` is left alone below.
#
# Measured 2026-09-06, min of 25 interleaved rounds of 20 passes over 6 KB inputs, noise floor +/- 1.2
# percent (the same pattern benched against itself). Realistic log text and a 6 KB base64url line, the
# two ends of the range: ``_BEARER`` 21.8 and 30.1 percent, ``_CREDENTIAL_KV`` 18.7 and 30.5,
# ``_KEY_MATERIAL`` 21.4 and 27.6. Through ``redact_log_line`` end to end, 9.1 percent. Interleaved
# because this box is shared: a sequential layout swung 30 points between two runs of one pair.
#
# THE OTHER TWO PATTERNS CARRYING A GLOBAL ``(?i)`` ARE LEFT ALONE, FOR DIFFERENT REASONS. Scoping
# ``_AUTH_SCHEME`` was worth ZERO while its only case-bearing part was the scheme word. It is NOT a
# free edit any more: the pattern now splices ``_PLAIN_SCHEME_VALUE``, whose run class and stop sit
# under the global fold, so scoping it would change what it matches and stop its run class folding
# U+017F, U+0130, U+0131 and U+212A. Leave it global. ``_DSN_PASSWORD`` would pay --
# it scans two classes under its fold -- but its ``[a-z]`` classes depend on the global fold, so
# scoping it means rewriting them, and that is still a separate change from the one it needed first.
#
# THE LARGER PROBLEM THAT SENTENCE NAMED IS FIXED, AND THE NUMBERS ARE KEPT RATHER THAN DELETED.
# ``\b([a-z][a-z0-9+.\-]*`` could be entered from every word boundary in a "." or "-" run -- the
# quadratic shape ``_LABEL_PREFIX``'s ``{0,6}`` bound exists to stop. Measured on a hyphen run, 4.00x
# the time for 2x the length at every step from 512 B to 8 KB: 0.30, 1.18, 4.72, 18.75, 74.96 ms. It
# carries a delimiter lookbehind in place of that ``\b`` now (BACKLOG #1547), which removes the start
# positions rather than capping the walk; why that is the lever, and why a ``{0,63}`` bound on the walk
# was the wrong one, are stated on the pattern itself, below. The fold scoping stays declined, so this
# paragraph's conclusion is unchanged.
#
# EVERY ALTERNATION OF LITERAL WORDS NEEDS ITS OWN ``(?i:...)``, AND THIS PATTERN HAS TWO. Scope only
# the first and the optional ``(?:bearer|basic|digest)\s+`` scheme group goes case-SENSITIVE: it stops
# matching "Bearer", the value class takes that word instead, and the token prints -- BACKLOG #1183's
# original defect, re-introduced silently. Measured: 151 differing inputs against the shipped pattern.
# THE SHIPPED SUITE CANNOT SEE IT, because ``_AUTH_SCHEME`` covers the same line and the family goes
# green on the other pattern's work. ``test_the_bearer_pattern_folds_case_on_the_auth_scheme_word``
# disables ``_AUTH_SCHEME`` and pins this group on its own.
#
# A bearer/authorization token or an opaque session token in a header-ish or "token=" shape.
#
# The ``(?:bearer|basic|digest)\s+`` group is load-bearing, not decoration: without it ``\S+`` matches
# the AUTH SCHEME rather than the credential, so "Authorization: Bearer <tok>" redacted the word
# "Bearer" and emitted <tok> verbatim. Making the group optional keeps the plain "token=<tok>" shape
# working. A QUOTED value is taken whole when ``_GUARDED_QUOTED_VALUE`` allows it, and a BRACED one
# never (the reason is at ``_CREDENTIAL_KV``); otherwise the plain class stops at the first quote. A
# QUOTED KEY is a label when a colon follows the quote, here and in ``_LABEL_HEAD`` (BACKLOG #3038).
# A quote before "=" (``'token'=v``) is read by the second layer alone, ``scrub_credentials``, under
# its union (BACKLOG #3038 step 5); the reason is on the same pattern in
# ``messagefoundry/secretscrub.py``. This copy has no union, and taking the "=" form in this
# ``_LABEL_HEAD`` printed an underscored run before a later label that the code before it hid, so
# ``token=a;token'="v w"``, whose first value this copy runs over the later label, still prints
# ``v w`` in the bundle, as before.
#: This copy's scheme words with a marker on ``digest``, which the Digest tail reads (BACKLOG
#: #5548). The tails themselves are secretscrub's fragments, imported, and the contract they hold
#: is stated once, on ``_NO_LABEL_BEFORE`` there. This copy has no union behind it; the control on
#: its tails is the comparison in :func:`redact_log_line`, which keeps the reading without them
#: where the two differ at anything but an "x".
_SCHEME_WORDS = r"(?:(?i:bearer|basic|digest)\s+)?"
_MARKED_SCHEME_WORDS = r"(?:(?i:bearer|basic|(?P<digest>digest))\s+)?"
_BEARER = re.compile(
    _LABEL_START + r"(" + _LABEL_PREFIX + r"(?i:bearer|authorization|token|session|api[_-]?key))\b"
    r"(?:['\"]\s*:|\s*[:=])\s*"
    + _MARKED_SCHEME_WORDS
    + _BYTES_PROBE
    + r"(?:"
    + _GUARDED_QUOTED_VALUE
    + r"|"
    + _PLAIN_VALUE
    + r")"
    + _BEARER_TAILS
)

# A bare auth scheme carrying its credential with no preceding header label — "Bearer <tok>" as it
# appears in a WWW-Authenticate echo or a client retry line. ``_BEARER`` cannot reach this: it requires
# a ":" or "=" after the label, and there is none here. The scheme word is kept so a reviewer sees what
# leaked.
#
# "bearer" ONLY, deliberately, even though ``_BEARER`` above accepts basic and digest as scheme words.
# There the header label guarantees the line is an authorization header; here nothing does, and both
# other words are ordinary configuration vocabulary in this codebase — ``transports/http_auth.py``
# raises "oauth2_auth_style must be 'basic' or 'post'" and ``transports/soap.py`` raises
# "ws_password_type must be 'text'". A token that is also ordinary vocabulary discriminates
# nothing, so matching on it would redact operator diagnostics and buy no confidentiality: a labelled
# "Authorization: Basic <cred>" is already carried by ``_BEARER``.
#
# The four-character floor is a LOOKAHEAD, so a stop that shortens the run cannot push it under the
# floor: asked of the stopped run, ``Bearer ab:password="v w"`` would fail the floor and print "ab".
# Where the first run is itself a quoted label the stop does refuse the match, on purpose; why is on
# the same pattern in ``messagefoundry/secretscrub.py``.
_AUTH_SCHEME = re.compile(
    r"(?i)" + _LABEL_START + r"(bearer)\s+(?=['\"]?[^\s'\",;]{4})" + _PLAIN_SCHEME_VALUE
)

# A MEFOR_* secret echoed as "MEFOR_FOO=value" or "MEFOR_FOO: value": never carry the value. The
# optional quotes match the shape an error string produces — "(env 'MEFOR_VALUE_PW'='<value>')" — which
# the unquoted form missed entirely. A quoted value is taken whole, and so is a braced one when its
# closer ends the value, both through the guarded forms (explained at ``_CREDENTIAL_KV``). A braced
# value with no space in it takes one quote after its closer, as the old plain class did, and one with
# a space does not; why is on the same pattern in ``messagefoundry/secretscrub.py``.
_MEFOR_SECRET = re.compile(
    r"\b(MEFOR_[A-Z0-9_]+)\b['\"]?\s*[:=]\s*"
    + _BYTES_PROBE
    + r"(?:"
    + _GUARDED_BRACED_NO_SPACE
    + rf"(?![^{_PLAIN_TERMINATORS}])"
    + r"['\"]?|"
    + _GUARDED_BRACED_VALUE
    + rf"(?![^{_PLAIN_TERMINATORS}])|"
    + _MEFOR_GLUED_BRANCH
    # A non-empty quoted value with no space in it, closer and all: the span the old plain class took.
    + r"|(?="
    + _GUARDED_QUOTED_VALUE
    + r")['\"][^\s'\"]++['\"]|"
    + _GUARDED_QUOTED_VALUE
    + r"|"
    + _PLAIN_VALUE
    + r"['\"]?)"
    + _MEFOR_TAILS
)

# A credential in a "<label>=<value>" pair: an ODBC "PWD=", a "password=" in a connection error, a
# provider "secret=". The value class stops at the separators these actually appear inside (";" in an
# ODBC string, "," and "&" in a query), so a redaction cannot swallow the rest of the line.
#
# "key" is deliberately ABSENT from the label set. It is ordinary vocabulary here — code-set keys,
# cache keys, dictionary keys all appear as "key=" in log text — so it would discriminate nothing. The
# credential-bearing spelling "api_key" is carried by ``_BEARER`` instead.
#
# The case fold is scoped to the alternation; the reason and the numbers are on ``_BEARER``.
#
# THE QUOTED ALTERNATES CARRY THE TWO FORMS A CREDENTIAL VALUE ARRIVES QUOTED IN (BACKLOG #1685) --
# an ODBC "PWD={p@ss;w0rd}" and an ordinary "password='a b'". A value is quoted precisely so it may
# hold ";", "=" and spaces, which are the characters the plain class stops at, so without them this
# pattern redacted the HEAD of a quoted password and wrote the tail into the support archive and
# ``GET /logs/tail``. Measured at 1aa2d6a1b: ``PWD={wt-A;B}`` -> ``PWD=[REDACTED];B}`` and
# ``ad_bind_password='wt-A wt-B'`` -> ``ad_bind_password=[REDACTED] wt-B'``.
#
# ODBC ends a braced value at the first "}" that is NOT doubled, which is why the repetition admits
# "}}" and the closer carries ``(?!\})``: the obvious ``\{[^}]*\}`` stops at the first "}" and leaks
# the tail of any password containing one. ``messagefoundry/secretscrub.py`` carries the same three
# fragments with the full reasoning -- why every repetition here is deterministic and therefore
# possessive rather than bounded, why the BRACE form gets an overrun and the quote form does not, and
# which residuals are left open.
#
# THE OTHER LABEL PATTERNS TAKE GUARDED FORMS OF THESE (BACKLOG #1685's remainder), each by a rule
# that keeps it from printing anything its plain class used to hide. ``_MEFOR_SECRET`` and
# ``_KEY_MATERIAL`` take a quoted value whole, and a braced one whole when the closing "}" ends the
# value: without that guard ``MEFOR_X={a}bc`` would redact ``{a}`` and print "bc". ``_MEFOR_SECRET``
# also takes a braced value holding a space with lower case text glued after its closer, in one narrow
# shape (secretscrub's ``_MEFOR_GLUED_BRANCH``, imported; BACKLOG #2966 step 1). ``_BEARER`` takes a
# quoted value and no braced one, because ``session=`` and ``token=`` carry dict and JSON reprs in this
# engine's log text. Anything a guarded form refuses -- an unclosed quote, a closer that may belong to
# a later label -- falls back to the plain class, which carries the stop and is otherwise the old one.
#
# THE FRAGMENTS ARE RESTATED RATHER THAN IMPORTED: ``_LABEL_PREFIX``, ``_BEARER``, ``_MEFOR_SECRET``,
# ``_CREDENTIAL_KV``, ``_KEY_MATERIAL`` and ``_NOT_BEFORE_QUOTED_LABEL`` are stated in both files;
# both DSN readings are secretscrub's own objects, imported (BACKLOG #5386). The narrow one uses no
# shared fragment or case fold; the widened one is built from secretscrub's query keys and label
# words under its global fold, so a word added there reaches the bundle's last DSN pass too. This
# module DOES call ``secretscrub`` now, as a second layer after this copy (BACKLOG
# #2694), and it builds this copy from that one's fragments in only a few places: at least the masked
# tails, the bytes probe and ``_MEFOR_GLUED_BRANCH`` (BACKLOG #2966), which carries secretscrub's
# ``_PLAIN_TERMINATORS`` and ``_NO_QUOTED_LABEL_AFTER``; a test holds those two equal to this
# copy's. The label fragments stay restated: importing them would change this copy's case fold,
# and that change is what the comment above ``redact_log_line`` records as printing values. The
# fragments themselves sit above ``_BEARER``, because every label pattern uses them.
_CREDENTIAL_KV = re.compile(
    _LABEL_START + r"(" + _LABEL_PREFIX + r"(?i:pass(?:word|wd|phrase)?|pwd|secret|credential))\b"
    r"['\"]?\s*[:=]\s*"
    + _BYTES_PROBE
    + r"(?:"
    + _ODBC_BRACED
    + r"|"
    + _KV_QUOTED_VALUE
    + r"|"
    + _ODBC_BRACED_OVERRUN
    + r"|"
    + _PLAIN_KV_VALUE
    + r")"
    + _KV_TAILS
)

# Key MATERIAL in a "<label>=<value>" pair, where the label ends in a credential word neither pattern
# above can reach. Measured 2026-09-06 against the engine's own credential registry: five settings it
# classifies as secrets survived every pattern in this module verbatim — ``private_key``,
# ``smart_private_key``, ``encryption_key``, ``encryption_keys_retired`` and ``intake_api_key_next``
# (BACKLOG #1475). ``smart_private_key`` needs no alternate of its own: ``_LABEL_PREFIX`` reaches it.
#
# LITERAL ALTERNATES, BECAUSE THE TWO GENERAL RULES FAIL IN OPPOSITE DIRECTIONS. Measured 2026-09-06,
# both spliced onto ``_LABEL_PREFIX`` with this pattern's own trailing ``\b``:
#
#   a SUFFIX rule ("the label ENDS in a key word") reaches 3 of the 5. It cannot reach
#   ``encryption_keys_retired`` or ``intake_api_key_next`` at all, because neither ends in a key word.
#
#   a CONTAINS rule ("a key word ANYWHERE in the label") reaches all 5 and eats
#   ``intake_api_key_header``, ``private_key_file`` and ``encryption_key_ref`` -- plus the ordinary
#   vocabulary. Censused over ``messagefoundry/`` by tokenizing, so comments and strings are excluded
#   and this comment cannot count itself: 78 distinct identifiers ending ``_key``/``_keys``, 577
#   occurrences, led by ``file_key`` 59 and ``idempotency_key`` 58 against ``private_key`` 22.
#   ``idempotency_key`` is how an operator traces a message through the staged pipeline, so a contains
#   rule would blind the reader the support bundle exists for.
#
# ``intake_api_key_header`` is the sharpest of those: this engine classifies it NON-SECRET on purpose,
# being the header NAME an intake credential arrives in rather than the credential (``config/wiring.py``,
# pinned by name in ``tests/test_connection_api.py``). Bare ``key`` stays out for the reason already
# stated at ``_CREDENTIAL_KV``.
#
# The alternates are NOT derived from ``_SECRET_SETTING_KEYS`` at runtime, though the import would now
# be free: that registry is ``/metadata``'s redaction policy, so a name dropped from it for a display
# reason would silently stop being scrubbed here, and it carries the six usernames this module
# deliberately does not redact. A literal list cannot be weakened by a registry edit; the derived guard
# in ``tests/test_log_redaction_secret_domain.py`` catches the drift loudly instead.
#
# The alternate must END the label — the trailing ``\b`` cannot fire before "_" — so a PATH or a name
# keeps its value: ``private_key_file=``, ``encryption_key_ref=`` and ``intake_api_key_header=`` all
# survive this pattern intact.
#
# WHY THE VALUE CLASS ADMITS A COMMA, unlike ``_CREDENTIAL_KV``: ``encryption_keys_retired`` ships as a
# COMMA-JOINED LIST (``store/keyprovider.py::_split_retired``), so a comma terminator would redact the
# first retired key and print the rest. Whitespace, quotes, ";" and "&" still terminate, so a redaction
# cannot swallow the rest of a log line. RESIDUAL, stated because this pattern does not cover it: a list
# written with a SPACE after the comma leaves its later elements to the ``_LONG_B64`` sweep.
#
# The case fold is scoped to the alternation; the reason and the numbers are on ``_BEARER``.
#
# ``encryption_keys_retired`` AND ``encryption_key`` ARE WRITTEN AS ONE FACTORED ALTERNATE, so neither
# setting name appears in the pattern as a literal — grep the comments above for them, not the regex.
# CPython does not factor a common prefix out of an alternation, so as two branches the first walks the
# shared 14 characters, fails at "s", and the second re-walks them. The greedy ``?`` still tries the
# long form first, so the two forms match identically: proved over 135,115 inputs, zero differences.
# WORTH LESS THAN THE REVIEW THAT PROPOSED IT CLAIMED, and the corrected number is recorded here so
# nobody re-derives the larger one: 3.3 percent on realistic log text and 4.5 on an ``encryption_key-``
# run, against a claimed 15 and 17. It clears the +/- 1.2 percent noise floor on four of five corpora
# and is inside it on the fifth, which carries no key label at all. The prefix repetition dominates the
# alternation walk, which is why factoring the alternation moves so little.
#
# MERGING THIS PATTERN WITH ``_CREDENTIAL_KV`` WAS MEASURED, COSTED AND DECLINED (2026-09-06). One
# combined two-branch pass is worth 12.3 percent on realistic log text and 30.6 on a base64url line
# (and nothing at all on the two adversarial runs). THAT IS WORTH MORE THAN THE FACTORING ACCEPTED
# JUST ABOVE, WHICH IS NOT AN INCONSISTENCY -- the two are refused and accepted on different grounds.
# The factoring costs a grep hop that the comment above repairs. This costs a test property that no
# comment can restore. It is refused on the guard, not on the number:
# ``tests/test_log_redaction_secret_domain.py`` derives the applied pattern set by AST, five families
# name ``_KEY_MATERIAL``, and ``test_each_family_survives_when_its_own_patterns_are_disabled`` proves
# a family's own pattern does the work by disabling it. One pattern cannot be disabled without the
# other, so the merge trades away exactly the discrimination between the two credential classes that
# the file exists to hold. The price is not worth paying on a path that is not the bottleneck: on one
# 6 KB line this pattern runs 0.150 ms against 33.8 ms for the shared PHI pass beside it in the same
# call — 225x. Do not re-derive this and take it.
_KEY_MATERIAL = re.compile(
    _LABEL_START + r"(" + _LABEL_PREFIX + r"(?i:encryption_key(?:s_retired)?|private_key"
    r"|intake_api_key_next))\b['\"]?\s*[:=]\s*"
    + _BYTES_PROBE
    + r"(?:"
    + _GUARDED_BRACED_VALUE
    + rf"(?![^{_KEY_TERMINATORS}])|"
    + _GUARDED_QUOTED_VALUE
    + r"|"
    + _PLAIN_KEY_VALUE
    + r")"
    + _KV_TAILS
)

# An inline password in a URL-shaped DSN: "postgres://user:<pw>@host/db". The scheme and the user
# survive so an operator can still tell which connection failed.
#
# THE HEAD LOOKBEHIND IS LOAD-BEARING, and unlike ``_LABEL_PREFIX``'s bound it is NOT restated here:
# both copies of this vocabulary carried the same ``\b`` head and the same quadratic, so the reasoning,
# the measurements, and why a repetition bound was the wrong lever and had to be taken back out, are
# stated ONCE, on ``messagefoundry/secretscrub.py``'s ``_DSN_PASSWORD`` (BACKLOG #1547). Two things are
# local to this surface and worth saying. This pattern is NOT admission-gated the way the write-time
# copy is, so it scans every line ``GET /logs/tail`` and the support bundle carry, marker or no marker
# -- measured on a 16 KB hyphen-and-dot run BEFORE #1547, ``redact_log_line`` cost 429 ms with a
# ``://`` and 516 ms without one. After it the two are level within the noise of this box, which is the
# same reading and not a better one: the marker makes no difference to whether this copy scans, because
# nothing here gates on it. So a no-marker input is a CONTROL for the gated copy and never for this
# one. And
# the shared PHI pass beside it is linear on that same input (0.12 ms at 2 KB, 0.99 ms at 16 KB), so
# the quadratic was this module's own rather than inherited.
#
# THIS FIRST PASS STAYS NARROW: a user, and a password that stops at its first "@". The widened reading
# (BACKLOG #5386), which reads at least an empty user and a password holding an "@", is secretscrub's
# ``_WIDE_DSN_PASSWORD``, and :func:`redact_log_line` runs it last of the credential passes, after the
# member mask and before only the long-base64 sweep, over the whole line. Run here, first, a review
# measured its run after the password reach past a glued ``\ndbPassword=`` label and print that
# value's tail on every glue it tried. No segment of it crosses a label: each stops
# where a key of the write-time query filter or a label word secretscrub reads starts, followed by
# ":" or "=", and where a ``MEFOR_`` name starts, with no separator required after it
# (``_DSN_RUN_STOP`` and ``_DSN_USER_FIRST_SEGMENT`` there say how, and why). So a value such a
# label holds is left to
# the pass that reads it, as the narrow pass alone left it, including one this function never hides,
# such as a ``state=`` query value, which the write-time query filter hides on the store error path.
# What the reading still crosses is a label that no pass reads, and there it hides more than the
# narrow pass did, never less.
#
#: Both DSN readings are secretscrub's own objects, not copies. Assigned, not only imported, so
#: strict mypy lets a test name each on this module; a test disables each here by that name.
_DSN_PASSWORD = _SHARED_NARROW_DSN_PASSWORD
_WIDE_DSN_PASSWORD = _SHARED_DSN_PASSWORD
#: A PRIVATE KEY block, its body masked (BACKLOG #5550): secretscrub's object, assigned under the
#: same name so a test disables it in both layers by that name.
_PRIVATE_KEY_BLOCK = _SHARED_PRIVATE_KEY_BLOCK
#: A bare self-identifying token (BACKLOG #6131): secretscrub's object, assigned under the same name
#: for the same reason, and its replacement, which may write a "_" back after the placeholder.
_BARE_TOKEN = _SHARED_BARE_TOKEN
_BARE_REPL = _bare_token_repl(REDACTION_PLACEHOLDER)

# The tails each copy pattern holds, registered where secretscrub's ``_without_tails`` checks them,
# so a strip of this copy that changes nothing raises rather than leaving the comparison in
# :func:`redact_log_line` comparing a reading with itself.
_SHIPPED_TAILS.update(
    {
        id(_BEARER): (_BEARER_TAILS, _BYTES_PROBE),
        id(_MEFOR_SECRET): (_MEFOR_TAILS, _BYTES_PROBE),
        id(_CREDENTIAL_KV): (_KV_TAILS, _BYTES_PROBE),
        id(_KEY_MATERIAL): (_KV_TAILS, _BYTES_PROBE),
    }
)

# A long base64-ish run (>= 24 chars) that isn't otherwise matched — likely a key/token/encoded body.
_LONG_B64 = re.compile(r"\b[A-Za-z0-9+/]{24,}={0,2}\b")

# A leading log timestamp (ISO date, optional time). Protected from the shared engine PHI pass so the
# useful line timestamp survives that pass's DOB/date-run redaction — while a date *inside* the message
# body (a likely DOB) is still redacted. A non-ISO timestamp simply isn't protected here (over-redacted,
# the safe direction).
#
# The JSON log format (``logging_setup.JsonFormatter``) opens every line with the same timestamp as its
# ``time`` key, ``{"time": "2026-10-06T12:30:00Z", ...``, and that is carved too, together with its
# key and both quotes so the body keeps balanced quotes for the structured JSON pass. It survived
# without this only because the date pass read no date glued to a ``T``; vault BACKLOG #2784 made it
# read one, so without the carve every JSON line would lose its timestamp.
_LEADING_TS = re.compile(
    r'^\s*(?:\{"time": "\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z"'
    r"|\d{4}[-/]\d{2}[-/]\d{2}(?:[ T]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?)?)"
)


# WHY THE CREDENTIAL STAGE IS TWO LAYERS, AND WHY THE SHARED ONE RUNS AFTER THE PHI PASS
# (BACKLOG #2694).
#
# The goal was one vocabulary: call ``secretscrub.scrub_credentials`` and delete the copy above. That
# was built, and it printed values this copy hid. Measured 2026-10-06 against this module at
# ``1ef846c04c``, over 822,616 synthetic lines: 568,320 two-label lines (every keyword as a first label,
# with ASCII and fold-character prefixes, ten separators, every keyword as a second label, six value
# shapes), plus the seeded corpora in ``tests/test_log_redaction_secret_domain.py``. The shared pass
# alone, called where the copy ran (before the PHI pass), printed a value the copy hid on 11,888 lines.
#
# EVERY ONE OF THEM HAD A FIRST LABEL WITH A FOLD-CHARACTER HEAD, such as ``<U+212A>_password=``.
# ``secretscrub`` folds case globally, so it reads that label; this copy folds only its keywords, so
# it does not. Once the shared pass has the first label, its plain value runs to the second label and
# hits a residual ``secretscrub`` already states: a label of the same family glued on by "_", "." or
# "-", or a braced second value. So the second value prints. This copy never matched the first label,
# so it hid the second value and printed the first. Both printed a value on those lines, just not the
# same one, and trading one for the other is not a fix.
#
# So both layers run, this copy first. Two more choices keep the pair from printing anything this
# copy alone hid:
#
# * The shared pass runs AFTER the PHI pass. The PHI pass judges a line by its shape. Handed the
#   shared pass's output, it changed its verdict and printed a value on 12 lines of that corpus. After
#   it, the PHI pass sees the text this copy left. Since BACKLOG #5546 to #5550 that text can hold
#   a masked tail, and a review found the PHI pass then printing a name the line before the tails
#   hid; :func:`redact_log_line` compares the two readings on such a line and keeps the one without
#   the tails where they differ at anything but an "x".
# * The shared pass runs on the text BETWEEN this module's placeholders, one piece at a time. A second
#   pass reads a placeholder as a value and runs on into the next label:
#   ``pwd=[REDACTED]:password=[REDACTED]`` came out as ``pwd=[REDACTED]``. The value stays hidden, but
#   the reader loses which credential it was. Split there, the shared pass cannot read across a value
#   this module's own passes redacted. It can still read across the PHI pass's lowercase marker, which
#   is not split on. A line that ARRIVES holding the placeholder text is not split at all, so a value
#   written as ``<fold>_password=[REDACTED]<secret>`` cannot cut its own label off. The cost is that
#   such a line, which includes store error text this function already redacted once, can lose a
#   label again; its values stay hidden. Telling an inserted placeholder from a logged one would mean
#   changing the text the first layer and the PHI pass see, which is what keeps them unchanged.
#
# Over the same corpus, in ONE pass, the pair printed nothing this copy alone hid: 0 lines. The other
# way, it hid a value on 325,287 lines where this copy printed one. Control: with ``_KEY_MATERIAL``
# dropped from both layers, the same probe found 214,387 lines, so it can fail.
# ``test_the_bundle_prints_nothing_its_own_passes_hid`` keeps a smaller copy of that differential live.
#
# TWO PASSES ARE NOT COVERED BY THAT ZERO. Store error text runs through this function, then the
# write-time filter, then this function again in the bundle. Over the same corpus that path printed a
# value the old path hid on 1 line, and hid one the old path printed on 6,107. On that line both
# single passes print the value; only the old second pass hid it, by reading past it.
#
# THIS IS HALF OF #2694 AND NOT ALL OF IT. A word added to ``secretscrub`` now reaches every caller of
# this function -- at least the support archive, ``GET /logs/tail`` and the store error text the
# PostgreSQL, SQL Server and privilege checks build with it. It shares ``scrub_credentials`` only;
# the URL query-string filter is still the write-time chain's alone.
# ``test_a_word_added_to_the_shared_vocabulary_reaches_both_surfaces`` proves it for this function
# and the write-time pass; the caller list is read off the call graph. A word added only to the copy
# above still misses the write-time filters. The copy can go once ``secretscrub`` closes the fold-head
# residual above AND the shared pass, placed where the copy runs, prints nothing the copy hid on the
# full probe. That test file's fold-head control arm going red is the signal to re-run the probe, not
# the proof.
def redact_log_line(line: str) -> str:
    """Return ``line`` with PHI/secret patterns replaced by a redaction placeholder.

    Two layers: (1) on a line holding "-----", secretscrub's PRIVATE KEY block pattern (BACKLOG
    #5550), then the bundle-specific **secret** markers (``mfb64:`` bodies, ``MEFOR_*`` values,
    bearer/session tokens) the engine redactor does not carry; then (2) the shared engine **PHI**
    redactor (:func:`messagefoundry.redaction.redact`) for HL7-shaped spans (any segment id, not a
    fixed allowlist), free-text DOB/date runs, multi-token name runs, and the labelled values of FHIR
    JSON, DICOM tag dumps and XML (BACKLOG #1711) — so bundled logs match the
    stored-error PHI coverage (DELTA-07). Then the write-time credential vocabulary
    (:func:`messagefoundry.secretscrub.scrub_credentials`) runs over the text between the placeholders
    so far, or over the whole line when the line arrived holding the placeholder text (BACKLOG
    #2694); its last pass masks the words of a connection-string member's value. Then that member
    mask runs once more over the whole joined line (BACKLOG #5030), then secretscrub's widened DSN
    reading, over the whole line too (BACKLOG #5386). On a line a masked tail could fire on, the
    line is also read without the tails, the key-block pattern's included, and that reading is kept
    unless the tailed one differs from it only by characters written as "x" (the comment on the
    comparison below says why). Last, a long-base64 sweep for any residual key/token run and
    secretscrub's bare self-identifying token pattern (BACKLOG #6131), each hiding what it matches
    on the same text (:func:`_swept_as` says why), and the token pattern once more. A line holding a
    backslash escape is read twice, with and without BACKLOG #6297's escape readings, and the
    reading without them is kept where the other prints a value word it hid, label words and label
    prefixes left out of that count; a label prefix it hid is masked in the escape reading instead.
    A value word spelled as a label word is not compared, a known miss.
    The leading log timestamp is carved off first so the engine's date pass doesn't scrub it. This errs
    toward over-redaction (e.g. a capitalized two-word phrase in ordinary log text may be scrubbed) —
    the correct trade-off for a file that leaves the box."""
    ts = _LEADING_TS.match(line)
    prefix, original = (line[: ts.end()], line[ts.end() :]) if ts else ("", line)
    logged_placeholder = REDACTION_PLACEHOLDER in original

    def layers(
        body: str, read: Callable[[re.Pattern[str]], re.Pattern[str]], scrub: Callable[..., str]
    ) -> str:
        # First, before the PHI pass rewrites a PRIVATE KEY block's markers (BACKLOG #5550).
        if "-----" in body:
            body = read(_PRIVATE_KEY_BLOCK).sub(_keep_key_marker, body)
        body = _MFB64.sub(REDACTION_PLACEHOLDER, body)
        body = read(_MEFOR_SECRET).sub(_keep_label, body)
        body = read(_BEARER).sub(_keep_label, body)
        body = _AUTH_SCHEME.sub(_keep_scheme, body)
        body = read(_CREDENTIAL_KV).sub(_keep_label, body)
        body = read(_KEY_MATERIAL).sub(_keep_label, body)
        body = _DSN_PASSWORD.sub(_keep_dsn_user, body)
        body = _redact_phi(body)  # shared engine PHI pass: HL7 segments/field runs + DOB + names
        # The second credential layer; see the comment above this function.
        pieces = [body] if logged_placeholder else body.split(REDACTION_PLACEHOLDER)
        body = REDACTION_PLACEHOLDER.join(
            scrub(piece, placeholder=REDACTION_PLACEHOLDER) for piece in pieces
        )
        # A connection-string member, its value's words masked to the next ";" (BACKLOG #5030).
        # secretscrub's own pattern and mask, not a copy, run after the PHI pass and the second
        # layer and before only the widened DSN pass and the long-base64 sweep below, so it reads
        # what they left, and over the whole joined body, since this module's placeholder can sit
        # inside the value (``;PWD=[REDACTED] kx,Pw&mv;``), where the split above cut it. It masks
        # words only, so the PHI pass and the labels of a later redaction of this line read the
        # same separators; secretscrub's comment on the pattern says why that matters.
        if ";" in body:
            body = _CONNECTION_STRING_MEMBER.sub(_mask_member, body)
            body = _CONNECTION_STRING_FIRST_MEMBER.sub(_mask_member, body)
        # The widened DSN reading, last and over the whole line (BACKLOG #5386): at least a
        # password-only DSN, and a password holding an "@" that the narrow copy above cut at its
        # first one; the comment on secretscrub's _WIDE_DSN_PASSWORD says what else. It does not
        # reach past a label a pass reads, a query key the write-time filter hides included,
        # whether or not a pass above hid its value; the comment on _DSN_PASSWORD says which.
        if "@" in body and "://" in body:
            body = _WIDE_DSN_PASSWORD.sub(_keep_dsn_user, body)
        return body

    # Both readings leave a bare self-identifying token in place (BACKLOG #6131): a tail writes one
    # as "x" and that pass writes the placeholder, so read inside them it flipped the comparison
    # below; secretscrub's _hide_bare_tokens says what that printed. It runs last instead, beside
    # the long-base64 sweep on the same text; _swept_as says why neither may run first.
    # THE MASKED TAILS' CONTROL (BACKLOG #5546 to #5550), stated on ``_NO_LABEL_BEFORE`` in
    # secretscrub. The first layer's tails mask text before the PHI pass reads it, and a masked
    # token can end a name run or an HL7 segment that pass would have hidden. So on a line a tail
    # could fire on, the line is read again without them, and the tailed reading is kept only where
    # it is that reading with characters written as "x". Compared before the long-base64 sweep,
    # which reads an "x" run as base64 and only ever hides more. The two take secretscrub's
    # token-key union together or not at all (token_key_decided_once says why).
    def tailed() -> str:
        with without_bare_tokens():
            return layers(original, _same, scrub_credentials)

    def reading() -> str:
        if could_take_a_tail(original):

            def readings() -> tuple[str, str]:
                shipped = tailed()
                with without_bare_tokens():
                    return shipped, layers(
                        original, _without_tails, scrub_credentials_without_tails
                    )

            body, before = token_key_decided_once(readings)
            if not _mask_only(before, body):
                body = before
            elif body != before:
                # The sweep reads a masked run as base64 and would join runs the reading before
                # kept apart, so it hides exactly the runs it hides there, at the same places, and
                # the tokens the token pass finds there with them.
                return _BARE_TOKEN.sub(_BARE_REPL, _swept_as(before, body, _LONG_B64, _BARE_TOKEN))
        else:
            body = tailed()
        return _BARE_TOKEN.sub(_BARE_REPL, _swept_as(body, body, _LONG_B64, _BARE_TOKEN))

    # BACKLOG #6297's escape readings, kept only where they print no value word the reading without
    # them hid, as _value_words counts one, and with each label prefix that reading hid masked.
    # A value word spelled as a label word is not counted, a known miss. This module's first layer
    # and member mask read the label an escape reading wrote, so
    # ``password = {v}w_-token\" = \"u\"`` printed ``w``, which the code before masked (code review,
    # round four of this change). secretscrub's ``without_escape_readings`` is that reading. The
    # two take the token-key union together or not at all, as the masked tails' pair does.
    if not could_read_an_escape(original):
        return prefix + reading()

    def both() -> tuple[str, str]:
        shipped = reading()
        with without_escape_readings():
            return shipped, reading()

    shipped, plain = token_key_decided_once(both)
    printed = _value_words(shipped) - _value_words(plain)
    if printed:
        return prefix + plain
    # A word the escape reading turned into a label's prefix, as ``Ck2`` in ``{}Ck2_token\\"``,
    # which the reading without it masked inside a run-on value: _value_words leaves it out, so it
    # is masked here rather than printed. Not by keeping the reading without the escapes, which
    # prints the label's value on the same lines (Lander hold on PR 3543, item 1). The mask splits
    # words as _words does, so it masks every copy _words counts.
    words = _prefix_words_printed(shipped, plain)
    return prefix + (_mask_words(shipped, words) if words else shipped)


def _prefix_words_printed(shipped: str, plain: str) -> set[str]:
    """The label-prefix words ``shipped`` prints more often than ``plain`` does, label words and
    mask runs left out, as :func:`_value_words` leaves them out."""
    prefixes = _label_prefix_words(shipped)
    extra = _words(shipped, REDACTION_PLACEHOLDER) - _words(plain, REDACTION_PLACEHOLDER)
    return {
        word
        for word in extra
        if word.lower() in prefixes and word.lower() not in _LABEL_PIECES and set(word) - set("xX0")
    }


def _mask_words(text: str, words: set[str]) -> str:
    """``text`` with every copy of each of ``words`` written as a mask, letters as "x" and digits
    as "0", the words read as ``_words`` reads them: an escape it reads as a break is kept and
    splits the runs around it, so ``\\tFn4`` holds the word ``Fn4`` here too."""

    def mask(run: re.Match[str]) -> str:
        word = run.group()
        return word.translate(_MEMBER_ALNUM_MASK) if word in words else word

    out: list[str] = []
    pos = 0
    for escape in _ESCAPE_SEQUENCE.finditer(text):
        out.append(_WORD_RUN.sub(mask, text[pos : escape.start()]))
        out.append(escape.group())
        pos = escape.end()
    out.append(_WORD_RUN.sub(mask, text[pos:]))
    return "".join(out)


#: The pieces of every label word, which :func:`_value_words` leaves out.
_LABEL_PIECES = frozenset(
    {"mefor"}
    | {
        piece
        for word in (*_CREDENTIAL_WORDS, *_TOKEN_WORDS, *_KEY_LABEL_WORDS)
        for piece in word.replace("-", "_").split("_")
    }
)


def _value_words(text: str) -> Counter[str]:
    """The words ``text`` prints, less label words and mask runs (letters written as "x", digits as
    "0"). An escape reading writes ``token\\"`` as the label ``token`` where the reading without it
    masked the word inside a run-on value, so a label word alone is no value the escape reading
    printed; counted, it sent 249 of 3,000 escape-dense lines to the reading without the escapes,
    and on 248 of them that printed a value the escape reading hid (code review, round five)."""
    prefixes = _label_prefix_words(text)
    return Counter(
        {
            word: count
            for word, count in _words(text, REDACTION_PLACEHOLDER).items()
            if word.lower() not in _LABEL_PIECES
            and word.lower() not in prefixes
            and set(word) - set("xX0")
        }
    )


#: A run of ASCII letters and digits, for :func:`_label_prefix_words`.
_WORD_RUN = re.compile(r"[A-Za-z0-9]++")


def _label_prefix_words(text: str) -> set[str]:
    """The words of ``text`` that open a prefixed label: up to six words, each joined to the next
    by one "." or "_", before a label word, as ``client`` in ``client_secret``. Not by "-", which
    glues a run-on value to a later label, as in ``v-secret``. Counted as
    printed, the prefix of a label the escape reading wrote sent the bundle to the reading without
    the escapes, which printed a value (code review, round five of this change). An escape reads
    as a break, as ``_words`` reads it, so ``\\nCk2_token`` opens the label with ``Ck2``."""
    text = _ESCAPE_SEQUENCE.sub(" ", text)
    runs = list(_WORD_RUN.finditer(text))
    found: set[str] = set()
    for at, run in enumerate(runs):
        if run.group().lower() not in _LABEL_PIECES:
            continue
        back = at
        while back > 0 and at - back < 6:
            before = runs[back - 1]
            if before.end() + 1 != runs[back].start() or text[before.end()] not in "._":
                break
            back -= 1
            found.add(before.group().lower())
    return found


def _swept_as(before: str, after: str, sweep: re.Pattern[str], tokens: re.Pattern[str]) -> str:
    """``after``, which is ``before`` with characters written as "x", with every span the
    long-base64 ``sweep`` or the bare-token pattern ``tokens`` matches on ``before`` replaced at the
    same place, so
    the result is ``before`` so replaced with characters written as "x". Overlapping spans are
    hidden as one, ending in the replacement of the span that ends last, so a token's "_" written
    back stays after its placeholder.

    Both patterns read the one text, so each hides what it would hide run first. Run one after
    the other, the sweep first hid a token's header of 24 or more characters alone, and the token
    pass then no longer read the payload and signature as a token, so they printed; the token pass
    first left base64 glued on before or after the token by ``+`` or ``/``, too short for the
    sweep alone, which the sweep first read as one run with the token. The caller runs the token
    pass once more over the result, as it ran over the swept line before."""
    spans = sorted(
        [(run.start(), run.end(), REDACTION_PLACEHOLDER) for run in sweep.finditer(before)]
        + [(tok.start(), tok.end(), _BARE_REPL(tok)) for tok in tokens.finditer(before)]
    )
    merged: list[tuple[int, int, str]] = []
    for start, end, repl in spans:
        if merged and start < merged[-1][1]:
            first, last, kept = merged[-1]
            merged[-1] = (first, max(last, end), repl if end >= last else kept)
        else:
            merged.append((start, end, repl))
    out: list[str] = []
    pos = 0
    for start, end, repl in merged:
        out.append(after[pos:start])
        out.append(repl)
        pos = end
    out.append(after[pos:])
    return "".join(out)


def split_log_lines(text: str) -> list[str]:
    """``text`` split into log lines at LF, CR and CRLF, and nowhere else (vault BACKLOG #2563).

    ``str.splitlines`` also ends a line at VT, FF, U+001C to U+001E, U+0085, U+2028 and U+2029. The
    write-time scrub (:func:`~messagefoundry.controlchars.scrub_control_chars`) has escaped all of them
    since vault BACKLOG #2815, but a line written before that, or by another tool, can still hold one,
    and would read back as two records. The three endings kept are the ones a universal-newline file
    read recognises, so on those the result equals ``text.splitlines()`` exactly. At least both log
    tail readers split here, the web console viewer and the support bundle; a new reader should too."""
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    if lines[-1] == "":
        lines.pop()  # a final line ending closes the last line; it does not open an empty one
    return lines


#: The code points ``str.splitlines`` breaks at beyond CR and LF: VT, FF, U+001C to U+001E,
#: U+0085, U+2028 and U+2029. Written as escapes so no editor shows one as a line break.
_SPLITLINES_ONLY_BREAK = re.compile(r"([\x0b\x0c\x1c-\x1e\x85\u2028\u2029])")


def redact_log_record(line: str) -> str:
    """:func:`redact_log_line` over one line from :func:`split_log_lines`, piece by piece.

    The line stays whole, but each run between the code points in ``_SPLITLINES_ONLY_BREAK`` is
    redacted on its own, which is what the readers did while they split there. Redacting the joined
    line instead would let a pattern span the break and redact LESS: the name-run pattern caps its
    token count, so ``DOE JANE`` + U+2028 + ``ROE RICHARD SMITH`` leaves ``SMITH`` behind as one run,
    where the two pieces each redact in full."""
    parts = _SPLITLINES_ONLY_BREAK.split(line)
    parts[::2] = [redact_log_line(part) for part in parts[::2]]
    return "".join(parts)


def redact_log_text(text: str) -> str:
    """Redact every line of a multi-line block (the log tail), preserving line breaks.

    A PRIVATE KEY block whose body lines are lines of their own is masked across them first
    (:func:`mask_key_body_lines`), since no single line holds the whole block."""
    lines = mask_key_body_lines(split_log_lines(text))
    return "\n".join(redact_log_record(ln) for ln in lines)


#: One line :data:`_PRIVATE_KEY_BLOCK` reads as body, whole, so that its body runs on past the line
#: break after it: the block pattern's own body-line and separator fragments, under its flag, with
#: an escaped line break between the pieces of one line.
_KEY_BODY_PIECE = _KEY_LINE + r"[ \t]*+(?=" + _KEY_SEPARATOR + r"|\Z)"
_WHOLE_KEY_BODY_LINE = re.compile(
    r"(?i)" + _KEY_BODY_PIECE + r"(?:[ \t]*+" + _KEY_SEPARATOR + _KEY_BODY_PIECE + r")*+"
)


def key_body_mask_from(lines: list[str], start: int) -> int:
    """The index to run :func:`mask_key_body_lines` from so that ``lines[start:]`` comes out as it
    does from the whole list (BACKLOG #5550): the nearest line before ``start`` that a block's body
    cannot run on past, or 0.

    A block's body runs on from one line to the next only over a line it reads as body whole
    (:data:`_WHOLE_KEY_BODY_LINE`), so a block that covers a line at or after ``start`` has its
    BEGIN line at or after the nearest earlier line that is not one. Masking from there costs the
    lines from there on, not the whole list. A run of whole body lines before ``start`` is scanned
    back over to its first line, so there the cost is the run's length.

    The list may be cut short at the end too, as ``GET /logs/tail`` cuts it at its page's end: a
    body line is masked the same whatever follows it, since the pattern reads the end of the text
    where it reads a line break, and the mask writes each line from that line alone.

    The equivalence holds for ``lines`` as :func:`split_log_lines` returns them, where no element
    holds a "\\n". An element outside the span masked, before the returned index or after an end
    cut, that holds one breaks it: over the whole list :func:`mask_key_body_lines` then returns
    every line unchanged, while over the span it may still mask a block, so the span errs toward
    masking more, not less."""
    index = min(start, len(lines))
    while index > 0 and _WHOLE_KEY_BODY_LINE.fullmatch(lines[index - 1]):
        index -= 1
    return max(index - 1, 0)


def mask_key_body_lines(lines: list[str]) -> list[str]:
    """``lines`` with each line after a BEGIN line that a PRIVATE KEY block's body covers whole
    written as secretscrub's key-block mask writes it, one character for one (BACKLOG #5550).

    ``lines`` is what :func:`split_log_lines` returns: no element holds a "\\n" (one that does is
    returned unchanged, with every other line). :func:`redact_log_line` can mask a block inside one
    line, and so one whose line breaks are escaped, but a block with real line breaks reaches it one
    line at a time, where no line holds its BEGIN marker and its body together. A body line of 24 or
    more base64 characters fell to the long-base64 sweep, and a shorter one, such as a block's padded
    last line, printed. So the block is found over the joined lines, and only the lines its body
    covers from their first character to their last are replaced, each with what the mask writes for
    it, so no character of the key itself is left on them. The mask writes as "x" every character
    of such a line but these, which it leaves as they were: its spaces and tabs, an escaped line
    break in it, and a ``Proc-Type:`` or ``DEK-Info:`` header line whole. So "=" padding, and a
    letter the pattern's case-insensitive classes read beyond ASCII, become "x" too. A later pass still reads
    the result: the long-base64 sweep reads a run of 24 or more "x" as base64 and replaces it.
    Every other line stays as it was.

    At least these still print as before: a last body line that shares its line with an escaped line
    break, as in ``<body>\\n-----END ...``, and is too short for the sweep; a body whose lines each
    carry a log record's own prefix, such as a timestamp, which the block pattern does not read as
    body lines; a block whose BEGIN line is not among ``lines``; and every gap of secretscrub's
    pattern, such as a body line ending in a label word. A block with no END marker is masked to its
    last line boundary, so a line after it that reads as a base64 run, such as a single word, is
    masked too."""
    if not any("-----" in line for line in lines) or any("\n" in line for line in lines):
        return lines
    joined = "\n".join(lines)
    out = lines
    index, cursor = 0, 0
    for block in _PRIVATE_KEY_BLOCK.finditer(joined):
        start = block.start("key_body")
        body = block.group("key_body")
        if "\n" not in body:
            continue  # every line break in it is escaped, so it sits on one line, left to that line's pass
        masked = _braced_tail(block)  # the body masked, one character for one
        # The first real line break in the body ends the BEGIN line, which the line pass masks
        # itself; every later piece starts a line, and is that whole line unless it is the last
        # and ends at an escaped line break inside it.
        index += joined.count("\n", cursor, start) + 1
        offset = body.index("\n") + 1
        for piece in body[offset:].split("\n"):
            if len(lines[index]) == len(piece):
                if out is lines:
                    out = list(lines)
                out[index] = masked[offset : offset + len(piece)]
            offset += len(piece) + 1
            index += 1
        index -= 1
        cursor = block.end()
    return out


def _keep_label(m: re.Match[str]) -> str:
    """Replace a ``<label>=<value>`` match, keeping the label so a reviewer sees WHICH credential
    leaked, and never the value. Group 1 is the label in every pattern that uses this."""
    return f"{m.group(1)}={REDACTION_PLACEHOLDER}{_braced_tail(m)}"


def _keep_scheme(m: re.Match[str]) -> str:
    """Replace a bare ``Bearer <tok>`` match, keeping the scheme word and hiding the credential."""
    return f"{m.group(1)} {REDACTION_PLACEHOLDER}{_braced_tail(m)}"


def _keep_dsn_user(m: re.Match[str]) -> str:
    """Replace the password span of a URL-shaped DSN, keeping ``scheme://user`` and the ``@``, by
    secretscrub's own replacement, so the two surfaces cannot drift apart."""
    return _dsn_password_repl(m, REDACTION_PLACEHOLDER)
