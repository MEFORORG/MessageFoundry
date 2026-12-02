# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The credential-label vocabulary every log sink scrubs by, stated once (BACKLOG #1478).

A **neutral leaf**: the stdlib and two other neutral leaves only, ``controlchars`` and, imported
inside the one check that needs it, ``redaction``; no engine, config, FastAPI or Qt imports, so both the
write-time log handler filters (``logging_setup``) and the read-time support-bundle redactor
(``support/redact.py``) can depend on it. It lives at the package root beside the other neutral leaves
(``redaction``, ``controlchars``, ``credential``, ``netaddr``) for the reason ``credential``'s docstring
already gives, and ``logging_setup`` imports it the way it imports ``controlchars`` -- **for its
DEFINITION rather than its behaviour**.

WHY IT EXISTS. The three filters ``logging_setup._install_phi_filters`` puts on every handler carried
no credential vocabulary at all. Measured 2026-09-06 by driving all three in sequence over a
``LogRecord``: ``encryption_key=``, ``vault_token=``, ``client_secret=``, ``ad_bind_password=``,
``tls_key_password=``, ``private_key=`` and ``Authorization: Bearer <tok>`` all passed **verbatim**,
with the OIDC ``code=``/``state=`` control scrubbing in the same run. Those filters run at WRITE time,
on the stdout handler NSSM captures **and on the off-box syslog forwarder** -- streams 1 and 4 of
``docs/PHI.md`` section 7, which owns that inventory and is not restated here. ``support/redact.py``
is a **second** pass, over the support archive and ``GET /logs/tail``; it reads a log already
written, so it can never reach a record on its way to a collector.

WHAT IS HERE AND WHAT IS DELIBERATELY NOT. This module carries the **credential-label** patterns and
nothing else. Three markers that ``support/redact.py`` applies stay there, because they are properties
of *that* surface rather than of the vocabulary:

* ``_MFB64`` -- an ADR 0028 base64 body carriage. A message body is PHI, owned by
  :mod:`messagefoundry.redaction` and by the "never log full bodies at INFO+" rule (PHI.md section 1),
  not by a credential vocabulary.
* ``_LONG_B64`` -- a >= 24-char base64 run, redacted as a backstop. Over-redaction is the right
  direction for a file that leaves the box; it is the wrong direction for the operator's live console,
  where it would eat an ``idempotency_key`` (58 occurrences in this tree against ``private_key``'s 22,
  censused under BACKLOG #1475) -- the identifier an operator traces a message through the staged
  pipeline by.
* ``_LEADING_TS`` -- carves a log-FILE line's leading timestamp off before the PHI date pass. A
  ``LogRecord`` carries its timestamp in ``record.created``, not in the message, so there is nothing to
  carve.

AND THE OTHER BOUNDARY, because it looks like a duplicate and is not.
``logging_setup.CredentialQueryScrubFilter`` hides the value after its own short list of keys --
``code``, ``state``, ``id_token``, ``access_token``, ``token``, ``session_state`` -- wherever one
starts at a word boundary and is followed by "=". Its pattern has NO query-string anchor: it fires on
any ``key=value`` in the line, so ``worker state=RUNNING code=404`` prints as
``worker state=<redacted> code=<redacted>`` (measured). The tuple, ``_CREDENTIAL_QUERY_KEYS``, is
defined here and ``logging_setup`` re-exports it (BACKLOG #5386), so the widened DSN reading can stop
at those keys.

The two lists overlap and are not the same. This module's label rules read ``token``,
``id_token`` and ``access_token`` as labels too, through ``_BEARER``'s ``token`` word, so
:func:`scrub_credentials` hides ``token=``, ``id_token=`` and ``access_token=`` values on its own.
They do NOT read ``code``, ``state`` or ``session_state``: :func:`scrub_credentials` leaves
``code=404``, ``state=RUNNING`` and ``session_state=abc`` as they were (measured). ``code`` and
``state`` are ordinary operational vocabulary, so admitting them to this module's rules would add
nothing on the paths that already run the query filter, and would extend the over-redaction of
operator diagnostics that filter already does to a surface that does not run it, such as the
support bundle's read-time pass. That list also carries a ruling about two names deliberately
absent from it (docs/PHI.md section 7, BACKLOG #1184), which a merge would disturb. Two
vocabularies with a stated boundary, not one vocabulary stated twice.

COST, because this runs on EVERY record and the read-time pass does not. Measured 2026-09-06 as the
MINIMUM single-call time over interleaved samples -- a minimum is the one statistic the load of a
fleet-shared box cannot inflate. What this module ADDS to the four-filter chain, per record:

=====================================================  =============
line                                                   added
=====================================================  =============
plain 65-char operational line                          **0.9 us**
a real credential line (``ad_bind_password=...``)        **3.7 us**
6 KB hyphen-and-dot run, naming no credential word         15 us
6 KB base64url, naming one credential word               0.49 ms
6 KB hyphen-and-dot run naming EVERY family             **21 ms**
=====================================================  =============

The first two are the cost that is actually paid, and they are the numbers this module is shaped by.

The last is the adversarial ceiling, stated rather than hidden: log text is attacker-influenceable, and
:data:`_LABEL_PREFIX`'s bounded repetition is O(6N) per word-boundary start position, so a long
dotted-or-hyphenated run that names every family defeats every admission gate. It is not a NEW class of
hazard -- :func:`messagefoundry.redaction.redact` costs **33 ms** on the same 6 KB line, before this
module runs at all, and ``support/redact.py`` has the identical property on ``GET /logs/tail`` today.
THE CEILING IS A ``_LABEL_PREFIX`` NUMBER AND IT IS THE WHOLE CEILING, which is a claim only since
BACKLOG #1547: :data:`_DSN_PASSWORD`'s scheme class was reachable from every word boundary in the same
"." and "-" run, so the same run carrying a ``://`` cost 302 ms at 16 KB rather than 21 ms. That one is
anchored now, and the reasoning and the numbers live on the pattern rather than here. Deliberately no
figure at this site: it was restated as 0.18 ms and went stale against the pattern's own the first time
that pattern was touched. No magnitude claim either -- the ratio differs depending on whether you read
the pattern alone or this module's ceiling, and a summary that picks one silently is how the last
restatement went wrong.
It was NOT bought down further: the obvious lever, a bounded lookahead requiring a separator near the
label, would silently stop scrubbing a credential whose label is longer than the bound. Trading a
silent security narrowing for time on a synthetic input, against a cost this module does not dominate,
is the wrong direction.

WHAT KEEPS THE REAL NUMBERS SMALL is the admission gating described below -- a folded substring
test, not a compiled alternation, and one per pass rather than one shared. Between them they took the
plain line from 4.4 us to 0.9 us and the credential line from 7.8 us to 3.7 us; the 6 KB run naming no
credential word went from 0.39 ms to 15 us.

WHAT BACKLOG #1685's QUOTED-VALUE ALTERNATES COST, measured 2026-09-14. **A DIFFERENT INSTRUMENT FROM
THE TABLE ABOVE, and the numbers are not comparable to it:** that table is what the whole MODULE adds
to the four-filter chain per record, while these are one ``_CREDENTIAL_KV.sub`` call against a
reconstruction of the pre-#1685 pattern, minimum over 25 interleaved rounds of 20 passes. Every shape
that occurs in real log text got FASTER or stayed level -- plain line 2.18 against 2.27 us, credential
line 1.35 against 1.39, a quoted value with a space 1.37 against 2.34, a well-formed braced password
4.10 against 4.61, a 400-character braced password 6.77 against 40.00 (the old pattern made many small
matches where this makes one), and the 6 KB adversarial run naming every family level within noise at
359 against 357 us.

ONE SHAPE GOT SLOWER AND IT IS STATED RATHER THAN HIDDEN: a 6 KB line whose credential value opens "{"
and never closes costs **83 us against 25 us**. The walk is linear and runs twice -- once for
:data:`_ODBC_BRACED`, which fails at end of line, then once for :data:`_ODBC_BRACED_OVERRUN`, which
succeeds. It is 3x a number that was already 250x below this module's own adversarial ceiling, and the
sibling shape with many such labels went the other way, 64 us against 141. Not bought down further: a
``{0,N}`` bound measured 32 us on that line and costs correctness elsewhere, for the reason
:data:`_ODBC_BRACED` records.

WHAT THE STOP BEFORE A QUOTED LABEL COSTS, measured 2026-10-04. A THIRD INSTRUMENT, comparable to
neither paragraph above: one whole ``scrub_credentials`` call against the module as it stood at
``50a4a3dccb``, minimum over interleaved rounds. The table above still holds, because every shape it
names is level: the plain line 0.58 against 0.57 us, the credential line 3.37 against 3.44, a quoted
credential line 3.21 against 3.21, and each 6 KB run ending at the end of the line within 3 percent.
That is :data:`_NO_QUOTED_LABEL_AFTER`'s fast path; without it the credential line cost 41 percent
more. A line where the stop actually runs pays for it: a two-label line 5.70 against 7.12 us, and it
now redacts the second password. The costliest shape measured that day was a 6 KB value whose run
ends on a quote, which forces the token walk: 24 against 764 us, linear at 7.6x to 8.0x for 8x the
length over four adversarial shapes, a quoted run of spaces among them. IT IS NOT THE CEILING. A
review on 2026-10-05 measured costlier ones, because the underscored-prefix check walks at every run
start: ``token=x`` then ``;a_a_a_a_a_a_a`` repeated, ending on a quote, cost 0.41 ms at 2 KB,
1.2 ms at 6 KB and 3.3 ms at 16 KB, about 8x for the 8x from 2 KB to 16 KB. That is linear and
under this module's 21 ms ceiling above, and under the 33 ms the PHI pass spends on such a line.

WHAT :data:`_KV_QUOTED_VALUE` COSTS, measured 2026-10-05 the same way, against the plain quoted form in
the same pattern. The paragraph above predates it. An ordinary quoted credential line is level, 4.05
against 4.04 us, because its fast path is the plain form. A quoted value whose last character is ":",
"=" or a space takes the walk. Measured on "=" and a space: 3.95 against 4.54 us, and 44 against
572 us for a 6 KB one. Linear, and under the ceiling above.

WHAT :data:`_BRACED_RUN_ON` COSTS (BACKLOG #2966), measured 2026-11-06 the third paragraph's way,
one whole ``scrub_credentials`` call against the module before it. The plain line and the credential
line are level, 1.29 against 1.26 us and 5.08 against 4.97, inside this box's noise. A value whose run
holds a "{" now walks rather than taking the fast path: a token value then a braced ``PWD=``, the line
the change is for, costs 7.5 against 6.1 us, and a ``MEFOR_STORE_DSN`` holding one 7.8 against 5.0.
Three 6 KB runs built to make every check walk are level within 6 percent: braced runs, unclosed
``PWD={`` labels, and closed spaced ones, the last 1.21 against 1.15 ms. Those figures were measured
before the braced tail began checking for a label; the growth tests in
``tests/test_log_redaction_secret_domain.py`` bound the unclosed-label run alone. A review measured
two shapes they do not cover, on 2026-11-06: a 6 KB ``session={a:1}{a:1}...`` value, which now walks
because the fast path refuses any "{", 0.83 against 0.045 ms, and a 6 KB braced tail of short words,
which the tail mask then walked word by word, 4.9 against 0.9 ms. Both grew linearly, under the
ceiling above. Every figure in this paragraph predates the allowlist tail, which checks for no label
and masks with one ``str.translate``; it was not measured again.

WHAT THE CAMELCASE READING COSTS (BACKLOG #5545), measured 2026-11-10 the third paragraph's way: one
whole ``scrub_credentials`` call against the module at ``82ddcd03bc``, minimum over interleaved
rounds, on a shared box whose absolute figures sit above the table's. The table above is left as
measured, because it is a different instrument. A line holding no camelCase or compound label takes
one reading and a probe for one (:func:`_reads_camel`). The plain line costs 0.80 against 0.60 us,
because the admission gate's substring sweep grew from 15 words to 23. A credential line costs 7.7
against 5.7 us, the probe and every start position also trying the camelCase start. A 6 KB
base64url run naming one word costs 0.13 against 0.070 ms. The 6 KB hyphen-and-dot run naming every
family, the adversarial ceiling above, costs 5.9 against 4.2 ms. A 6 KB value of alternating
lower-case and capital letters ending on a quote, which forces the value walk to check before every
unit, costs 1.4 against 0.084 ms. A line that does hold one pays for both readings and the trace
that joins them (:func:`_union`), and these are stated rather than hidden: a camelCase credential
line 13 against 5.2 us, a 6 KB run of alternating letters naming every family and a compound key
word 3.1 against 0.51 ms, the quote-ended value above under ``accessToken=`` 1.1 against 0.19 ms,
and 6 KB of nothing but ``aToken=b;`` labels, one traced match each, 6.0 against 1.7 ms. Each sits
under the ceiling. Since BACKLOG #5386 such a line also pays for :func:`_union`'s shortcut probe,
which these figures predate and do not include. ``tests/test_secretscrub_camelcase_label.py``
times four of these shapes for linear growth: ``_BEARER`` alone on a mixed-case run, the
quote-ended value under both labels, and the line of labels. The others were measured at 6 KB
alone.
"""

from __future__ import annotations

import contextlib
import contextvars
import functools
import re
from collections import Counter
from collections.abc import Callable, Iterator

from messagefoundry.controlchars import scrub_control_chars

__all__ = [
    "CREDENTIAL_PLACEHOLDER",
    "credential_query_params",
    "has_credential_like_segment",
    "mask_private_key_blocks",
    "scrub_credentials",
]

#: What a scrubbed credential VALUE is replaced with. Matches
#: :class:`logging_setup.CredentialQueryScrubFilter`, so one log line cannot carry two spellings of
#: "a credential was here". A caller wanting a different marker passes ``placeholder=`` --
#: ``support/redact.py`` passes its ``[REDACTED]``, since it calls this pass (BACKLOG #2694).
CREDENTIAL_PLACEHOLDER = "<redacted>"

#: Label tails that mean "a credential value follows". Bare ``key`` is deliberately absent: it is
#: ordinary vocabulary here (code-set keys, cache keys, dictionary keys all appear as ``key=`` in log
#: text), so it would discriminate nothing. The credential-bearing spellings are carried by
#: :data:`_TOKEN_WORDS` and :data:`_KEY_MATERIAL_WORDS` instead.
_CREDENTIAL_WORDS = ("password", "passwd", "passphrase", "pass", "pwd", "secret", "credential")

#: Label tails naming a bearer/session/API credential.
_TOKEN_WORDS = ("authorization", "bearer", "token", "session", "api_key", "api-key", "apikey")

#: Key MATERIAL labels, as LITERAL alternates rather than a general rule.
#:
#: This list is BACKLOG #1475's measurement, reused rather than re-derived: those four names are the
#: engine credential settings that no suffix rule and no general ``key`` rule can safely reach.
#: ``encryption_keys_retired`` and ``intake_api_key_next`` do not END in a key word, so a suffix rule
#: misses them; a "key word anywhere in the label" rule reaches them and also eats
#: ``intake_api_key_header`` (a header NAME the engine classifies non-secret on purpose),
#: ``private_key_file`` (a path) and ``encryption_key_ref`` (a reference), plus the ordinary
#: ``_key``/``_keys`` vocabulary. ``smart_private_key`` needs no alternate: :data:`_LABEL_PREFIX`
#: reaches it.
#:
#: NOT DERIVED FROM THE ENGINE REGISTRIES AT RUNTIME, and that is a decision rather than a limitation.
#: ``config/settings.py`` imports ``LOG_LEVELS`` from ``logging_setup``, so a ``logging_setup`` that
#: imported the registries back would close a cycle. Even without that, BACKLOG #1475 already refused
#: the runtime read on its own ground: ``_SECRET_SETTING_KEYS`` is ``/metadata``'s redaction policy, so
#: a name dropped from it for a display reason would silently stop being scrubbed. A literal list
#: cannot be weakened by a registry edit; the derived guard in
#: ``tests/test_log_redaction_secret_domain.py`` catches the drift loudly instead.
_KEY_MATERIAL_WORDS = (
    "encryption_keys_retired",
    "encryption_key",
    "private_key",
    "intake_api_key_next",
)

#: Key MATERIAL labels written as ONE compound word, the way Azure and cloud SDKs spell a key secret:
#: ``AccountKey=`` in a storage connection string, ``SharedAccessKey=`` in a Service Bus or Event Hubs
#: one, ``accessKey`` or ``secretKey`` in an SDK's configuration, and ``privateKey`` or
#: ``encryptionKey``, the engine's own key settings as camelCase configuration spells them, and
#: ``secondaryKey``, ``masterKey`` and ``subscriptionKey`` from Azure key listings (BACKLOG #5545).
#: ``primaryKey`` is LEFT OUT on purpose, though Azure names a storage key that way: it is ordinary
#: database vocabulary in a log line, so it would discriminate nothing, the reason bare ``key`` is out.
#:
#: A NAMED LIST, NOT A ``key`` RULE, because bare ``key`` is deliberately absent from every family here
#: (the comment on :data:`_CREDENTIAL_WORDS` says why), and a camelCase ``Key`` tail would read
#: ``partitionKey``, ``rowKey`` and ``publicKey`` as credentials. The URL query detector's
#: :data:`_QUERY_NOT_CREDENTIAL_TAILS` names those exclusions, and
#: ``tests/test_secretscrub_camelcase_label.py`` holds this list clear of every one of them. Each
#: word must END the label, as every keyword here must, so ``SharedAccessKeyName=``, which names a
#: key rather than holding one, keeps its value.
#:
#: Read by :data:`_KEY_MATERIAL`, as a whole word (``AccountKey=``) or after a camelCase capital
#: (``StorageAccountKey=``). NOT added to :data:`_KEY_MATERIAL_WORDS`: that list is BACKLOG #1475's
#: measured set of engine settings, and ``redaction``'s glued-label pattern and the query detector
#: both read it.
_COMPOUND_KEY_WORDS = (
    "sharedaccesskey",
    "accountkey",
    "accesskey",
    "secretkey",
    "authkey",
    "privatekey",
    "encryptionkey",
    "secondarykey",
    "masterkey",
    "subscriptionkey",
)

#: Every word :data:`_KEY_MATERIAL` reads as a label.
_KEY_LABEL_WORDS = _KEY_MATERIAL_WORDS + _COMPOUND_KEY_WORDS

#: Query-string parameters that carry a credential and must never reach a log line. ``code`` and
#: ``state`` arrive on the OIDC callback's URL (ADR 0142 pins ``response_mode=query``), and uvicorn's
#: access logger emits the full request line *including* the query string. ``logging_setup``'s
#: query filter reads this tuple, and :data:`_WIDE_DSN_PASSWORD` stops at each of these keys, so
#: it lives here, where both can import it (BACKLOG #5386).
#:
#: **``content`` and ``field_value`` are deliberately absent, and this tuple sits two tokens from
#: containing them** (BACKLOG #1184, ASVS 14.2.1). That is a ruled state, not an omission; the ruling
#: and its reasoning are ``docs/PHI.md`` §7 and this comment does not restate them. What stops the
#: two-token edit landing quietly is
#: ``tests/test_logging.py::test_an_undeclared_phi_needle_is_not_scrubbed_from_the_access_line``.
#: **Cite the ruling, not this sentence.**
_CREDENTIAL_QUERY_KEYS = ("code", "state", "id_token", "access_token", "token", "session_state")

#: The environment-variable prefix every MessageFoundry secret arrives under. ``resolve_env_settings``
#: echoes the NAME and the VALUE together on a cast failure -- ``setting 'password' (env
#: 'MEFOR_VALUE_PW'='<value>')`` -- and that error text reaches the general log.
_ENV_PREFIX = "MEFOR_"

#: The literal substring a URL-shaped DSN must contain, so its admission gate can see
#: :data:`_DSN_PASSWORD`.
_DSN_MARKER = "://"


def _alternation(words: tuple[str, ...]) -> str:
    """Escaped alternation over ``words``, longest first.

    Longest-first is not correctness -- every pattern below ends its label group with ``\\b``, so a
    short alternate matching inside a longer word backtracks and retries. It is cost: without it
    ``pass`` matches inside ``password`` on every credential label and the engine walks back."""
    return "|".join(re.escape(word) for word in sorted(words, key=len, reverse=True))


# An optional dotted / underscored / hyphenated PREFIX on a credential label, so a snake_case label
# reaches the keyword at its tail.
#
# ``\b`` DOES NOT FIRE AFTER AN UNDERSCORE, because "_" is a word character. Without this prefix the
# label patterns below could only match a credential word standing alone -- which is not how this
# engine names its credentials. ``client_secret``, ``bearer_token``, ``basic_password``,
# ``ad_bind_password``, ``tls_key_password`` and ``vault_token`` are all real identifiers in this tree,
# and every one of them survived the write-time filter chain verbatim (measured 2026-09-06).
#
# Each segment must END in a separator, so the prefix cannot cross a space, a ";" in an ODBC string or
# any other delimiter -- it widens the LABEL only, never the value span.
#
# THE REPETITION BOUND IS LOAD-BEARING. Unbounded ("*") this is QUADRATIC in line length, on log text
# an attacker can influence, and this module runs on EVERY record. "_" suppresses ``\b``, but "." and
# "-" do not, so an N-segment dotted or hyphenated run offers N word-boundary start positions and the
# group re-walks the remaining O(N) segments from each one. Base64url uses "-", so a JWT echoed in an
# upstream error is exactly the bad shape. Measured under BACKLOG #1475 over 20 passes of one ~6 KB
# hyphen-and-dot run: 1.5 ms unwidened, 827 ms unbounded, 11 ms at ``{0,6}``.
#
# WHAT THE BOUND COSTS, stated because it fails SILENTLY in one direction: a label with more than six
# prefix segments joined by UNDERSCORES is not matched, since "_" offers no later start position to
# retry from. A dotted or hyphenated label of any depth still matches, for the same ``\b`` reason that
# makes it expensive. Six is 3x the longest real label this reaches (``ad_bind_password``,
# ``tls_key_password`` -- two prefix segments each) and nothing in this tree comes close.
_LABEL_PREFIX = r"(?:[A-Za-z0-9]+[._-]){0,6}"

# Where a label may start: at a word boundary, or right after a percent-encoded character (BACKLOG
# #2999). A ``%XX`` escape ends in a hex digit, and a hex digit is a word character, so ``\b`` does
# not fire between it and a label. A label glued to an encoded separator, as in ``a=1%2Cpassword=x``
# or ``x%3Bbearer <tok>``, was therefore never read, and its value printed. The lookbehind is fixed
# width, so it adds a start position only right after a ``%XX`` triplet and keeps the scan linear.
# The cost is over-redaction where the escape decodes to a letter or digit, as in ``%41token=x``,
# which is the direction this module may fail in. ``_LABEL_PREFIX`` is not changed: a prefixed label
# such as ``%2Cclient_secret`` was already read, because "2Cclient_" is one prefix segment.
# ``messagefoundry.redaction._CREDENTIAL_AHEAD`` deliberately does NOT take this start, because
# taking it printed PHI; its comment gives the measurement and the credential shape that costs.
#
# FOUR PATTERNS TAKE IT, AND ``_MEFOR_SECRET`` DOES NOT. That pattern runs first and its value takes a
# trailing quote, so with this start it read a ``MEFOR_`` label glued by an escape INSIDE another
# label's quoted value and ate that value's closer: ``password='pq1 pq2%20MEFOR_X=v' rest`` printed
# "pq2", which the patterns before hid (found by code review, 17,989 of 200,000 nested shapes).
# An engine secret echoes as ``(env 'MEFOR_X'='<value>')``, never glued by an escape, so it keeps
# ``\b``. A ``MEFOR_`` label right after an escape is therefore still not read; that is a residual.
#
# THE START IS A TRADE, NOT ONLY A WIDENING, because the passes run one after another and each reads
# what the last one wrote (the OPEN DEFECTS list below). A label read now that was not read before
# can end an earlier value where it used to run on. Measured over 40,000 seeded label-dense lines
# with escape glue, against the patterns before #2999: 577 lines print a value they hid, and 9,012
# hide one they printed. The structured differential in
# ``tests/test_log_redaction_secret_domain.py`` reads 0 printed.
_LABEL_START = r"(?:\b|(?<=%[0-9A-Fa-f]{2}))"

#: The label words a camelCase start may open on (BACKLOG #5545): every family's.
_CAMEL_WORDS = _CREDENTIAL_WORDS + _TOKEN_WORDS + _KEY_LABEL_WORDS
#: Their first letters, as capitals: a one-character gate in front of the camelCase start.
_CAMEL_INITIALS = "".join(sorted({word[0].upper() for word in _CAMEL_WORDS}))

# A second place a label may start: at a camelCase boundary, a capital right after a lower-case
# letter or a digit, where the label word runs from that capital to the end of the word (BACKLOG
# #5545). ``accessToken=``, ``clientSecret=``, ``refreshToken:`` and ``userPassword=`` are how OAuth
# token responses and JSON configuration spell a credential, and none of them has a ``\b``, a
# "%XX" escape or a "._-" separator in front of its keyword. So every label
# pattern below missed them, and the value would print in the write-time log on first deployment,
# while :func:`_camel_tail` already read the same spellings as credentials in a URL query.
#
# CASE-SENSITIVE INSIDE A ``(?i)`` PATTERN, which is why it is an inline ``(?-i:...)`` group. Under the
# patterns' global fold, ``[a-z]`` and ``[A-Z]`` would both match every letter, and every position
# inside a word would become a start.
#
# THE KEYWORD MUST END THE WORD, by the lookahead, and that is what keeps the scan linear. Without it
# every capital in a long mixed-case run, such as a base64 token, would be a start, and each would
# walk ``_LABEL_PREFIX``'s first segment to the end of the run: the quadratic ``_LABEL_PREFIX``'s bound
# exists to stop. With it, a start needs a label word followed by a character that is not a word
# character, so one word run offers at most one start per label word that can end it. The growth test
# in ``tests/test_secretscrub_camelcase_label.py`` times it against a control without the lookahead.
# It is also what keeps a camelCase start to a whole label: ``accessTokenValue=`` is not read, exactly
# as ``access_token_value=`` is not, since both patterns end the keyword with ``\b``.
#
# A LABEL PATTERN TAKES THE STRICTER :data:`_CAMEL_LABEL_START`: the label word must be the keyword,
# with its ":" or "=" and the first character of its value ON THE SAME LINE. With a ``\s`` after the
# separator, a label whose value was empty took the next line as its value: ``clientSecret:`` then
# ``password: hunter2`` hid "password" and printed the password ``origin/main`` hid, and the
# traceback line ``class MonitoredSecret:`` swallowed the next line's ``name:`` (found by code review).
# A ``\b`` label keeps the ``\s`` it always had. So no prefix follows a camelCase start, and
# ``xToken.password=`` is read from its ``\b`` start at "password" instead.
#
# THE VALUE WALKS STOP AT IT TOO. The stop before a later quoted label checks in front of each
# :data:`_RUN_UNIT`, which splits a run at exactly this boundary, so in this module's pass
# ``token=x;accessToken="v w"`` hides "v w" as ``token=x;access_token="v w"`` does. NOT ON THE
# INSTALLED CHAIN after ``token=``, ``code=`` or ``state=``: ``logging_setup``'s query filter runs
# first, and its own stop before a later label has neither this start nor the compound key words,
# so it takes the later label and the quoted value prints, as it did before this change.
#
# AT LEAST THESE ARE NOT READ, and each is a residual: an all-capitals run before the keyword
# (``SASToken=``, where the capital follows a capital), a keyword spelled with a fold character such
# as U+017F as its first letter (the case-sensitive class reads only ASCII capitals), a label word
# glued on with no capital at all (``accesstoken=``), which no start can find inside a word, a
# camelCase or compound label whose value starts on the next line, and one whose value opens with
# "{" (``clientSecret={v}``), which :data:`_SAME_LINE_VALUE` refuses whether or not it closes. And a
# braced value under a camelCase label after an earlier plain value, ``token=a;userPwd={pp ww}``,
# still prints the braced tail " ww}", because :data:`_BRACED_HEAD` keeps its ``\b``. The support
# bundle's own copy of these patterns, in ``support/redact.py``, has neither this start nor the split
# walk; its second layer is this module, which reads a camelCase label the copy left alone, but not
# one the copy's plain value already ran over. The copy has no :data:`_COMPOUND_KEY_WORDS` either, so
# in the bundle ``token=a;AccountKey="v w"`` prints "v w". And ``redaction``'s
# ``_CREDENTIAL_AHEAD``, which keeps a label glued to an encoded HL7 run out of the PHI pass, reads
# neither, so ``x%7Cy%7Cz,AccountKey: v`` prints its value on the write-time chain.
#
# ALONE, THE START WAS A TRADE, as :data:`_LABEL_START`'s escape start was, and for the same reason:
# the passes run one after another, and a label read now can end an earlier value where it used to
# run on, or take a later label into its own plain value. In ``^accessToken=secret: Jane DoexToken=``
# the newly read token value took "secret:", and "Jane", which ``secret:`` hid, printed. Measured
# 2026-11-10 against ``origin/main``'s module over 40,000 seeded lines dense with camelCase labels:
# 1,437 lines printed a value atom it hid. So :func:`scrub_credentials` no longer applies it alone.
# A line where this start or a compound key word could read anything is scrubbed twice, with these
# patterns and with :func:`_pre_camel` of them, and :func:`_union` keeps a character only where the
# second reading, the one ``origin/main`` shipped, printed it too (:func:`_run` says where the
# widened DSN pass runs). THAT HOLDS FOR THIS FUNCTION'S OWN OUTPUT, by construction. A pass that
# reads that output AFTERWARDS can still differ: :func:`_union` keeps the reading before whole
# where the bundle's member mask would lose a ";" key, and a record filtered twice is a pinned
# residual. ``tests/test_secretscrub_camelcase_label.py`` measures the chain and the bundle and
# holds the residual.
#: One lower-case letter or digit as the ENCLOSING pattern's case rule reads it: an ASCII one, case-
#: sensitively, or a non-ASCII character the pattern's own ``[a-z]`` takes. Under ``(?i)`` that is
#: the :data:`_GATE_FOLDS` letters, which ``(?i)[A-Za-z0-9]`` took; under ``_MEFOR_SECRET``, compiled
#: without it, it is nothing, which is what that pattern's ``[A-Za-z0-9]`` took (found by code
#: review). Spelled with the pattern's own class rather than a list, so it cannot drift from it.
_LOWER_ONE = r"(?:(?-i:[a-z0-9])|(?-i:(?![\x00-\x7f]))[a-z])"


def _camel_start(after: str) -> str:
    """A capital opening a label word right after a lower-case letter or a digit, the word followed
    by ``after``, which opens on ``\\b``."""
    return (
        r"(?-i:(?=["
        + _CAMEL_INITIALS
        + r"]))(?<="
        + _LOWER_ONE
        + r")(?=(?i:"
        + _alternation(_CAMEL_WORDS)
        + r")"
        + after
        + r")"
    )


_CAMEL_START = _camel_start(r"\b")
#: After a label word: an optional quote, the ":" or "=", and the value's first character, all on
#: one line. The comment on :data:`_CAMEL_START` says why a camelCase or compound label needs it.
#: The value may not open with "{", since a braced value runs over line breaks, nor be a bare scheme
#: word at the end of its line, since ``_BEARER`` takes the next line as the credential after one
#: (found by code review: ``refreshToken: Bearer`` then a traceback line lost that line's head).
_SAME_LINE_VALUE = (
    r"\b['\"]?[^\S\r\n]*+[:=][^\S\r\n]*+"
    r"(?!(?i:bearer|basic|digest)[^\S\r\n]*+(?:[\r\n{]|\Z))[^\s{]"
)
#: :data:`_CAMEL_START`'s position, where a label pattern may start: the label word is the keyword
#: and :data:`_SAME_LINE_VALUE` follows it. :data:`_CAMEL_START` itself is what a value walk's
#: :data:`_RUN_UNIT` splits at, and what :func:`scrub_credentials` probes for.
_CAMEL_LABEL_START = _camel_start(_SAME_LINE_VALUE)
#: Where the three LABEL patterns may start: :data:`_LABEL_START` or :data:`_CAMEL_LABEL_START`.
#: ``_AUTH_SCHEME`` keeps :data:`_LABEL_START` alone, since a scheme word glued on by a capital, as
#: in ``isBearer token``, is no ``Authorization`` header. The empty ``camel`` group records which
#: start a match took, for :func:`_narrowed_value`. Each pattern opens its group 1, the label, right
#: in front of this, so the label stays group 1; both starts are zero-width, so it spans what it did.
_LABEL_OR_CAMEL_START = r"(?:" + _LABEL_START + r"|(?P<camel>)" + _CAMEL_LABEL_START + r")"

# A QUOTED value span, for the two quoting forms a credential value actually arrives in (BACKLOG
# #1685). Both exist for one reason: a value is quoted PRECISELY so it may carry the characters that
# would otherwise end it -- ";", "=" and spaces -- and those are exactly what a plain value class
# stops at. So the shipped pattern replaced the HEAD of a quoted password and printed the tail.
#
# Measured at 1aa2d6a1b, both shapes, on both credential surfaces:
#
#   PWD={wt-A;B}                     ->  PWD=<redacted>;B}
#   ad_bind_password='wt-A wt-B'     ->  ad_bind_password=<redacted> wt-B'
#
# THE SECOND IS THE MORE REACHABLE ONE. Brace-quoting is a connection-string form, so it rides in on
# the SQL Server store; a password with a SPACE in it reaches every backend, and ``ad_bind_password``
# and ``tls_key_password`` are real settings here.
#
# THE DOUBLED BRACE IS THE PART A NAIVE FIX GETS WRONG. ODBC ends a braced value at the first "}" that
# is NOT doubled; an interior literal "}" is written "}}". So ``\{[^}]*\}`` -- the obvious pattern --
# stops at the first "}" and leaks the tail of any password containing one. The repetition walks
# non-"}" characters and doubled "}}" pairs, and the trailing ``(?!\})`` refuses a closer that is
# really the first half of an escape.
#
# POSSESSIVE, AND NOT BOUNDED, WHICH IS THE OPPOSITE OF WHAT :data:`_LABEL_PREFIX` NEEDED. That bound
# exists because "." and "-" leave ``\b`` firing, so an N-segment run offers N start positions and the
# group re-walks from each -- genuinely quadratic. None of that applies here. The two brace branches
# cannot both match at one position (``[^}]`` excludes the one character ``\}\}`` needs), and the
# quoted classes exclude their own closer, so every repetition below is DETERMINISTIC: there is one
# parse of any prefix and nothing to re-walk. ``*+`` then says so to the engine, which also costs
# nothing in reach -- a shorter brace parse could only end at a "}" that is followed by another "}",
# and ``(?!\})`` rejects exactly that. A ``{0,N}`` bound would buy no safety and would silently stop
# matching a password longer than N, which is the one direction this module must not fail in.
#
# ``_CREDENTIAL_KV`` ALONE TAKES THIS BRACED FORM. Its quoted value is :data:`_KV_QUOTED_VALUE`,
# which runs on past a later label's opening quote. The plain quoted form, ``'[^'\r\n]*+'`` and its
# double-quoted twin, is no longer a constant here: no pattern uses it, and it lives on only as the
# fast path at the head of :data:`_KV_QUOTED_VALUE`. The other label patterns take a quoted or braced
# value too since BACKLOG #1685's remainder, but through the GUARDED forms below,
# :data:`_GUARDED_QUOTED_VALUE` and :data:`_GUARDED_BRACED_VALUE`, which say why the plain forms were
# not safe to reuse.
_ODBC_BRACED = r"\{(?:[^}]|\}\})*+\}(?!\})"

# The fallback for a "{" this module cannot close: take the rest of the physical line and nothing more.
#
# IT IS REQUIRED INDEPENDENTLY OF ANY BOUND, which is why it is not merely a safety net for one. A
# driver error string is cut off wherever the driver cut it, so a truncated connection string reaches
# this pass with an opening "{" and no closer anywhere. Dropping back to the plain value class there
# would print the password; running to end of line over-redacts, and over-redaction is the direction
# this module is allowed to fail in.
#
# STOPPING AT THE LINE IS THE LOAD-BEARING HALF, and a record CAN be multi-line here: ``exc_text``
# carries a whole rendered traceback, so a run that crossed "\n" would redact every later frame of it
# and hand the operator a traceback with no stack. ``[^\r\n]`` rather than "." adds only the CR --
# "." stops at "\n" on its own, but still matches "\r", so on CRLF text a bare ".*" would pull the
# carriage return into the redacted span and leave the line ending broken.
_ODBC_BRACED_OVERRUN = r"\{[^\r\n]*"

# Where an UNQUOTED value must stop early: just before a credential label whose value opens with a
# quote. Every plain value class below checks for one, in the way described under "CHECKED ONCE PER
# RUN" further down.
#
# THE DEFECT IT CLOSES. A plain value ran on across a separator into a LATER label and ended at that
# label's opening quote. So the later pattern never saw its label, and the quoted value printed.
# Measured on both copies at 50a4a3dccb, plain ASCII:
#
#   api_token=x;password="v w"    ->  api_token=<redacted>"v w"
#   session=1;private_key="pk"    ->  session=<redacted>"pk"
#   pwd=a:password="v w"          ->  pwd=<redacted>"v w"
#
# WHY IT STOPS ONLY BEFORE A CLOSED, GUARDED QUOTE. That is what keeps the stop from printing anything
# a value class used to hide. Every plain class here excludes both quote characters, so a value
# already ended at or just past that quote. The text between the stop and the quote is a separator,
# the label and its ":" or "=". The stop also requires :data:`_GUARDED_QUOTED_VALUE` to match the
# whole quoted value, so the label's own pattern is sure to take it, and to take it past where the old
# value ended. So, WITHIN ONE PASS, a stop newly prints label text, and a value only in the one trade
# written down further down this comment. The braced stop of BACKLOG #2966 is different: its run-on
# takes text out of what its own pass still scans, so it CAN newly print a value within one pass, and
# the conditions on :data:`_BRACED_RUN_ON` are what refuse each shape measured doing so. ACROSS PASSES
# IT CAN, and the differential test measures how often: the text a stop leaves behind is not the text
# the old class left, so a later pass over it can end somewhere else. A stray quote or a later label
# used to cut a later pass short, and now does not. It is rare. Four of the eight shapes on the OPEN
# DEFECTS list below also hide a value the old patterns printed, and four do not. The differential
# measures the count on its corpus, in
# ``test_the_change_prints_no_value_the_pre_change_patterns_hid``, and the known shapes are pinned in
# ``test_the_open_cascade_defects_still_print``. With only an OPENING quote
# required, ``token=x;password="private_key: pk`` printed "pk": the exposed label's plain class then
# swallowed the next label instead. A label followed by a plain value gets no stop, and neither does
# one followed by a BRACE, because the class used to run on past those, and stopping there would print
# what it used to hide. The one exception is a braced value holding a space followed only by lower
# case letters and spaces, under a ``_CREDENTIAL_KV`` label, inside which the old class stopped;
# :data:`_BRACED_RUN_ON` takes it.
#
# NOT BEFORE A LABEL WHOSE VALUE IS UNQUOTED, EVEN WHERE THE OLD CLASS ENDED INSIDE THAT LABEL'S HEAD,
# though that looks safe and was tried. A label head may hold whitespace and still get a stop, as in
# ``token=x;password= 'v w'``; what decides it is the quote. In
# ``token=x;password= hunter2`` the old class ends at the space, so a stop there would print only
# label text, and "hunter2" would be hidden. Within one pass that holds. Across passes it does not:
# the later label's own plain class then runs on over a label after it, which the old text had cut
# short. Measured 2026-10-05 over 68,000 structured lines: 502 value atoms newly printed, against 4
# without it. So ``token=x;password= hunter2`` still prints "hunter2", as it did before this change.
#
# WHERE IN THE LABEL IT STOPS, which decides whose text a stop can print. A label may carry a prefix
# (``_LABEL_PREFIX``), and a prefix joined by "." or "-" is just as much the tail of the value in front
# of it -- ``fv-A_1.password`` could be either. So the stop lands at one of two places:
#
# * At the start of an UNDERSCORED prefix, such as ``client_secret``, but only right after a hard
#   separator: a character that cannot belong to a label, so not a letter, a digit, ".", "-" or "_".
#   Stopping at the keyword there would leave the pass unable to resume: it restarts at the keyword,
#   and its own ``\b`` cannot fire after "_". Measured, that left 956 of 20,412 two-label lines
#   printing, ``client_secret`` and ``ad_bind_password`` among them. After a hard separator the whole
#   underscored run is the label, by the same grammar every label pattern here uses.
# * At the KEYWORD in every other case: right after a separator, or after a dotted, hyphenated or
#   underscored run that follows "." or "-". Such a run then stays inside the redacted span, and the
#   keyword sits right after the placeholder, where a later pattern finds it. The prefix branch once
#   fired after "." and "-" too, and that printed value text: a JWT signature glued by "_" onto a
#   ``password=`` label came out as label.
#
# CHECKED ONCE PER UNIT OF A RUN OF LETTERS AND DIGITS, NOT PER CHARACTER. Each plain class below walks
# its value as tokens -- a :data:`_RUN_UNIT`, or one other character -- and checks the stop only in
# front of a unit. A unit is a whole run of letters and digits, split at each camelCase boundary
# since BACKLOG #5545. Every branch of the stop starts on a letter or digit that follows some other
# character, which is the start of a run, or on a capital after a lower-case letter or a digit, where
# :data:`_CAMEL_START` lets a label start; those are exactly the starts of units, so the two agree;
# and for the same reason no lookbehind is needed in front of the keyword. Per unit is cheaper than
# per character, but not by much on a hyphen-and-dot run, where every run is one character long. What
# keeps ordinary lines level is the fast path at ``_NO_QUOTED_LABEL_AFTER``, which skips the walk
# entirely.
#
# THE MEFOR_ BRANCH KEEPS THE ``\b`` ITS OWN PATTERN HAS, and so does the prefix branch. That is a cost
# decision. ``\b`` cannot fire inside a word, so a long MEFOR_MEFOR_... or a_a_a_... run offers one
# walk rather than one per "_", which would be quadratic.
#
# LINEAR, for three reasons that together bound how often any character is read.
#
# * A value walk checks the stop only at the start of a unit, and one pattern's matches never overlap,
#   so each unit start is checked a fixed number of times per pattern: once on the walk, and once more
#   where the fast path read the run first and failed.
# * One check is a fixed-length keyword test plus walks that each start at only one place in a run.
#   The underscored-prefix walk needs a hard separator behind it, so it starts only at the head of a
#   run of label characters, and its segments are possessive and at most six. The MEFOR_ walk needs a
#   ``\b``, which inside a run of word characters fires only at its head. A check that starts anywhere
#   else fails on its first character or on its keyword.
# * A guarded quote walk starts after one label's opening quote and stops at the next quote or "{".
#   A later label's quote therefore ends any earlier walk, so walks from two labels do not overlap, and
#   one label's walk is started by at most two checks: one at its keyword and one at its prefix head.
#
# The whitespace walks are possessive, so nothing re-walks a run. The growth tests time the result
# against a quadratic control.
#
# RESIDUALS. A value glued by "_" onto a label of the SAME family, with no hard separator before the
# run or at the very start of the value, still prints the quoted value: ``pwd=a_password="v w"``,
# ``password=x.client_secret="v w"`` and ``token=bearer_token="v w"``. The stop lands on the keyword
# and the pass cannot resume there. A label of a later family is caught, because it sees the keyword
# right after the placeholder. And a keyword spelled with a fold character such as U+017F as its FIRST
# letter is not checked where the run class does not fold, because the walk reads that character as a
# separator and checks only from the next letter. That is ``_MEFOR_SECRET`` here, the one pattern in
# this module compiled without ``(?i)``, and in ``support/redact.py`` every stopped pattern but
# ``_AUTH_SCHEME``: there ``_MEFOR_SECRET`` has no fold, and ``_BEARER``, ``_CREDENTIAL_KV`` and
# ``_KEY_MATERIAL`` fold their keywords alone. Both copies of ``_AUTH_SCHEME`` fold globally, so their
# run class folds and the check runs.
#
# AND ONE DELIBERATE TRADE, which is the one place a single pass prints text the old class hid. After a
# hard separator, an underscored run in front of a keyword is read as the later label's prefix, so in
# ``token=a;b_password="v w"`` the "b" prints as part of the label ``b_password`` and "v w" no longer
# does. That is how ``_CREDENTIAL_KV`` already reads the same text, since its own value stops at ";".
# Every character outside letters, digits, ".", "-" and "_" is a hard separator, "+", "@", "/" and "("
# among them. So the run that prints can be the tail of a value such as ``token=abc+def_password='x y'``,
# where "def" prints. ":" and "=" count too, so the printed run can be the TAIL OF A VALUE written as
# ``label=value``: in ``MEFOR_B_PW = vq0:vq1_session = 'vq2:vq3'`` it is "vq1" that prints, and the
# quoted "vq2:vq3" that no longer does. Taken because the quoted value is the one a label names for
# certain; the run in front of the keyword is a value only by one of two readings.
#
# OPEN DEFECTS, NOT TRADES: VALUES THIS CHANGE PRINTS THAT THE PATTERNS BEFORE IT HID. Found by code
# review on 2026-10-05, on both copies and every surface, and not fixed here. THE MECHANISM: the
# passes run one after another, and each judges where its value stops on text that earlier passes
# already rewrote. A stop, a guarded quoted value or a braced one leaves a quote, or takes one, where
# the old classes did the other. So a later pass reads different text, and its value closes or stops
# somewhere else. A ``MEFOR_`` label inside an earlier label's quoted value is one way in, and it is
# not the only one: the same cascade lands in ``_KEY_MATERIAL`` on lines with no ``MEFOR_`` label at
# all, after ``_CREDENTIAL_KV`` rewrote them. Four of these lines also hide a value the old patterns
# printed, each named below. That is by accident, so they belong here and not with the trade above.
# At least these shapes:
#
# * a stop before a later quoted label whose value the run-on refuses, for a non-ASCII character or a
#   label in it: ``password='pw-A1 MEFOR_A=x;private_key='pk<e-acute>-B1 pk-B2'`` prints both pk
#   values;
# * a stop that splits one ``MEFOR_`` value, so a later ``MEFOR_`` label eats the space that ended an
#   earlier plain value: ``secret=pw-A0@MEFOR_B_PW=pw-A2;MEFOR_X = 'pw-A4'@x.password='pw-A6``
#   prints "pw-A6", and hides "pw-A4", which the old patterns printed;
# * ``_KEY_MATERIAL`` running over a later key label, with no ``MEFOR_`` label on the line.
#   ``_CREDENTIAL_KV`` now takes a quoted value whole, closer and all, where an old pass left a quote
#   that ended ``_KEY_MATERIAL``'s plain value. That value now runs on over the later key label, which
#   gets no stop because its own value is not a closed, guarded quote.
#   ``connect failed encryption_key=token=password='hunter2',private_key='abc def=='`` prints
#   "abc def==". The old patterns printed "hunter2" and " def==", so "abc" is new and "hunter2" is
#   now hidden. ``cfg private_key=pass=credential="c1"|private_key'=pk-SECRET-9`` prints
#   "pk-SECRET-9" and hides "c1", which the old patterns printed. And
#   ``private_key=password='vq0 token=''|encryption_key='vq2`` prints "vq2";
# * a stop that takes a ``MEFOR_`` match away: ``pass='MEFOR_1:pass'="vq4"'`` prints "vq4". The old
#   ``_MEFOR_SECRET`` ate ``pass'``, so the outer quoted value closed on the last quote. Now that
#   value's first run is a quoted label, ``_MEFOR_SECRET`` does not match, and the outer value closes
#   on the quote it left;
# * ``_MEFOR_SECRET``'s guarded quoted value matching where the old class did not:
#   ``pass=",pw-IN-3 MEFOR_A"=' mv-4'`` prints ",pw-IN-3" and hides " mv-4", which the old patterns
#   printed. The label takes the double quote that closed the outer value, so that value has no
#   closer and nothing matches it.
#
# ``tests/test_log_redaction_secret_domain.py`` pins each one as still printing, so a fix must
# update that pin and this list together.

# A quoted value for the patterns that only took a plain one before BACKLOG #1685's remainder:
# ``_MEFOR_SECRET``, ``_BEARER`` and ``_KEY_MATERIAL``. ``_CREDENTIAL_KV`` keeps the plain quoted
# form it shipped with, widened only where its closer opens a later label's value; that form is
# :data:`_KV_QUOTED_VALUE`.
#
# GUARDED, BECAUSE AN UNGUARDED QUOTE CAN CLOSE ON SOMEBODY ELSE'S QUOTE. The plain class it replaces
# stopped at the first quote or space, and this alternate runs on to the closer. Wherever that closer
# really belongs to a later label, the later label's value printed where the old class hid it:
#
#   token='abc (truncated), password='p w'   ->  token=<redacted>p w'
#
# So the walk refuses at least these five shapes, and a refused value falls back to the plain class:
#
# * a closer right after a run of ":", "=" and spaces. That closer is a label's OPENING quote, after
#   ``password='``, ``password = '`` or ``authorization: Bearer '``. It also refuses a value that
#   merely ends in "=" or a space, base64 padding for one, which then gets the plain treatment.
# * a closer followed by ":" or "=". That closer is the quote of a ``'label'=`` echo.
# * the OTHER quote character inside. Without this, ``api_key="k1' x"`` inside a single-quoted
#   password took the password's closer, an earlier pass stealing a later pass's quote.
# * a "{" inside, for the same reason: a braced value under a later label may close after this
#   value's closer, and ``_CREDENTIAL_KV``'s overrun may run past it to the end of the line.
# * a "://" inside. A URL's password may hold an apostrophe, so ``token='a postgres://u:p'w@h``
#   closed on it, ``_DSN_PASSWORD`` no longer matched, and "w@h" printed. Found by the second review
#   round; the plain class stops at the space and leaves the DSN whole.
#
# These are the ways measured so far that a closer can belong to someone else, not a proof there are
# no more.
#
# THE CLOSER IS LEFT IN THE TEXT, by a lookahead, and that is load-bearing. The plain classes always
# stopped AT a quote, so a later pass found it there: as the closer of an earlier value it had opened
# (``password='a b token='c'`` hid all of "a b" only because "'" was still after "c"), and as the
# terminator of a plain value running up to it. Consuming the closer took both away and printed
# values the old patterns hid. ``_MEFOR_SECRET`` alone consumes it, and only on a non-empty value with
# no space in it, where its old trailing quote did. That holds only where the old pattern matched the
# label at all. Where an earlier old value had swallowed the label, consuming the closer can print a
# value; the OPEN DEFECTS list, in the comment on the stop above, gives the measured shapes.
#
# THE WALK TAKES AT LEAST ONE TOKEN, so an empty ``''`` or ``""`` is refused, as the old plain class
# refused it. Accepting it let ``token=`` take a line break and an empty quote on the next line, and
# an earlier quoted credential then ran on past where the old line ended. Found by the second review
# round of 2026-10-05.
#
# DETERMINISTIC AND POSSESSIVE, so linear: the branches of the walk cannot match the same
# character, and each takes a whole run, so a long run of spaces is walked once.
#
# A BACKSLASH ESCAPE PAIR INSIDE A DOUBLE-QUOTED VALUE IS ONE UNIT (BACKLOG #6297), so the escaped
# quote of a JSON string, ``{"token": "ab\"cd"}``, no longer closes the value and ``cd`` no longer
# prints. The pair branch opens on "\", which the run class leaves out, so the walk stays
# deterministic. It reads only under :func:`_token_key_union`, as :data:`_ESCAPE_FRAGMENTS` says.
_GUARDED_SINGLE_QUOTED = "'(?:[^'\"{\\s:=]++|(?::(?!//)|=|[^\\S\r\n])++(?!'))++(?='(?!\\s*+[:=]))"
_GUARDED_QUOTED_VALUE_BEFORE = (
    _GUARDED_SINGLE_QUOTED
    + '|"(?:[^\'"{\\s:=]++|(?::(?!//)|=|[^\\S\r\n])++(?!"))++(?="(?!\\s*+[:=]))'
)
_GUARDED_QUOTED_VALUE = (
    _GUARDED_SINGLE_QUOTED
    + '|"(?:[^\'"{\\s:=\\\\]++|\\\\[^\r\n]|(?::(?!//)|=|[^\\S\r\n])++(?!"))++(?="(?!\\s*+[:=]))'
)
#: A value quoted with ESCAPED double quotes, ``\"v w\"``, as a JSON document nested inside another
#: JSON string writes one (BACKLOG #6297): ``{"cfg": "{\"password\": \"v\"}"}`` printed its value
#: whole, since no label pattern read ``password\"`` as a label or ``\"v\"`` as a value. Any
#: character but a backslash or a quote; ``\\`` and the unit after it, the nested string's own
#: escape, so ``\\\"`` is a quote inside the value; or a backslash and anything but a backslash or
#: a quote; up to the next ``\"``. A bare quote inside refuses it. Each unit opens on a different
#: first or second character and the walk is possessive, so linear.
_ESCAPED_QUOTED_VALUE = r'\\"(?:[^\\"\r\n]|\\\\(?:\\[^\r\n]|[^\\"\r\n])|\\[^\\"\r\n])*+\\"'
#: The optional quote after a label word, which may be an escaped one since BACKLOG #6297.
_LABEL_QUOTE = r"(?:\\?['\"])?"
_LABEL_QUOTE_BEFORE = r"['\"]?"

# The braced value for ``_MEFOR_SECRET`` and ``_KEY_MATERIAL``, guarded the same way and for the same
# reason: no quote inside, so it cannot close on a later label's quoted value, as in
# ``MEFOR_X={a password='b} c'``, and no line break, which the plain class it falls back to never
# crossed. Each user adds its own guard after the closer: the closer must END the value, at a
# character the pattern's plain class stops at, or ``MEFOR_X={a}bc`` would print "bc".
_GUARDED_BRACED_VALUE = r"\{(?:[^}'\"\r\n]|\}\})*+\}(?!\})"
#: The same, holding no whitespace at all: the one braced shape the old plain class took whole.
_GUARDED_BRACED_NO_SPACE = r"\{(?:[^}'\"\s]|\}\})*+\}(?!\})"

# A BRACED VALUE HOLDING WHITE SPACE, WITH TEXT GLUED AFTER ITS CLOSER (BACKLOG #2966 step 1).
# The guard above refuses a closer that does not end the value, and the plain class then stopped at the
# first white space inside the braces, so ``MEFOR_X={pp ww}x rest`` printed " ww}x rest".
# ``_MEFOR_SECRET`` now takes such a value, closer and glued text, in one narrow shape
# (:data:`_MEFOR_GLUED_BRANCH`). Every other shape falls back to the plain class and prints as before.
# ``_KEY_MATERIAL`` takes no such branch: one ending its glued text at ";" or "&" deleted the space
# that ended the token before it, so the support bundle's HL7 field-run pass read one longer token
# and printed a name or a password tail ``origin/main`` hid (``a|b|private_key={pp ww}x;Smith
# Jones`` printed "Jones"). Found by the third review round; #2966 step 2 stays open.
#
# WHAT THE OLD CLASS LEFT, from the space in the braces to the end of the glued text, was still read by
# every later pass, here and in the support bundle's PHI pass. A pass that starts there, or before the
# label, and reads on, across the next space or to the end of the line, hid text that this branch
# would take its anchor or its token end away from. So the shape is an ALLOWLIST, as :data:`_SPACED_BRACED_TAIL` is, and each condition is a
# measured or reviewed reason:
#
# * Before the braces' first plain space, any character except white space, a quote, ";", "&", "{"
#   and "}" (a doubled "}}" is allowed). The old class took that head too, so no later pass read it
#   either way. ";", "&" and "{" are refused as a precaution carried from an earlier form of this
#   branch, whose differential against ``origin/main`` printed five values with ";" allowed anywhere
#   in the braces; the third review round measured no newly printed value with ";" or "&" allowed in
#   the head alone, so the head refusal may cost coverage only.
# * The first white space is a plain space, U+0020; any other white space before it, at least a tab,
#   U+00A0 and a line separator such as U+2028, refuses the branch. Deleting a line separator would
#   join two lines of a multi-line record.
# * After it, up to the closer, and in the glued text after the closer, only lower case ASCII letters,
#   with spaces in the braces and ";", "," and "&" in the glued text, which the plain class runs over
#   too. That refuses at least a
#   capital, a digit, "|", "(", ":", "=", "-", "." and "/": an HL7 segment ID, a DICOM tag, a
#   ``PatientName=`` label, a name run or a date the PHI pass reads to the end of the line or across
#   the next space, a ``://`` or a ``-----BEGIN`` marker. Found by code review on this change, with
#   ``MEFOR_X={pp PID|x}x rest vq9`` printing "rest vq9" in the bundle.
# * No word of :data:`_GLUED_REFUSED_WORDS`, a fixed list of words later passes read, anywhere in
#   those letters; at least ``mrn``, ``nonnumeric`` and the scheme words are on it. ``MEFOR_X={pp ww}mrn 12345`` printed
#   "12345" in the bundle without it, and ``nonnumeric port: 'pw@host'`` after the glued text printed
#   the password, found by the first and second review rounds.
# * The glued text ends at white space or the end of the text, so the token after it ends where it
#   did. A quote right after it refuses the branch, as do at least white space and a ":", "=" or
#   quote, and white space, a scheme word and white space, which is :data:`_NO_QUOTED_LABEL_AFTER`:
#   ``;password = v`` keeps its label.
#
# These are the readings found so far, not a proof that no later pass reads anything else in such
# text. ``tests/test_secretscrub_braced_glued.py`` compares both surfaces with and without the
# branch over a seeded corpus that holds the conditions above after the braces' first space, with a
# widened branch as its positive control; the conditions before that space are tested only by the
# refused-shape cases.
#: Words a later pass reads, as lower case ASCII letters spell them, at least: :data:`_MEMBER_KEEP_WORDS`
#: (and :data:`_QUERY_CREDENTIAL_WORDS`, which it held until BACKLOG #5030 added item 1 and no
#: log pass reads as words of their own; ``key`` and ``auth`` stand for the compound key labels
#: ``_KEY_MATERIAL`` reads, and ``sig`` and ``jwt`` stay since refusing costs coverage only) and the PHI pass's anchor and unbounded words (``redaction._ANCHOR_PREFIXES``' sources and
#: ``redaction._UNBOUNDED_WORDS``, ``nonnumeric`` among them), reduced by subsumption, with entries
#: holding "_", "-" or a digit left out, since no such text holds one. Refusing a short word such as
#: ``id`` refuses every glued word holding it; that costs coverage only.
#: ``tests/test_secretscrub_braced_glued.py`` holds it to those sources, which can grow, so a
#: word a later pass reads and no source lists is not refused.
_GLUED_REFUSED_WORDS = (
    r"(?:pass|pwd|secret|credential|auth|bearer|token|session|key|sig|jwt|code|state|basic|digest"
    r"|mrn|name|address|family|given|birthdate|identifier|telecom|patient|medicalrecordlocator"
    r"|responsibleperson|access|api|bhs|enc|false|fhs|fs|id|intake|mefor|mfb|msh|next|none"
    r"|nonnumeric|null|port|private|redacted|retired|true|za)"
)
#: One lower case letter that does not start a refused word. The one-character gate in front skips
#: the alternation for a letter no refused word starts with.
_GLUED_LOWER = r"(?-i:(?![abcdefgijkmnprstz])[a-z]|(?!" + _GLUED_REFUSED_WORDS + r")[a-z])"
_SPACED_GUARDED_BRACED = r"\{(?:[^{}'\"\s;&]|\}\})*+ (?: |" + _GLUED_LOWER + r")*+\}(?!\})"

#: One unit of a value walk: a run of letters and digits, SPLIT AT EVERY CAMELCASE BOUNDARY, a capital
#: after a lower-case letter or a digit (BACKLOG #5545). The walks below check for a later label in
#: front of each unit, and a label may start at such a boundary since :data:`_CAMEL_START`, so a walk
#: checking at the head of a whole run alone would run over ``x;accessToken="v w"`` and print the
#: quoted value that ``x;access_token="v w"`` hides. The split falls exactly where
#: :data:`_CAMEL_START`'s lookbehind and capital hold, so a stop lands only where a label pattern can
#: start. Each branch opens on a class the other refuses and takes its run possessively, so the walk
#: stays deterministic, and a unit is never empty.
#:
#: CASE-SENSITIVE ON ASCII, AND IT TAKES A NON-ASCII LETTER EXACTLY WHERE THE ENCLOSING PATTERN'S
#: ``[a-z]`` DOES. The run class it replaced was ``[A-Za-z0-9]++`` under each pattern's own flags,
#: and the separator class beside it is its complement under the same flags. Under ``(?i)`` that run
#: took U+0130, U+0131, U+017F and U+212A, the :data:`_GATE_FOLDS` letters; without them a value walk
#: stopped at such a letter, and ``password=`` with a value opening on U+0131 printed whole. Under
#: ``_MEFOR_SECRET``, which has no ``(?i)``, the run took none of them; a unit that took them there
#: skipped the stop after one, and a ``MEFOR_`` value ran over ``password="..."``. Both found by code
#: review. A fold letter sits in the lower-case branch, so no unit splits before one, as no run did.
#: ``tests/test_secretscrub_camelcase_label.py`` holds both readings. :data:`_RUN_ON_INNER` keeps its whole ASCII run and does not take this
#: unit: it must stop at every non-ASCII character, and splitting it stopped a later quoted value at
#: a camelCase label inside it, which printed that value's head.
_LOWER_RUN = r"(?:(?-i:[a-z0-9]++)|(?-i:(?![\x00-\x7f]))[a-z])"
_RUN_UNIT = r"(?:(?-i:[A-Z]++)" + _LOWER_RUN + r"*+|" + _LOWER_RUN + r"++)"

#: The first letters of every label keyword. A one-character gate in front of the keyword alternation:
#: a case-folded alternation is tried branch by branch, and most runs start with none of these.
_KEYWORD_INITIALS = _CAMEL_INITIALS.lower()
#: What follows a token word in :data:`_LABEL_HEAD` and ``_BEARER``: an optional quote and the ":" or
#: "=". A quote before "=" (``'token'=v``) is read only since BACKLOG #3038 step 5, and only through
#: :func:`_token_key_union`, which this pair's entry in :data:`_LATE_FRAGMENTS` puts it under;
#: ``_BEARER`` says why. Each ``_BEFORE`` form is what the pattern held before, a quote before ":" alone.
_QUOTED_KEY_HEAD = r"(?:['\"]\s*+[:=]|\s*+[:=])"
_QUOTED_KEY_HEAD_BEFORE = r"(?:['\"]\s*+:|\s*+[:=])"
_QUOTED_KEY_SEPARATOR = r"(?:\\?['\"]\s*[:=]|\s*[:=])"
_QUOTED_KEY_SEPARATOR_BEFORE = r"(?:['\"]\s*:|\s*[:=])"
#: A label up to where its value starts: the keyword, an optional quote, the ":" or "=", and an auth
#: scheme word after a token label.
_LABEL_HEAD = (
    r"(?=(?i:[" + _KEYWORD_INITIALS + r"]))"
    r"(?:(?i:" + _alternation(_CREDENTIAL_WORDS + _KEY_LABEL_WORDS) + r")\b['\"]?\s*+[:=]\s*+"
    r"|(?i:" + _alternation(_TOKEN_WORDS) + r")\b" + _QUOTED_KEY_HEAD + r"\s*+"
    r"(?:(?i:bearer|basic|digest)\s++)?"
    r")"
)
_MEFOR_LABEL_HEAD = r"\b(?-i:" + re.escape(_ENV_PREFIX) + r"[A-Z0-9_]++)\b['\"]?\s*+[:=]\s*+"
_QUOTED_LABEL = _LABEL_HEAD + r"(?:" + _GUARDED_QUOTED_VALUE + r")"
_MEFOR_QUOTED_LABEL = _MEFOR_LABEL_HEAD + r"(?:" + _GUARDED_QUOTED_VALUE + r")"

# A LATER ``_CREDENTIAL_KV`` LABEL WHOSE VALUE IS BRACED AND HOLDS WHITE SPACE (BACKLOG #2966). The
# plain class ran on over such a label and stopped at the space inside its braces, so the tail of the
# braced value printed, under every label whose class is :data:`_PLAIN_VALUE` or one of its siblings:
#
#   MEFOR_X=a;PWD={pp ww}                ->  MEFOR_X=<redacted> ww}
#   MEFOR_STORE_DSN=Server=h;PWD={pp ww} ->  MEFOR_STORE_DSN=<redacted> ww}
#   token=a;PWD={pp ww}                  ->  token=<redacted> ww}
#
# THE VALUE STOPS IN FRONT OF THE LABEL AND THEN TAKES IT, THROUGH THE BRACED VALUE, UP TO THE CLOSER.
# What the old class printed, from the first white space in the braces to the closer, is written back
# MASKED rather than dropped, by :func:`_braced_tail`, which turns every letter into "x", and the
# closer stays. So ``MEFOR_X=a;PWD={pp ww}`` becomes ``MEFOR_X=<redacted> xx}``, the old
# ``MEFOR_X=<redacted> ww}`` with its letters masked, and the label is hidden with the value, as it was
# before. The tail it takes holds only lower case letters and spaces, as the conditions below
# require, so :func:`_braced_tail` writes each letter as "x" and keeps every space and the closer:
# the tail's word lengths still print, and nothing else of it. It masks every word. The
# connection-string member mask kept whole a word ending in ``mrn`` or a scheme word
# before a space, which printed a password word such as ``hunterbasic`` in full.
#
# A FIRST FORM MASKED EVERY LETTER AND DIGIT TO "x" and printed values the old class hid: in
# ``token=a;PWD={pp Bearer abcdefgh}ijkl`` the later bearer pass no longer saw ``Bearer`` and
# "}ijkl" printed, and a placeholder in the tail stopped being one. Two forms simpler than the
# run-on were built first too, and each printed values the old class hid by changing the shape of
# the text a later pass reads:
#
# * Leaving the label to ``_CREDENTIAL_KV`` let it take the closer, so a braced value under an EARLIER
#   label, which the old text closed on that "}", ran to the end of the line and fell back to its plain
#   class instead: in ``private_key"={a b}} token={c;d};PWD={e f}``, " b}}" printed.
# * Taking the braced value up to the closer and writing nothing back dropped the white space, so an
#   EARLIER label's plain value, which the old text stopped there, ran on over a later label and printed
#   that label's value: ``K_pwd'='a{b:MEFOR_Y'=c@Password = { d}.PWD={e f}} g`` printed " f}} g".
#
# WHAT THE BRACES MUST HOLD, each condition a measured reason:
#
# * White space. Every plain class stops at white space, so only then did the old class end INSIDE
#   the braces. A braced value with no white space it took whole and ran on past, and taking less there
#   would print what followed the closer.
# * Before that white space, no quote, no line break, no "{" and none of ";", "," or "&". The quote
#   and the line break as :data:`_GUARDED_BRACED_VALUE` refuses them, so the walk cannot end on
#   another label's quote or cross a line the old class never crossed. The ";", "," and "&" end the
#   value class of ``_CREDENTIAL_KV``, ``_KEY_MATERIAL`` or ``_AUTH_SCHEME``, so a run-on through one
#   took text that class never took: in ``x_pwd='a/PWD:{b;password=c=Bearer d }e`` the ``;password=``
#   the connection-string member pass reads was gone, and "e" printed.
# * THE TAIL IS AN ALLOWLIST. The first white space is a plain space, U+0020, and after it the
#   braces hold nothing but lower case ASCII letters and plain spaces, with no scheme word,
#   ``bearer``, ``basic`` or ``digest``, before a space, and no word that is a JSON literal the PHI
#   pass keeps bare, ``true``, ``false``, ``null`` or ``redacted``: that pass scrubs the masked word
#   to its placeholder instead, and the text it then reads is not the text it read before. Any
#   other character, at least a digit, a
#   capital letter, punctuation, a tab or other white space, and a character outside ASCII, refuses
#   the braced label, and the line prints exactly as it did before the run-on. The old class stopped
#   at that first white space, so the rest of the braces was still in front of every later pass, and
#   the PHI pass runs after this one in the bundle and twice on the store path; a run-on that masks
#   text one of those passes reads takes it away from that pass. An earlier form refused each shape
#   reviews found doing that, a label, a scheme word, a "%", a "<", a capital letter, a character
#   outside ASCII and some line breaks, and reviews kept finding more: a date the PHI pass reads,
#   with a label glued behind it, in ``Bearer abcd.PWD={pp 2024-01-01t09:15private_key=vq9}vq10 rest``,
#   and a "[" after an ``mrn``, in ``token=a;PWD={pp mrn[vq7code=x}``, each printed a value in the
#   bundle and on the store path that the old code hid. Lower case letters and spaces hold no label,
#   which needs a ":" or "=", no placeholder, no digit and no punctuation, and the scheme words and
#   the JSON literals are the lower case readings found; a lower case word read by some other pass is
#   not ruled out by the rule, only by the differential tests, on a sample. The cost is coverage: a braced tail holding
#   anything else prints as it did before.
# * No "{", which keeps the scan linear. A walk from one label's "{" ends at the next "{" at the
#   latest, so walks started by two labels cannot overlap, and a line of unclosed ``PWD={`` labels costs
#   one walk per label, not one per pair.
#
# AND WHAT THE LABEL MUST BE: a credential word, with a ``\b`` in front of it, no quote after it,
# and the ":" or "=" right after the keyword, and the "{" right after that, with no white space at
# either place. Not before the separator, for two reasons. The run-on deletes what is between the
# keyword and the "{", so ``PWD<U+2028>={pp ww}`` lost its U+2028, and a line break there would join
# the lines of a multi-line record. And the old class stopped at that white space, so the braced head
# up to its first white space was still read by this pass and the later ones; the run-on takes that
# head away, and with a scheme word, a label or an HL7 segment ID in it, a value past the closer
# printed: ``MEFOR_STORE_DSN=Server=h;PWD ={Bearer vq1}vq2`` printed "vq2", and
# ``token=a;PWD ={PID|vq1 vq2} rest vq3`` printed "vq3" in the bundle. White space after the
# separator, because the fast
# path below ends a run there and never checks the stop, so with it the two paths disagreed and
# ``token=a;PWD= {b c}`` printed or not by whether a "{" came earlier in the value; that shape now
# prints as it did before, on both paths. The ``\b``, because a keyword glued on by "_", as in
# ``x-client_secret={a b}``, is one no pass can resume at, and stopping there printed the whole
# braced value. No underscored prefix after a hard separator, unlike the quoted stop, because in
# ``x_pwd: a:b_pwd={c d}`` that prints "b", which the old class hid. No quote, because in
# ``PWD'='a:b|MEFOR_Y={c;d}:pwd'={e f}'`` the quote the old class ate was the one an earlier quoted
# value would otherwise close on. Each of those shapes still prints the braced value's tail, as it
# did before; that is a residual. Whatever the conditions refuse gets the old behaviour.
_BRACED_HEAD = (
    r"\b(?=(?i:[" + "".join(sorted({word[0] for word in _CREDENTIAL_WORDS})) + r"]))"
    r"(?i:" + _alternation(_CREDENTIAL_WORDS) + r")\b[:=]"
)
#: The braced value up to its first white space, then the rest up to its closer. :data:`_BRACED_LABEL`
#: adds the closer and its guard, and is what the stop checks for; :data:`_BRACED_RUN_ON` is what the
#: value then takes, the part from the white space on in the group ``braced_tail``. One walk, so the
#: two agree at every position.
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
#: Checked before a value's FIRST run.
_NOT_AT_QUOTED_LABEL = (
    r"(?!" + _QUOTED_LABEL + r"|" + _BRACED_LABEL + r"|" + _MEFOR_QUOTED_LABEL + r")"
)
#: A hard separator behind: a character no label can hold, so the prefix branch cannot start
#: inside a dotted, hyphenated or underscored run.
_HARD_SEPARATOR_BEHIND = r"(?<![A-Za-z0-9._\-])"
#: Checked before every LATER run: the same, plus the underscored prefix after a hard separator.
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


#: A label of any family up to where its value starts, for :data:`_KV_QUOTED_VALUE`. Unlike
#: :data:`_LABEL_HEAD` it takes no quote after the keyword and no line break, so a run-on can never
#: cross a line or end on a ``'label'=`` echo's own quote.
_RUN_ON_LABEL = (
    r"(?:(?=(?i:[" + _KEYWORD_INITIALS + r"]))"
    r"(?:(?i:" + _alternation(_CREDENTIAL_WORDS + _KEY_LABEL_WORDS) + r")\b"
    r"[^\S\r\n]*+[:=][^\S\r\n]*+"
    r"|(?i:" + _alternation(_TOKEN_WORDS) + r")\b[^\S\r\n]*+[:=][^\S\r\n]*+"
    r"(?:(?i:bearer|basic|digest)[^\S\r\n]++)?)"
    r"|\b(?-i:" + re.escape(_ENV_PREFIX) + r"[A-Z0-9_]++)\b[^\S\r\n]*+[:=][^\S\r\n]*+)"
)
#: The outer walk: up to the next quote of one kind, or to a label whose value opens with one.
_SQ_RUN_ON_WALK = r"(?:[^'\r\nA-Za-z0-9]|(?!" + _RUN_ON_LABEL + r"')" + _RUN_UNIT + r")*+"
_DQ_RUN_ON_WALK = r"(?:[^\"\r\nA-Za-z0-9]|(?!" + _RUN_ON_LABEL + r"\")" + _RUN_UNIT + r")*+"
#: The inner walk, over the later label's value. It stops at anything a later pass could read past
#: the closer: either quote, a "{", a "://", any label at all, and any character outside ASCII, so
#: a keyword spelled with a fold character stops it in both copies alike.
_RUN_ON_INNER = (
    r"(?:[^'\"{:\r\nA-Za-z0-9\x80-\U0010ffff]|:(?!//)"
    r"|(?!" + _RUN_ON_LABEL + r")(?-i:[A-Za-z0-9])++)*+"
)

# ``_CREDENTIAL_KV``'s quoted value: the plain quoted form ``'[^'\r\n]*+'``, except where the quote that
# would close it OPENS A LATER LABEL'S VALUE. There it takes that label and its value as well, through
# the value's own closer. The plain form closed on the later label's opening quote, so that label was
# eaten and its value printed. ``password='abc, private_key='p w q'`` printed "p w q'" on both copies
# at the merge base, and still does under the plain form. A stop then made it worse, in a whole
# family of shapes and not one: in ``pass='a b+MEFOR_B_PW: c,private_key='pk1 pk2'`` the old
# ``_MEFOR_SECRET`` class ate the inner opening quote, so the outer value closed at the end of the
# line and hid everything. With the stop that quote stayed, the outer value closed on it, and
# "pk1 pk2" printed. The run-on below closes that only when the later value is plain ASCII with no
# label in it. WHEN IT FALLS BACK AFTER A STOP, IT DOES NOT REPEAT THE OLD BEHAVIOUR: the quote it
# closes on is one the old ``_MEFOR_SECRET`` class had eaten, so the value after it prints where the
# old patterns hid it. The OPEN DEFECTS list, in the comment on the stop above, gives the measured
# shapes.
#
# WHEN IT RUNS ON, AND WHEN IT FALLS BACK. Where no label opens with the closing quote, it takes the
# same span as the plain form. Where one does, it runs on to the later value's closer only when
# that value is plain: :data:`_RUN_ON_INNER` must reach the closer without meeting another quote, a
# "{", a "://", any label or a character outside ASCII, and the closer must not be followed by ":" or
# "=", the quote of a ``'label'=`` echo. Otherwise it closes on the later label's opening quote, as
# the plain form did, and leaves the rest to the passes after it. Every guard was measured, in
# two review rounds: without them the run-on carried on over text a later pass used to read past the
# closer -- a third label, a braced or other-quoted value holding the quote, an unclosed "{", a DSN
# password holding an apostrophe, a keyword spelled with a fold character -- and printed its tail.
# Only ``_CREDENTIAL_KV`` takes it: the GUARDED forms refuse a closer right after a ":" or "=".
#
# THE FAST PATH IS THE PLAIN FORM, and the two agree wherever it is taken. A run-on needs a label
# head ending right before the first quote after the opening one, and every head ends in ":", "=" or
# a space. So when the character before that quote is none of those, the plain span is the answer
# and no walk runs. Without it an ordinary quoted credential line cost 45 percent more, measured by
# the second review round.
#
# LINEAR. Each walk is a run or one other character at a time, with the label check in front of each
# run only. The outer walk ends at the first quote after the opening one; the inner walk ends at the
# next quote after that. So walks from two labels cannot share more than the span of three quotes.
#
# THE DOUBLE-QUOTED FAST PATH TAKES A BACKSLASH ESCAPE PAIR AS ONE UNIT (BACKLOG #6297), so
# ``"ab\"cd"`` is one value; ``_DQ_FAST_BEFORE`` is the plain form, and where each reads is as
# :data:`_ESCAPE_FRAGMENTS` says. Linear: the two units open on different characters and the walk
# is possessive.
_DQ_FAST_BEFORE = r"\"[^\"\r\n]*+(?<![:=\s])\""
_DQ_FAST = r"\"(?:[^\"\\\r\n]|\\[^\r\n])*+(?<![:=\s])\""
_KV_QUOTED_VALUE = (
    r"'[^'\r\n]*+(?<![:=\s])'"
    + r"|'"
    + _SQ_RUN_ON_WALK
    + r"(?:"
    + _RUN_ON_LABEL
    + r"(?=')(?:'"
    + _RUN_ON_INNER
    + r"(?='(?!\s*+[:=])))?+)?+'"
    + r"|"
    + _DQ_FAST
    + r"|\""
    + _DQ_RUN_ON_WALK
    + r"(?:"
    + _RUN_ON_LABEL
    + r"(?=\")(?:\""
    + _RUN_ON_INNER
    + r"(?=\"(?!\s*+[:=])))?+)?+\""
)

# THE FAST PATH, which is what keeps an ordinary credential line near its old cost. A stop needs label
# syntax that runs from inside the value to a quote, so the value's natural run must end on that
# syntax: on a quote, or on whitespace followed by ":", "=", a quote, or an auth scheme word.
# ``_NO_QUOTED_LABEL_AFTER`` rules all of those out, and when it holds the whole run is taken with no
# check at all; only otherwise does the value walk token by token. The two paths give the same result,
# because a stop is impossible whenever this lookahead passes. What it saves an ordinary credential
# line is measured once, in the module docstring. A run holding a "{", or followed by one, never takes
# it, because the stop before a braced label (BACKLOG #2966) needs a "{" right after a ":" or "=" in the
# run; such a run walks, which the run-on walk tests time. That refuses more than the stop needs, so a
# value such as a dict repr walks too; the cost is measured in the module docstring.
_NO_QUOTED_LABEL_AFTER = r"(?!\s*+[:='\"]|\s++(?i:bearer|basic|digest)\s)"

# The plain value classes. Each pattern keeps the terminator set it always had, stated once here and
# spliced into all three places a class needs it: the fast path, the first run and every later run.
# After the walk, or in place of it, a value takes a braced label it stopped at, up to the closer;
# :data:`_BRACED_RUN_ON` says why.
_PLAIN_TERMINATORS = r"\s'\""  # _MEFOR_SECRET, _BEARER
_KV_TERMINATORS = r"\s'\";,&"  # _CREDENTIAL_KV
_KEY_TERMINATORS = r"\s'\";&"  # _KEY_MATERIAL
_SCHEME_TERMINATORS = r"\s'\",;"  # _AUTH_SCHEME
_PLAIN_VALUE = (
    rf"['\"]?(?:[^{_PLAIN_TERMINATORS}{{]++(?!\{{){_NO_QUOTED_LABEL_AFTER}"
    rf"|(?:(?:{_NOT_AT_QUOTED_LABEL}{_RUN_UNIT}|[^A-Za-z0-9{_PLAIN_TERMINATORS}])"
    rf"(?:{_NOT_BEFORE_QUOTED_LABEL}{_RUN_UNIT}|[^A-Za-z0-9{_PLAIN_TERMINATORS}])*+"
    rf"|(?={_BRACED_LABEL}))(?:{_BRACED_RUN_ON})?+)"
)
_PLAIN_KV_VALUE = (
    rf"['\"]?(?:[^{_KV_TERMINATORS}{{]++(?!\{{){_NO_QUOTED_LABEL_AFTER}"
    rf"|(?:(?:{_NOT_AT_QUOTED_LABEL}{_RUN_UNIT}|[^A-Za-z0-9{_KV_TERMINATORS}])"
    rf"(?:{_NOT_BEFORE_QUOTED_LABEL}{_RUN_UNIT}|[^A-Za-z0-9{_KV_TERMINATORS}])*+"
    rf"|(?={_BRACED_LABEL}))(?:{_BRACED_RUN_ON})?+)"
)
_PLAIN_KEY_VALUE = (
    rf"['\"]?(?:[^{_KEY_TERMINATORS}{{]++(?!\{{){_NO_QUOTED_LABEL_AFTER}"
    rf"|(?:(?:{_NOT_AT_QUOTED_LABEL}{_RUN_UNIT}|[^A-Za-z0-9{_KEY_TERMINATORS}])"
    rf"(?:{_NOT_BEFORE_QUOTED_LABEL}{_RUN_UNIT}|[^A-Za-z0-9{_KEY_TERMINATORS}])*+"
    rf"|(?={_BRACED_LABEL}))(?:{_BRACED_RUN_ON})?+)"
)
_PLAIN_SCHEME_VALUE = (
    rf"['\"]?(?:[^{_SCHEME_TERMINATORS}{{]++(?!\{{){_NO_QUOTED_LABEL_AFTER}"
    rf"|(?:(?:{_NOT_AT_QUOTED_LABEL}{_RUN_UNIT}|[^A-Za-z0-9{_SCHEME_TERMINATORS}])"
    rf"(?:{_NOT_BEFORE_QUOTED_LABEL}{_RUN_UNIT}|[^A-Za-z0-9{_SCHEME_TERMINATORS}])*+"
    rf"|(?={_BRACED_LABEL}))(?:{_BRACED_RUN_ON})?+)"
)

#: The branch :data:`_SPACED_GUARDED_BRACED` says why: a braced value holding a space, then glued
#: text up to where ``_MEFOR_SECRET``'s plain class stops, with no label after it.
_MEFOR_GLUED_BRANCH = (
    _SPACED_GUARDED_BRACED
    + r"(?:[;,&]|"
    + _GLUED_LOWER
    + r")++"
    + rf"(?![^{_PLAIN_TERMINATORS}])"
    + _NO_QUOTED_LABEL_AFTER
)


def _narrowed_value(
    value: str, terminators: str, group: str, extra: str
) -> tuple[str, tuple[tuple[str, str], ...]]:
    """``value``, a plain value class built on ``terminators``, that also ends at each of ``extra``
    when ``group`` took part in the match (BACKLOG #5545); and each class it wrote, with the class
    it replaced, for :data:`_CAMEL_FRAGMENTS`.

    A camelCase or compound key label is read where no label was read before, so its value must not
    run over what an earlier reading left for a later pass. ";" opens a connection-string member,
    whose key ``_CONNECTION_STRING_MEMBER`` reads after this pass: in ``accessToken: a,b;token: 'c d='``
    the token value took ``;token`` and the support bundle's member mask, which hid "d" on
    ``origin/main``, found no key (found by code review). A compound key word also ends at ",", so
    ``accessKey=X,region=y`` keeps its region. Nothing else is added: a camelCase token value keeps
    "&" and "," as ``access_token`` does, so ``sasToken=sv=a&sig=b`` hides its signature, and a
    camelCase start before ``encryption_keys_retired`` keeps that list's commas (found by code
    review)."""
    wider = terminators + "".join(c for c in extra if c not in terminators)
    written: list[tuple[str, str]] = []
    for plain, narrow in (
        (f"[^{terminators}{{]++", f"[^{wider}{{]++"),
        (f"[^A-Za-z0-9{terminators}]", f"[^A-Za-z0-9{wider}]"),
    ):
        chosen = f"(?({group}){narrow}|{plain})"
        if plain not in value:
            raise ValueError(f"no {plain} to narrow")
        value = value.replace(plain, chosen)
        written.append((chosen, plain))
    return value, tuple(written)


#: ``_BEARER``'s plain value, ending at ";" under a camelCase start (the ``camel`` group of
#: :data:`_LABEL_OR_CAMEL_START`), and ``_KEY_MATERIAL``'s, ending at "," under a compound key word
#: (the ``compound`` group of :data:`_KEY_LABEL_ALTERNATION`); its class already ends at ";".
#: ``_CREDENTIAL_KV``'s class already ends at both.
_CAMEL_PLAIN_VALUE, _CAMEL_VALUE_CLASSES = _narrowed_value(
    _PLAIN_VALUE, _PLAIN_TERMINATORS, "camel", ";"
)
_CAMEL_PLAIN_KEY_VALUE, _CAMEL_KEY_VALUE_CLASSES = _narrowed_value(
    _PLAIN_KEY_VALUE, _KEY_TERMINATORS, "compound", ","
)

# --- THE MASKED TAILS (BACKLOG #5546, #5547, #5548, #5550) ----------------------------------------
#
# Three shapes printed their value after a label pattern had matched, because the match ended early:
#
#   {"Authorization": "Basic dXNl=="}  ->  {"Authorization=<redacted> dXNl=="}     (#5546)
#   password=b'v w'                    ->  password=<redacted>'v w'                 (#5547)
#   Authorization: Digest username="u", nonce="n", response="r"
#                                      ->  Authorization=<redacted>"u", nonce=...   (#5548)
#
# THE MATCH ITSELF IS NOT CHANGED, which is what three earlier designs got wrong (engine PR 2956). A
# widened value took a later label's head while its value stayed outside; a pass after the scrub
# shortened the line, so a cut surface showed text the old cut dropped; and writing spaces split HL7
# field runs below the PHI pass's threshold. Here each pattern keeps the match it had, and an
# optional possessive TAIL group after it takes what the old match left printing. The tail is
# written back masked, one character for one, by :func:`_mask_tail`: every character becomes "x",
# except whitespace, the quotes and the HL7 delimiters ``|^~\&``. So the line keeps its length, its
# whitespace, its quotes and its HL7 delimiters, and nothing else of a scheme, bytes or Digest tail:
# its other separators, at least "=", ":", ".", "-" and "/", become "x" too, and a masked word no
# longer reads as a label or a name. A key body keeps more, its escaped line breaks and its
# ``Proc-Type:`` and ``DEK-Info:`` header lines (:func:`_mask_key_body`). A pass after this one can therefore read the line differently from the line
# before the tails, which is why the control below is a comparison.
#
# WHAT THE TAIL GRAMMAR AIMS AT, each item a reason one of those designs regressed. These are aims
# of the grammar, and a review found shapes each missed; the control is the next paragraph.
#
# * No "{", no line break, no "://" and no quote other than the tail's own inside a scheme, bytes
#   or Digest tail. A key body holds line breaks by design; its pattern says what else.
# * No label head inside a tail unless the label's whole value is inside too. A bytes literal or a
#   token68 body holds no ":" or "=", except token68's trailing padding, and that padding is refused
#   when a label word ends right before it (:data:`_NO_LABEL_BEFORE`): ``Basic abc.password==``
#   would otherwise mask a label ``_CREDENTIAL_KV`` reads. A Digest parameter whose name ends in a
#   label word is refused the same way.
# * A tail ends right before whitespace not followed by ":" or "=", before a quote not followed by
#   them, or at the end of the text (:data:`_TAIL_END`). A closer followed by them is a later
#   label's quote, as in ``token=b'x+pwd'='v'``, and a spaced ``abc.password = 'v'`` is a label.
# * A shape the tail grammar refuses matches exactly as it did before: the tail group is optional
#   and possessive, after the whole old match, so a refused tail leaves the old match whole.
#
# THE CONTROL IS A COMPARISON, NOT THE GRAMMAR. Each surface computes the line twice where a tail
# could fire, with the tails and without them (:func:`_without_tails`, which is the reading before
# them), and keeps the tailed output only where it has the other's length and differs from it only
# at an "x" (:func:`_mask_only`); otherwise it keeps the output without the tails, which is what the
# code before them printed. :func:`scrub_credentials` does it on its own output,
# ``support.redact.redact_log_line`` on its output before the long-base64 sweep, the query filter in
# ``logging_setup`` on the credential pass's reading of its output, and the key-block mask on the PHI
# pass's (:func:`mask_private_key_blocks_then`), read through the credential passes after it on the
# installed chain and the tray. So where a comparison runs, a shape the grammar gets wrong costs
# coverage rather than a value the code before it hid. At least these places are not covered:
#
# * a record that two handlers filter, where the second pass reads the first's output;
# * the line across filters on the installed chain, where only the query filter's step and the
#   key-block mask are compared;
# * the filter-less ``JsonFormatter``'s ``exc_info`` branch, whose key-block mask is compared
#   through the PHI pass alone, since no credential pass runs after it there;
# * the support bundle read over a line the chain already masked: ``redact_log_line`` compares its
#   own two readings of that line, not a reading of the line the chain would have written without
#   the tails, and its long-base64 sweep can join the chain's "x" runs, so the line comes out
#   shorter;
# * the audit tee, whose field scrub reads without the tails and the key-block mask
#   (``logging_setup.scrub_log_text``), so its fields are the reading before them, while the chain
#   reads its encoded line with them as it reads any other line.
#
# RESIDUALS, at least: a bytes literal whose value holds ":" or "=", or a "\" escape such as
# ``\x8f``, prints as before, and so does a quoted scheme token whose padding follows a label word,
# a token68 followed by anything but whitespace, a quote or the end, a Digest header in a dict repr
# or JSON, with an unquoted first parameter, an absolute uri or trailing punctuation, and every
# shape the comparison falls back on. Widening the grammar to take any of these needs a comparison
# that falls back per tail first: each surface keeps the reading without the tails for its WHOLE
# text when one tail is not mask-only, so a newly taken tail that fails the comparison drops every
# other tail in that text, and a value the narrower grammar masked prints
# (``tests/test_secretscrub_masked_tails.py``, ``KNOWN_RESIDUALS``, pins the shapes).
# A quoted scheme token after an EARLIER label's plain value, as in
# ``MEFOR_X=a;authorization:"Basic x=="``, prints too: the earlier value runs on over the label and
# no tail follows it. ``_BEARER`` still takes no braced value (BACKLOG #2966 step 3). A tail
# prints as before in a text the camelCase union returns its reading before for, whole: a text
# where the shipped reading hid a member key's ";", as in ``userPwd='a;PWD=b' password=b'v w'``,
# and an untraceable one. :func:`_pre_camel` leaves the tails and the key-block pass out of that
# reading, so in such a text no tail runs, on any line of it. :func:`scrub_credentials` runs the
# key-block mask once more over the reading it keeps, which writes characters as "x" and nothing
# else (BACKLOG #5550 added items 14 and 26). It masks only what the pattern reads as a body, so
# in such a text a body prints at least where a label's value took the BEGIN marker, as in
# ``secret=-----BEGIN ...``, and wherever the pattern itself stops, such as at a body line ending in
# a label word. The support bundle and ``GET /logs/tail`` split their text at line breaks, so they
# mask a block's body lines across them first (``support.redact.mask_key_body_lines``, which says
# what that leaves).

#: The label words a padded token68 may not end in: every family's, and the query keys
#: ``logging_setup``'s query filter reads. Case-insensitive, one fixed-width lookbehind per word.
_NO_LABEL_BEFORE = "".join(
    rf"(?<!(?i:{re.escape(word)}))"
    for word in sorted(set(_CAMEL_WORDS + _CREDENTIAL_QUERY_KEYS), key=lambda w: (-len(w), w))
)
#: Where every tail ends: right before whitespace or a quote that no ":" or "=" follows, or at the
#: end of the text.
_TAIL_END = r"(?=\s++(?![:=])|['\"](?!\s*+[:=])|\Z)"
#: A bytes literal's closers, each one no ":" or "=" follows, so it is not a later label's quote.
_SQ_CLOSER = r"(?='(?!\s*+[:=]))"
_DQ_CLOSER = r"(?=\"(?!\s*+[:=]))"
#: A token68 credential (RFC 9110 section 11.2) and its padding.
_TOKEN68 = r"[A-Za-z0-9._~+/-]++(?:" + _NO_LABEL_BEFORE + r"=++)?+" + _TAIL_END

#: BACKLOG #5546. After ``_BEARER``'s value, only when that value was a quote and ``basic`` or
#: ``bearer``: the ``"Basic`` of ``{"Authorization": "Basic dXNl=="}``, where the guarded quoted value
#: refused the padding before the closer and the plain class stopped at the space.
_SCHEME_TOKEN_TAIL = (
    r"(?:(?<=['\"](?i:basic))|(?<=['\"](?i:bearer)))(?P<scheme_tail>[ ]++" + _TOKEN68 + r")"
)

#: BACKLOG #5547. A Python bytes literal, ``password=b'v w'``: the plain classes took the ``b`` and
#: stopped at the quote. :data:`_BYTES_PROBE` sits where a value starts and records, without taking
#: anything, that the value is exactly a ``b`` and a quote; :data:`_BYTES_TAIL` then takes the
#: literal's body up to its closer, which stays. ``_MEFOR_SECRET``'s plain value takes the opening
#: quote as well, so its tail, :data:`_MEFOR_BYTES_TAIL`, starts after it.
#: What a bytes literal's body may hold: printable ASCII and the space, without the quotes, "{",
#: ":", "=", "%", "\", the brackets "[" "]" and "<" ">" of a placeholder, and "}". So a tail holds no
#: control character, which the control-character filter after it would escape to another length,
#: no escape, no placeholder, and no ``mfb64:`` carriage marker in any spelling (found by code
#: review). A literal holding one prints as before.
_TAIL_TEXT = r"[ !#$&(-9;?-Z^-z|~]"
_BYTES_CHARS = _TAIL_TEXT
_BYTES_PROBE = r"(?:(?=(?P<bytes_open>)b['\"]))?"
_BYTES_TAIL = (
    r"(?(bytes_open)|(?!))(?<=b)(?P<bytes_tail>'"
    + _BYTES_CHARS
    + r"*+"
    + _SQ_CLOSER
    + r"|\""
    + _BYTES_CHARS
    + r"*+"
    + _DQ_CLOSER
    + r")"
)
_MEFOR_BYTES_TAIL = (
    r"(?(bytes_open)|(?!))(?P<bytes_tail>(?<=b')"
    + _BYTES_CHARS
    + r"*+"
    + _SQ_CLOSER
    + r"|(?<=b\")"
    + _BYTES_CHARS
    + r"*+"
    + _DQ_CLOSER
    + r")"
)

#: BACKLOG #5548. ``_BEARER``'s scheme words as they shipped, and the same with a marker on
#: ``digest``, which :data:`_DIGEST_TAIL` reads. The marker changes no match.
_SCHEME_WORDS = r"(?:(?:bearer|basic|digest)\s+)?"
_MARKED_SCHEME_WORDS = r"(?:(?:bearer|basic|(?P<digest>digest))\s+)?"
#: A quoted Digest parameter value: ":" and "=" are allowed inside, and "'", "{" and "://" are not.
_DIGEST_QUOTED = r"\"(?:" + _TAIL_TEXT[:-1] + r"=]|(?<!mfb64):(?!//))*+\""
#: After ``digest`` and the value ``_BEARER`` took, which stops before the first parameter's quote:
#: the rest of that parameter, then every later ``, name=value`` on the line, to :data:`_TAIL_END`.
_DIGEST_TAIL = (
    r"(?(digest)|(?!))(?P<digest_tail>(?:(?<=[:=])"
    + _DIGEST_QUOTED
    + r")?+(?:[^\S\r\n]*+,[^\S\r\n]*+[A-Za-z]++"
    + _NO_LABEL_BEFORE
    + r"=(?:"
    + _DIGEST_QUOTED
    + r"|[A-Za-z0-9._~+/-]++))*+)"
    + _TAIL_END
)

#: Each pattern's tails, spliced after its whole old value.
_BEARER_TAILS = r"(?:" + _SCHEME_TOKEN_TAIL + r"|" + _BYTES_TAIL + r"|" + _DIGEST_TAIL + r")?+"
_KV_TAILS = r"(?:" + _BYTES_TAIL + r")?+"
_MEFOR_TAILS = r"(?:" + _MEFOR_BYTES_TAIL + r")?+"

#: Every tail fragment, with what the pattern before the tails held in its place, for
#: :func:`_strip_tails`. The composites come first, so no later entry sits inside an earlier one.
_TAIL_FRAGMENTS = (
    (_BEARER_TAILS, ""),
    (_MEFOR_TAILS, ""),
    (_KV_TAILS, ""),
    (_BYTES_PROBE, ""),
    (_MARKED_SCHEME_WORDS, _SCHEME_WORDS),
)


def _strip_tails(source: str) -> str:
    """``source`` without the masked tails: each of :data:`_TAIL_FRAGMENTS` swapped back."""
    for fragment, before in _TAIL_FRAGMENTS:
        source = source.replace(fragment, before)
    return source


# BACKLOG #5550. A PEM or OpenSSH PRIVATE KEY block, its body masked as a tail is. No label pattern
# reads one: the body is base64 lines between two markers, and ``_ANY_HINT`` held no word in it, so
# :func:`scrub_credentials` returned the text at its gate. On the installed chain the PHI pass ran
# first and rewrote the markers as a name run, so nothing after it could find the block either.
#
# Group 1 is the BEGIN marker, kept. ``key_body`` is every whole line after it that is a base64 run
# not ending in a label word (:data:`_NO_LABEL_BEFORE`), with its padding, a ``Proc-Type:`` or ``DEK-Info:``
# header or an empty line, each line separated by a real or an escaped line break, with spaces or
# tabs allowed at its end. A line is taken
# only where it ends where a line ends, so a block cut off mid-line by a driver or a clamp is masked
# only to its last line boundary, and a block with its END marker is masked to that marker. The line
# breaks are kept, escaped ones too (:func:`_mask_key_body`), so the masked block keeps its layout.
#
# LINEAR: a match starts only at ``-----BEGIN``, every repetition is possessive, and each line ends
# at the next line break, so walks from two markers cannot overlap. Out of scope, and left as they
# are: a PGP block (its marker ends ``PRIVATE KEY BLOCK``), a certificate and a public key.
_KEY_SEPARATOR = r"(?:\r\n|\n|\r|\\r\\n|\\n)"
_KEY_LINE = (
    r"(?:[A-Za-z0-9+/]++"
    + _NO_LABEL_BEFORE
    + r"(?:={1,2})?+|Proc-Type:[ ]*+[0-9]++,[A-Z]++|DEK-Info:[ ]*+[A-Za-z0-9-]++,[0-9A-Fa-f]++|)"
)
_PRIVATE_KEY_BLOCK = re.compile(
    r"(?i)(-----BEGIN (?:(?!PRIVATE )[A-Z0-9]++ )*+PRIVATE KEY-----)(?P<key_body>(?:[ \t]*+"
    + _KEY_SEPARATOR
    + _KEY_LINE
    + r"[ \t]*+(?="
    + _KEY_SEPARATOR
    + r"|\Z))++)"
)
#: The fold of the BEGIN marker's tail, for the admission gate. Not ``-----begin``, which a
#: certificate holds too.
_KEY_BLOCK_HINT = ("private key-----",)

# BACKLOG #6131. A SELF-IDENTIFYING TOKEN WITH NO LABEL IN FRONT OF IT: a JWT of three or more
# segments (below says which JWE shapes print), a HashiCorp Vault service,
# batch or recovery token, a GitHub personal, OAuth, user, server or refresh token or fine-grained
# personal token, a GitLab personal token and a Slack token.
# Every other pattern here finds a credential by its label, and the admission gate held no word such
# a token carries, so a library error echoing one bare, ``upstream rejected eyJ...`` or a Vault
# client's ``permission denied for hvs....``, would print it on every surface. Each shape is a
# well-known prefix and a minimum length, so ordinary prose, a dotted identifier, a version string
# and a path holding one of the prefixes are left alone; the tests in
# ``tests/test_secretscrub_bare_token.py`` hold that. The whole token is replaced, so its kind is
# lost. It runs once, over the reading every comparison chose; :func:`_hide_bare_tokens` says why.
#
# A JWT is ``eyJ`` (base64url of ``{"``), at least eight more header characters, a payload and at
# least one more dot-separated segment, which may be empty, as an unsigned JWT's signature is. So a
# JWS and a five-segment JWE are both taken whole. A JWE with an EMPTY encrypted-key segment
# (``alg`` ``dir``, ``eyJ<h>..<iv>.<ct>.<tag>``), and a detached JWS (``eyJ<h>..<sig>``), are not
# read here at all, since the payload must not be empty, and print whole. One under a label is read
# by that label's pattern. Legacy Vault tokens (``s.`` and 24 characters) are left out: ``s.`` is
# ordinary text, so it would discriminate nothing.
#
# A TOKEN STOPS BEFORE A LABEL GLUED ONTO IT. A token's characters take "_", "-" and, in a JWT, ".",
# so ``hvs.<token>_secret\":\"v\"``, ``ghp_<token>Secret=v`` and ``eyJ<h>.<p>.<sig>.secret: v``
# carried the label into the token; the token was replaced whole, and a later handler then had no
# label to hide ``v`` by, which the code before printed nowhere past the first handler (code review,
# rounds three and four of this change). So the run after the prefix is a tempered repetition: at a
# separator, and at a capital letter, where a camelCase label starts, it stops if a label word
# (:data:`_BARE_STOP_WORDS`) or a ``MEFOR_`` name follows, then an optional backslash and quote and
# a ":" or "=" (:data:`_BARE_STOP_AHEAD`). The label stays in the text, and the separator it stopped
# at goes with the token (:data:`_BARE_GLUE`), so the label starts at a word boundary. NOT AT
# EVERY CHARACTER: a label glued to a lower-case letter or a digit with no separator, as in
# ``hvs.<token>password=v``, is still taken into the token. A token cut below its minimum length by
# such a stop is not read at all, and prints as it did before this pass. So does a token whose own
# last characters spell a label word at a capital or after a separator, with a ":" or "=" after the
# token: ``ghp_<33 characters>Pwd: bad`` prints whole. Falling back to the whole run there printed
# a value on the third handler that ``origin/main`` hid (measured on the round-five gate).
#
# THE MINIMUM LENGTH IS A FIXED-WIDTH LOOKBEHIND after the run, over the token's own class, so it
# counts what the run took and nothing the stop left out. Where the class holds the whole prefix,
# as ``github_pat_``, ``glpat-``, ``xoxb-`` and ``eyJ`` are, the width adds the prefix's length; the
# start anchor below keeps a class character from standing in front of the prefix.
#
# THE START ANCHOR IS WHAT KEEPS THE SCAN LINEAR. A token's characters include "-" and "_", which
# leave ``\b`` firing or not inside one, so a start allowed anywhere would let a long hyphenated
# run of ``eyJ`` heads with no "." offer one start per head, each walking to the end of the run:
# quadratic, on text an attacker can influence. :data:`_BARE_RUN_ANCHOR` forbids a start right
# after a letter, a digit, "-" or "_", so a start opens only at the head of such a run. Every
# repetition after the literal prefix is possessive, and each step of it reads one character, or a
# possessive run of lower-case letters and digits, so no character is read twice by the run. The
# stop lookahead runs only at a separator or a capital, reads a bounded word or a ``MEFOR_`` name of
# at most 64 characters, then whitespace the token class does not hold, so it adds a bounded cost
# per character. A start may follow a ".", which no token class but the JWT's last segments holds:
# a JWT start there walks at most its own header and payload before it fails, and one that reaches
# its second dot succeeds and takes the rest. ``tests/test_secretscrub_bare_token.py`` times it
# against the pattern without the anchor. THE COST OF THE ANCHOR IS COVERAGE: a token glued on by
# "-" or "_", as in ``x-eyJ...`` or ``jwt_eyJ...``, is not read here; one under a label is read by
# that label's pattern.
_BARE_RUN_ANCHOR = r"(?<![A-Za-z0-9_\-])"
#: Every label word of :data:`_CREDENTIAL_WORDS`, :data:`_TOKEN_WORDS` and :data:`_KEY_LABEL_WORDS`,
#: longest first, written out so the ReDoS scan in ``tests/test_security_static.py`` still reads
#: :data:`_BARE_TOKEN`. ``tests/test_secretscrub_bare_token.py`` holds it to those three lists.
_BARE_STOP_WORDS = (
    r"(?i:encryption_keys_retired|intake_api_key_next|sharedaccesskey|subscriptionkey"
    r"|encryption_key|authorization|encryptionkey|secondarykey|private_key|passphrase|credential"
    r"|accountkey|privatekey|accesskey|secretkey|masterkey|password|session|api_key|api\-key"
    r"|authkey|passwd|secret|bearer|apikey|token|pass|pwd)"
)
#: A label word or a ``MEFOR_`` name, then an optional backslash and quote, then ":" or "=".
_BARE_GLUED_LABEL = r"(?:" + _BARE_STOP_WORDS + r"|MEFOR_[A-Z0-9_]{0,64}+)\s*+\\?['\"]?\s*+[:=]"
_BARE_STOP_AHEAD = r"(?!" + _BARE_GLUED_LABEL + r")"
#: The separator a run stopped at, taken with the token so the label after the placeholder starts at
#: a word boundary: ``<placeholder>_secret`` holds no ``\b`` before ``secret``, so a later handler
#: could not read the label there. The label may carry up to five prefix segments, as
#: :data:`_LABEL_PREFIX` reads one, ``ghp_<token>_client_secret=``, which group ``glue_prefix``
#: holds. :func:`_bare_token_repl` writes a "_" back where the label patterns could not read that
#: label in the token either. Read at one place per match; each prefix segment is an unbounded
#: possessive run, which a later match does not read again, so the scan stays linear.
_BARE_GLUE = (
    r"(?:(?P<glue>[_.\-])(?=(?P<glue_prefix>(?:[A-Za-z0-9]++[._\-]){0,5})"
    + _BARE_GLUED_LABEL
    + r"))?+"
)
#: The steps of a token run: a possessive run of lower-case letters and digits, a capital where no
#: label starts, or a separator after which none does. One group per class of separators. A capital
#: stops a run only after a lower-case letter or a digit, where a camelCase label starts, and only
#: before a label word: a ``MEFOR_`` name or a word after another capital is no label the label
#: patterns read there, and the placeholder would have made it one (code review, round five).
_BARE_CAMEL_STOP = r"(?!" + _BARE_STOP_WORDS + r"\s*+\\?['\"]?\s*+[:=])"
_BARE_STEP_HEAD = r"[a-z0-9]++|(?:(?<![a-z0-9])|" + _BARE_CAMEL_STOP + r")[A-Z]"
_BARE_STEP = r"(?:" + _BARE_STEP_HEAD + r")"
_BARE_STEP_SEP = r"(?:" + _BARE_STEP_HEAD + r"|[_\-]" + _BARE_STOP_AHEAD + r")"
#: In a JWT's last segments a "." too, but only one a token character follows, so a full stop, an
#: ellipsis or a "." at the end of the text stays out of the token.
_BARE_STEP_DOT = (
    r"(?:" + _BARE_STEP_HEAD + r"|(?:[_\-]|\.(?=[A-Za-z0-9_\-]))" + _BARE_STOP_AHEAD + r")"
)
_BARE_STEP_US = r"(?:" + _BARE_STEP_HEAD + r"|_" + _BARE_STOP_AHEAD + r")"
_BARE_STEP_HY = r"(?:" + _BARE_STEP_HEAD + r"|-" + _BARE_STOP_AHEAD + r")"
_BARE_TOKEN = re.compile(
    _BARE_RUN_ANCHOR
    + r"(?:eyJ"
    + _BARE_STEP_SEP
    + r"*+(?<=[A-Za-z0-9_\-]{11})\."
    + _BARE_STEP_SEP
    + r"++\.(?:"
    + _BARE_STOP_AHEAD
    + _BARE_STEP_DOT
    + r"*+)?+"
    + r"|hv[sbr]\."
    + _BARE_STEP_SEP
    + r"*+(?<=[A-Za-z0-9_\-]{24})"
    + r"|gh[pousr]_"
    + _BARE_STEP
    + r"*+(?<=[A-Za-z0-9]{36})"
    + r"|github_pat_"
    + _BARE_STEP_US
    + r"*+(?<=[A-Za-z0-9_]{61})"
    + r"|glpat-"
    + _BARE_STEP_SEP
    + r"*+(?<=[A-Za-z0-9_\-]{26})"
    + r"|xox[abposr]-"
    + _BARE_STEP_HY
    + r"*+(?<=[A-Za-z0-9\-]{15}))"
    + _BARE_GLUE
)
#: What a line must hold for :data:`_BARE_TOKEN` to match, folded for the admission gate.
_BARE_TOKEN_HINT = (
    *("eyj", "hvs.", "hvb.", "hvr.", "ghp_", "gho_", "ghu_", "ghs_", "ghr_"),
    *("github_pat_", "glpat-", "xox"),
)
#: A bare token's separators, kept by the split, for :func:`_bare_label_read`.
_BARE_SEPARATORS = re.compile(r"([._\-])")


def _bare_label_read(m: re.Match[str]) -> bool:
    """Whether the label patterns read the label a :data:`_BARE_TOKEN` match stopped before, glued
    on by "_", in the text the match was taken from: a label starts at ``\\b`` and takes at most six
    prefix segments (:data:`_LABEL_PREFIX`), so it is read when one of the token's last segments,
    six less those of the label's own prefix, is non-empty and starts after a "." or a "-", or at a
    token start no word character precedes. In ``eyJ<h>.<p>._access_token=`` none does, so the line
    printed what followed as a run-on value, and a placeholder that left ``token=`` readable printed
    it on a settled reading the code before hid (code review, round five of this change). A
    ``MEFOR_`` name glued on by "_" is never read: :data:`_MEFOR_SECRET` starts at ``\\b`` with no
    prefix."""
    prefix = m.group("glue_prefix")
    if not prefix and m.string.startswith(_ENV_PREFIX, m.end()):
        return False
    budget = 6 - len(_BARE_SEPARATORS.findall(prefix))
    parts = _BARE_SEPARATORS.split(m.group(0)[:-1])
    for at in range(len(parts) - 1, max(len(parts) - 1 - 2 * budget, -1), -2):
        if not parts[at].isascii() or not parts[at].isalnum():
            return False
        if at == 0:
            before = m.string[m.start() - 1 : m.start()]
            return not (before.isalnum() or before == "_")
        if parts[at - 1] != "_":
            return True
    return False


def _bare_token_repl(placeholder: str) -> Callable[[re.Match[str]], str]:
    """The replacement for a :data:`_BARE_TOKEN` match: ``placeholder``, and the "_" the match took
    before a glued label written back where :func:`_bare_label_read` says that label was not read,
    so the placeholder leaves it unread too."""

    def repl(m: re.Match[str]) -> str:
        if m.group("glue") == "_" and not _bare_label_read(m):
            return placeholder + "_"
        return placeholder

    return repl


# A bearer/authorization token or an opaque session token in a header-ish or "token=" shape.
#
# The ``(?:bearer|basic|digest)\s+`` group is load-bearing, not decoration: without it the value class
# matches the AUTH SCHEME rather than the credential, so "Authorization: Bearer <tok>" redacts the word
# "Bearer" and emits <tok> verbatim. That exact defect shipped green on the sibling surface for months
# (BACKLOG #1183). Making the group optional keeps the plain "token=<tok>" shape working.
#
# A QUOTED value is taken whole when :data:`_GUARDED_QUOTED_VALUE` allows it, and a BRACED one never;
# the reason is on ``_CREDENTIAL_KV``. Otherwise the plain class takes the value up to its first quote.
#
# A QUOTED KEY IS A LABEL (BACKLOG #3038). A quote after the label, then a colon, reads a JSON or dict
# key, ``{"access_token": "v"}``; without it the closing quote stopped the match and the value
# printed. :data:`_LABEL_HEAD` takes the same form, so a later quoted token key still stops a plain
# value. The match is rewritten as ``label=<placeholder>``, as every family's is, so the JSON shape is
# not kept. It takes no braced value: ``{"session": {"u": 1}}`` loses only its "{", exactly as
# ``session={"u": 1}`` does.
#
# A QUOTE BEFORE "=" TOO, AS IN ``'token'=v`` OR ``token"=v``, BUT ONLY UNDER THE UNION (BACKLOG #3038
# step 5). Read here alone, as the other families read it, it printed 147 value atoms the patterns
# before it hid, in ``test_the_change_prints_no_value_the_pre_change_patterns_hid``: a token label in
# a ``'label'=`` echo then ran its plain value over a later key-material label. So
# :data:`_QUOTED_KEY_SEPARATOR` and :data:`_QUOTED_KEY_HEAD` are entries of :data:`_LATE_FRAGMENTS`,
# and :func:`_reads_token_key` sends every line holding a token word, a quote and an "=" to
# :func:`_token_key_union`, which keeps a character only where the readings without them printed it
# too. So on this function's own output the "=" form hides more and prints nothing the readings
# before it hid. A later pass reads that output, as on the installed chain and in the support
# bundle; the differential ``tests/test_secretscrub_quoted_token_key.py`` measures those two
# surfaces against the reading before. Where the union returns its reading before whole, at ANY
# ";" the shipped reading hid and the readings before printed, or at an untraceable replacement,
# the value prints as it did before, so a value holding a ";" is not read in the "=" form.
_BEARER = re.compile(
    r"(?i)("
    + _LABEL_OR_CAMEL_START
    + _LABEL_PREFIX
    + r"(?:"
    + _alternation(_TOKEN_WORDS)
    + r"))\b"
    + _QUOTED_KEY_SEPARATOR
    + r"\s*"
    + _MARKED_SCHEME_WORDS
    + _BYTES_PROBE
    + r"(?:"
    + _ESCAPED_QUOTED_VALUE
    + r"|"
    + _GUARDED_QUOTED_VALUE
    + r"|"
    + _CAMEL_PLAIN_VALUE
    + r")"
    + _BEARER_TAILS
)

# A bare auth scheme carrying its credential with no preceding header label -- "Bearer <tok>" as it
# appears in a WWW-Authenticate echo or a client retry line. ``_BEARER`` cannot reach this: it requires
# a ":" or "=" after the label, and there is none here. The scheme word is kept so a reviewer sees what
# leaked.
#
# "bearer" ONLY, deliberately, even though ``_BEARER`` accepts basic and digest as scheme words. There
# the header label guarantees the line is an authorization header; here nothing does, and both other
# words are ordinary configuration vocabulary in this codebase -- ``transports/http_auth.py`` raises
# "oauth2_auth_style must be 'basic' or 'post'" and ``transports/soap.py`` raises "ws_password_type
# must be 'text'". A token that is also ordinary vocabulary discriminates nothing, so matching on it
# would redact operator diagnostics and buy no confidentiality: a labelled "Authorization: Basic
# <cred>" is already carried by ``_BEARER``.
#
# THE FOUR-CHARACTER FLOOR IS A LOOKAHEAD, so it is judged on the text before any stop: a stop that
# shortens the run cannot push it under the floor. Asked of the stopped run instead,
# ``Bearer ab:password="v w"`` would fail the floor and print "ab", which the unstopped pattern
# redacted. The stop CAN still take a match away, on purpose: when the value's first run is itself a
# quoted label, as in ``Bearer password="v w"``, this pattern does not match, and the label's own
# pattern takes its value. The pattern before the stop redacted the word "password" there, so no
# later pass saw the label, and "v w" printed.
_AUTH_SCHEME = re.compile(
    r"(?i)" + _LABEL_START + r"(bearer)\s+(?=['\"]?[^\s'\",;]{4})" + _PLAIN_SCHEME_VALUE
)

# A MEFOR_* secret echoed as "MEFOR_FOO=value" or "MEFOR_FOO: value": never carry the value. The
# optional quotes match the shape ``resolve_env_settings`` produces -- "(env 'MEFOR_VALUE_PW'='<value>')"
# -- which an unquoted form misses entirely.
#
# A quoted value is taken whole, and so is a braced one when its closer ends the value; the guard is
# on ``_CREDENTIAL_KV``'s residuals. A braced value holding a space is also taken with lower case
# text glued after its closer, in the one shape :data:`_SPACED_GUARDED_BRACED` states.
#
# A BRACED VALUE WITH NO SPACE IN IT TAKES ONE QUOTE AFTER ITS CLOSER, as the old plain class's
# trailing ``['\"]?`` did. Without it ``password='vq0 MEFOR_X={vq1}' vq2'`` printed " vq2'": the old
# class ate the quote after "}", so the password's quoted value closed on the last quote and hid the
# line, but the braced form left that quote behind and the password closed on it. A braced value WITH
# a space leaves the quote, because the old class stopped at the space and left it too: taking it
# there made ``password="hunter;two MEFOR_DB={x y}" mode`` print ";two", found by the second review
# round of 2026-10-05.
_MEFOR_SECRET = re.compile(
    r"\b("
    + re.escape(_ENV_PREFIX)
    + r"[A-Z0-9_]+)\b['\"]?\s*[:=]\s*"
    + _BYTES_PROBE
    + r"(?:"
    + _GUARDED_BRACED_NO_SPACE
    + rf"(?![^{_PLAIN_TERMINATORS}])"
    + r"['\"]?|"
    + _GUARDED_BRACED_VALUE
    + rf"(?![^{_PLAIN_TERMINATORS}])|"
    + _MEFOR_GLUED_BRANCH
    # A quoted value with no space in it and at least one character, closer and all. With the braced
    # branch above, it takes exactly the span the old plain class and its trailing quote took, so later
    # passes see the same text they always did, wherever the old pattern matched this label at all.
    # An empty value is refused, as the old class refused it.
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
# THE QUOTED ALTERNATES COME FIRST because they and the plain class overlap and the first alternate
# wins; the plain class keeps its own leading ``['\"]?`` so a value whose quote does not CLOSE on this
# line still loses its head exactly as it did before.
#
# WHAT THE OTHER LABEL PATTERNS TAKE, AND WHAT IS STILL LEFT OPEN. Decided under BACKLOG #1685's
# remainder; each choice keeps a pattern from printing anything its plain class used to hide.
#
# * ``_MEFOR_SECRET`` and ``_KEY_MATERIAL`` take a quoted value whole, and a braced one whole when the
#   closing "}" ENDS the value -- that is, when the next character is one their plain class stops at.
#   Without that guard, ``MEFOR_X={a}bc`` would redact ``{a}`` and print "bc", which the plain class
#   used to hide. Both forms are the GUARDED ones. A value either refuses falls back to the plain
#   class, which now carries the stop before a quoted label and is otherwise the old class. Since
#   BACKLOG #2966 step 1, ``_MEFOR_SECRET`` also takes a braced value holding a space with text glued
#   after its closer, in the one shape :data:`_SPACED_GUARDED_BRACED` states; every other shape, and
#   every such value under ``_KEY_MATERIAL``, still prints the braced tail as before.
# * ``_BEARER`` takes a quoted value and NOT a braced one. ``session=`` and ``token=`` legitimately
#   carry a "{"-opening dict or JSON repr in this engine's log text, and taking braces would change
#   those lines for no credential.
# * An UNCLOSED quote falls back to the plain class in every pattern, so ``password='wt-A wt-B`` (no
#   closing quote) still prints " wt-B". Only ``_CREDENTIAL_KV``'s brace form gets an overrun, and
#   that is deliberate: a "{" after a credential label is unambiguous, while an apostrophe is ordinary
#   prose, and a quote overrun would eat the rest of any line whose value merely CONTAINS one. An
#   unclosed "{" under ``_MEFOR_SECRET`` or ``_KEY_MATERIAL`` falls back to the plain class too.
# * A list under ``_KEY_MATERIAL`` written with a SPACE after each comma still prints its later
#   elements; the reason is on that pattern.
# * A quoted value the guard refuses still prints its tail under the three guarded patterns. At least
#   these: one that holds the other quote, a "{" or a "://", one that ends in ":", "=" or a space, and
#   one whose closer is followed by ":" or "=". ``MEFOR_STORE_PW="it's a secret"`` prints
#   "s a secret"" and ``private_key='ab cd=='`` prints " cd=='". The guard is what stops a value
#   closing on a later label's quote, so loosening it is a trade to measure, not a free edit.
# * A plain value running on into a later braced value is CLOSED for a ``_CREDENTIAL_KV`` label whose
#   braced value holds a space followed only by lower case letters and spaces (BACKLOG #2966):
#   ``MEFOR_STORE_DSN=Server=h;PWD={p w}`` and ``token=a;PWD={p w}`` print the tail masked now,
#   " x}", where they printed " w}"; its spaces, word lengths and closer still print. That tail is
#   the only shape this change was built to hide beyond what the old class hid; the differential
#   tests are evidence on a sample that it hides nothing else less. Any other braced value, at
#   least one with a digit, a capital letter or punctuation in its tail, or no single closer, as
#   ``PWD={p w`` and ``PWD={p w}}}``, and a label that
#   :data:`_BRACED_RUN_ON`'s conditions refuse, still print all or part of the braced value, as
#   before, and so does a key-material or token label with one, as in ``token=a;session={p w}``;
#   the conditions are stated once, on that fragment. On the installed log chain a query-key line,
#   at least ``token=``, ``code=`` and ``state=``, still prints the tail, because the query filter
#   runs first and takes the head of the braced value before this pass sees it.
# Each of the residuals above, from the unclosed quote on, printed the same text before BACKLOG
# #1685's remainder; none is new. The BACKLOG #2966 bullet is the exception: it records a shape that
# change closed, and its residuals are the shapes the conditions refuse, which print as before it.
_CREDENTIAL_KV = re.compile(
    r"(?i)("
    + _LABEL_OR_CAMEL_START
    + _LABEL_PREFIX
    + r"(?:"
    + _alternation(_CREDENTIAL_WORDS)
    + r"))\b"
    + _LABEL_QUOTE
    + r"\s*[:=]\s*"
    + _BYTES_PROBE
    + r"(?:"
    + _ESCAPED_QUOTED_VALUE
    + r"|"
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
# above can reach. The alternate must END the label -- the trailing ``\b`` cannot fire before "_" -- so
# a PATH or a name keeps its value: ``private_key_file=``, ``encryption_key_ref=`` and
# ``intake_api_key_header=`` all survive this pattern intact.
#
# WHY THE VALUE CLASS ADMITS A COMMA, unlike ``_CREDENTIAL_KV``: ``encryption_keys_retired`` ships as a
# COMMA-JOINED LIST (``store/keyprovider.py::_split_retired``), so a comma terminator would redact the
# first retired key and print the rest. Whitespace, quotes, ";" and "&" still terminate, so a redaction
# cannot swallow the rest of a log line. RESIDUAL, stated because this pattern does not cover it: a
# list written with a SPACE after the comma leaves its later elements unmatched -- and unlike the
# support-bundle surface there is no long-base64 sweep behind this one to catch them. It stays open
# on purpose: after ", " the next element looks exactly like the next word of an ordinary sentence,
# so running on past the space would eat operator prose on every line that names a key.
#
# A quoted value is taken whole, and so is a braced one when its closer ends the value; the guard is
# on ``_CREDENTIAL_KV``'s residuals.
#: The words :data:`_KEY_MATERIAL` reads: :data:`_KEY_MATERIAL_WORDS` as ever, and each of
#: :data:`_COMPOUND_KEY_WORDS` only with :data:`_SAME_LINE_VALUE` after it, as a camelCase label takes
#: it, so ``AccountKey:`` with nothing after it on its line does not take the next line as its value.
#: The empty ``compound`` group records that one was read, for :func:`_narrowed_value`.
_KEY_LABEL_ALTERNATION = (
    _alternation(_KEY_MATERIAL_WORDS)
    + r"|(?P<compound>)(?:"
    + _alternation(_COMPOUND_KEY_WORDS)
    + r")(?="
    + _SAME_LINE_VALUE
    + r")"
)
_KEY_MATERIAL = re.compile(
    r"(?i)("
    + _LABEL_OR_CAMEL_START
    + _LABEL_PREFIX
    + r"(?:"
    + _KEY_LABEL_ALTERNATION
    + r"))\b"
    + _LABEL_QUOTE
    + r"\s*[:=]\s*"
    + _BYTES_PROBE
    + r"(?:"
    + _ESCAPED_QUOTED_VALUE
    + r"|"
    + _GUARDED_BRACED_VALUE
    + rf"(?![^{_KEY_TERMINATORS}])|"
    + _GUARDED_QUOTED_VALUE
    + r"|"
    + _CAMEL_PLAIN_KEY_VALUE
    + r")"
    + _KV_TAILS
)

# An inline password in a URL-shaped DSN: "postgres://user:<pw>@host/db". The scheme and the user
# survive so an operator can still tell which connection failed.
#
# THE HEAD ANCHOR IS WHAT KEEPS THIS SCAN LINEAR, AND A REPETITION BOUND IS NOT. Both halves are
# measured, and the second one shipped briefly as a defect, so the whole reasoning is kept here rather
# than reduced to its conclusion (BACKLOG #1547).
#
# THE QUADRATIC IS A START-POSITION PROBLEM. "." and "-" are both in the scheme class and neither
# suppresses ``\b``, so under a ``\b`` head an N-segment dotted or hyphenated run offers O(N) start
# positions and each one re-walks O(N) characters looking for a "://" it never reaches. Log text is
# attacker-influenceable and this pass runs on EVERY record, so one long delimiter-free run would hang
# a worker on first deployment. Measured on this interpreter, min of 5 passes over one hyphen-and-dot
# run: ``\b([a-z][a-z0-9+.\-]*`` cost 4.8 ms at 2 KB and 302 ms at 16 KB -- 63x the time for 8x the
# length, which is the quadratic.
#
# BOUNDING THE WALK FIXED THE CLOCK AND BROKE THE SCRUB. A ``{0,63}`` on the repetition caps what each
# start position re-walks and is genuinely linear (0.34 ms and 2.7 ms, 7.8x for 8x) -- but ``\b``
# anchors at the head of the whole unbroken run the scheme sits in, NOT at the scheme, so a DSN glued
# to any 64-character run of ``[A-Za-z0-9+.\-]`` stopped matching at all and the password was published
# in full. That is a credential surviving redaction, not a narrowed label: measured at the 65th
# character, and reached by a base64url token, a long dotted name or a hyphenated id sitting in front
# of the DSN. ``tests/test_log_write_guard.py``'s straddling-diagnostic fixture is exactly that shape
# and leaked its password on both copies of this pattern while the bound stood.
#
# SO THE ANCHOR CARRIES IT INSTEAD, AND NOTHING IS CAPPED. ``(?<![a-z0-9+.\-])`` forbids a match from
# STARTING inside such a run, which leaves the run one start position rather than O(N); walks from
# distinct start positions then cannot overlap, because every character the repetition consumes is one
# the lookbehind excludes. Linear with no ceiling on the scheme -- 0.022 ms at 2 KB and 0.17 ms at
# 16 KB, 7.8x for 8x the length, and 15x FASTER at 16 KB than the bound it replaces.
#
# THE FIRST SPELLING OF THAT ANCHOR KEPT A ``[a-z]`` HEAD ON THE SCHEME, AND IT LOST MATCHES. The
# sentence that stood here -- that it "matches strictly MORE than the pre-#1547 pattern" -- was FALSE,
# and it was the load-bearing reason a reader would not look again. In
# ``(?<![a-z0-9+.\-])([a-z]...`` a start needs the preceding character OUTSIDE the class and the first
# character INSIDE it and a letter. Both hold only at the head of the run, so a run whose head is a
# digit, "+", "." or "-" had EVERY start position refused and the password went through untouched.
# Measured on both surfaces, before this correction: ``9-postgres://``, ``2024-01-01-postgres://``,
# ``8f3a-postgres://``, ``.postgres://``, ``-postgres://`` and ``+postgres://`` each published a
# synthetic password in full, and the pre-#1547 ``\b`` head matched all six -- "-" and "." are NON-word
# characters, so ``\b`` placed a start exactly where the letter head refused one. A redaction narrowing
# shipped in the name of a faster scan, which is the same trade the ``{0,63}`` bound made one paragraph
# up. That is twice on one pattern, by two different mechanisms.
#
# THE HEAD CLASS IS THE LOOKBEHIND'S OWN CLASS NOW, which is what makes the containment argument above
# read off the pattern instead of having to be derived: the two classes are the same set, so a match
# starts at the first character of a maximal run of it and nowhere else, and the walks TILE the line.
# Dropping the ``[a-z]`` changes no redacted OUTPUT at a match site the ``\b`` head reached -- the
# leading run sat before the old match and sits inside group 1 now, and group 1 is kept verbatim, so
# both spellings emit the same characters. The differential arm named below rewrites every line of its
# corpus under each earlier head and under this one and requires the results to be equal: no narrowing,
# and no output difference. The counts live there rather than here, so they cannot go stale in a file
# that does not run them. The "strictly more" claim is finally true, of BOTH earlier spellings --
# AT LEAST every match the ``\b`` head made, plus ``_postgres://user:pw@host``, which ``\b`` could not
# reach because an underscore is a word character and offers no boundary to anchor on. "At least"
# rather than an enumeration: the head now admits ANY run head, so ``9postgres://``, ``123://`` and
# ``...://`` match here and matched under neither earlier spelling. Over-redaction is the safe
# direction for a credential pass and group 1 is kept, so a reader loses nothing to it.
#
# Pinned five ways in ``tests/test_log_redaction_secret_domain.py``, which guards BOTH copies of this
# vocabulary: the anchor structurally, the growth with a stopwatch against the pre-#1547 pattern as its
# control, a COUNT of which patterns one ``scrub_credentials`` call actually applies -- which was a
# share of wall-clock cost until that share went red on a hosted runner for a reason that was not a
# regression here, recorded in full beside the test's ``_PATTERN_APPLICATIONS`` -- the shapes that must
# still redact BY VALUE --
# including the glued run above and the non-letter leading runs, so neither narrowing can come back
# without a red -- and a differential arm that fails if either earlier head ever redacts something this
# one does not.
_DSN_PASSWORD = re.compile(r"(?i)(?<![a-z0-9+.\-])([a-z0-9+.\-]+://[^\s:/@]+):[^\s/@]+@")

# THE WIDENED READING, A SECOND PASS AFTER THE LABELS (BACKLOG #5386). :func:`_run` applies the
# narrow pattern above where it always did, then this one after every label pass and before the
# member mask. Applied in the narrow one's place, it read ``smtp://:pw@h:587PWD=x@y)...`` as one
# password running to the value's "@", took the ``PWD=`` label the label pass needed, and printed
# the value that label hid (code review, round 4). After the label passes a value they read is a
# placeholder, which the run after the password stops at; and every pass before this one is the
# code ``origin/main`` ran, so on one call this pass only hides more. :func:`_run` says which of
# :func:`_union`'s readings run it.
#
# THE USER MAY BE EMPTY, AND THE PASSWORD MAY HOLD AN "@". The user was
# ``[^\s:/@]+``, so ``postgres://:<pw>@host`` -- a DSN that sets only a password -- did not match and
# printed the password whole. The password was ``[^\s/@]+``, so it stopped at its own first "@": an
# unencoded ``p@ss`` came out as ``<placeholder>@ss@host`` with the tail printed. Here the user is
# ``[^\s:/@]*+``, then at most one "@" and a host word (below). The password is a first segment,
# taken possessively, then a run that may hold an
# "@", and the match ends at the last "@" in it. With a user, every character of the first segment is
# in the old class, but the segment stops earlier than that class does (round 9, below).
#
# A USER RUNNING TO THE FIRST ":" WAS TRIED AND REGRESSED: in
# ``postgres://svc@db:5432;sslpassword=Tail@Secret9`` it read ``svc@db`` as the user and ``5432;...``
# as the password, and the member's tail printed; in ``http://user@host:8080,admin@corp`` it hid a
# port and a host that hold no secret. So a user holds at most one "@", then a host-shaped word,
# and its password takes the empty user's segment, which stops at those separators
# (:data:`_DSN_EMPTY_USER_SEGMENT`, BACKLOG #5386 wave 3).
#
# A FURTHER SEGMENT STOPS AT A SEPARATOR, and it has to. Running the password to the last "@" in
# the token was tried first and swallowed the next member's label whenever that member's value held
# an "@": ``postgres://svc:pw@db:5432;sslpassword=Tail@Secret9`` came out as
# ``svc:<placeholder>@Secret9``, because the label the member pass needed was inside the match, so
# the tail printed where the old pattern let that pass mask it. So the run after the first segment
# holds none of ``; ? # & , ( )`` or a quote, the characters a member, a query or a quoted value
# starts after, nor any of ``| ^ ~ { } < > [ ] %``: a review measured ``|dbPassword=Tail@Sec`` print
# its tail, an HL7 run after the host, literal or percent-encoded, lose the separators the PHI pass
# reads it by, and ``:587|cc=admin@corp`` name the wrong host, each where the run reached a later
# "@". A ";" that opens no ``key=`` member was tried too (BACKLOG #5386, added item 4) and declined in
# this run, though a narrower rule after a user's placeholder now reads one (below): a ";" this pass hides is one a LATER reading no longer ends a camelCase value at, so in
# ``accessToken=redis://:Kv9;w@cache,userPwd='Sec;PWD='`` the support bundle, reading the log line,
# printed ``Sec``, and ``smtp://ops:pw@mail:587;alerts@corp`` named the wrong host. With a user,
# the old pattern runs first on both callers, :func:`_run` and
# ``support.redact.redact_log_line``, and rewrites its match to ``user:<placeholder>@``, which this
# one reads again, the placeholder as its whole first segment, so the tail after that "@" is read.
#
# AN EMPTY USER'S FIRST SEGMENT ALSO STOPS AT "=" AND AT EVERY CHARACTER THE RUN AFTER IT STOPS AT
# BUT "]", A "[" THAT OPENS NO BRACKETED WORD OF LETTERS (wave 3), AND A "%" THAT OPENS NEITHER AN
# ENCODED HL7 SEPARATOR (``%7C``, ``%7E``, ``%5E``, ``%26``) NOR
# THE ENCODED FORM OF A CHARACTER IT STOPS AT FOR STRUCTURE (``%2C``, ``%3B``, ``%3F``, ``%23``, a
# quote or a parenthesis), either case. That "%" it takes (BACKLOG #5386, added item 3), so
# ``redis://:p%40Kv9x@host`` is hidden. The run after an empty user's first segment still stops at
# every "%". An encoded separator still stops the first segment, for the reason a
# literal "|" does, below, and an encoded "," for the reason a literal one does: taken, it read
# ``smtp://:587%2Ccc=admin@corp`` as a password and named the wrong host (code review). It
# stops at a "[" that opens a bracketed word of letters, the shape of ``[redacted]`` and
# ``[REDACTED]``; any other "[", and a "]", it takes (wave 3).
#
# A ";"-SPLIT TAIL AFTER A USER'S PLACEHOLDER IS READ BY ITS OWN NARROWER RULE (BACKLOG #5386, added
# item 4). In ``postgres://svc:Kv9x@Zq7;w@db`` the narrow pass writes ``svc:<placeholder>@`` and the
# run after it stops at the ";", so ``Zq7;w`` printed. Where the user's first segment is a
# placeholder (the named group ``dsn_placeholder``), after the run the match goes on over every
# following group that ends at an "@" and is one of two kinds: a group the run itself would read,
# holding no ";", or a group holding ";" and only characters outside the run's stops and ".", ":",
# "=" and "@", where a ";" may lead, end or repeat. All such groups are taken at once, and the
# text after the last is a group of neither kind, which is also the only text the run could start
# on in a second run, so a second run of this pattern over its own output takes nothing more. That
# says nothing of a whole redaction, whose other passes can still change a line a second time: on
# a DSN a camelCase label's value takes, such as ``dbPassword=postgres://svc:Kv9x@Zq7;w@db``, the
# union writes ``dbPassword=<placeholder>db``, and a second redaction hides the host too. It hides
# more, never prints the tail (:func:`_pre_camel` says why the tail stays in both readings). A
# group holding a ";" and a ".", a ":" or a ``key=`` member is not taken, so
# ``smtp://ops:pw@mail.local:587;alerts@corp`` keeps its host, which the declined ";" reading named
# wrongly. The rule sits on the plain user's alternative only, so an empty user's match, a user
# holding an "@" and a password's leading "@" signs never take it, and the declined camelCase lines
# above, each with an empty user, read as before. The cost: a host
# with no "." or ":" before a later "@", as in ``smtp://ops:pw@mail;alerts@corp``, is hidden with
# the password, and the output then names what follows that "@", here ``corp``, as the host, the
# wrong-host shape the declined reading had for a host with a port. What it leaves, at least: a
# group holding ";" and ".", ":" or "=", and every group after it, prints, as it did before.
# Without the user the pattern reads ``ws://:8765?accessToken=Tail@Tok`` as a password-only DSN, and
# a review measured the token's tail print where the old pattern, matching nothing, left the query
# label to the member pass. And a "|" it took, as in ``redis://:Tk|mrn@h``, was a separator the PHI
# pass of a second handler no longer read, so an unlabelled value elsewhere in the token, which that
# pass had hidden, printed (code review, round 4). The lookbehind ``(?<=//:)`` is what tells the two
# cases apart.
#
# Known residuals: at least the shapes pinned in tests/test_b532r_redaction_segments.py (the
# test_known_residual_* tests) print some or all of a password. This list is not complete, and no
# rule here predicts which shapes are read.
#
# AN EMPTY USER'S FIRST SEGMENT MAY BE EMPTY (``*+``), so ``redis://:=Pw@db`` and ``redis://:@Pw@db``
# are read (code review of BACKLOG #5386). WITH A USER IT MAY NOT (``++``); a password that STARTS
# with "@", ``postgres://svc:@Pw@db``, is read by its leading run of "@" (group ``lead``), which the
# rewrite keeps, as ``svc:@<placeholder>@`` (wave 3). After that run the segment is the empty
# user's, :data:`_DSN_EMPTY_USER_SEGMENT`, not the user's: the user's takes ";", "|", "^", "#",
# "&" and quotes, and after a lead, where ``origin/main`` read nothing, taking them printed values
# that main hid, through the bundle reading the write-time log, through two handlers and on the
# store error path (code review). Rewritten to ``svc:<placeholder>@``, it was
# read by the URL arm of :data:`messagefoundry.redaction._CREDENTIAL_AHEAD` where ``svc:@Pw@``
# was not. That switched the PHI pass's percent-encoded run off on a second handler, and a value
# later in the
# token that run had hidden printed (code review, round 4). An empty user's rewrite is not read by
# that arm, whose user may not be empty.
#
# THE FIRST SEGMENT IS POSSESSIVE (``*+``, and an atomic group around ``++``) BECAUSE THE TWO
# CLASSES OVERLAP. Backtracking into it
# would try every split of a run that reaches no "@", which is quadratic; possessive, it gives
# nothing back, so the run after it is the only walk and backs off to its last "@". Written flat,
# not as a repeated "@"-led group. One quantifier nests under another, inside a lookahead; the
# comment on the static gate's entry for this pattern says which, and why it stays linear. The
# tail after a user's placeholder nests too: there each repeat is an "@", then a possessive run
# that refuses "@", ending where the next "@" is, so the repeats tile the text and none can split
# another. The static ReDoS gate in
# ``tests/test_security_static.py`` DOES NOT SCAN this pattern: it splices ``_DSN_RUN_STOP`` below,
# so that gate lists it among the patterns it cannot resolve, and the shape is held by inspection,
# stated there. The growth is held by a stopwatch, against a backtracking control, in
# ``tests/test_b532r_redaction_dsn.py``.
#
# NO SEGMENT CROSSES A LABEL ANOTHER PASS HIDES A VALUE UNDER (code review, rounds 5 and 9). A
# character of either first segment, or of the run after it, is taken only where no
# :data:`_CREDENTIAL_QUERY_KEYS` key and no label word this module reads (:data:`_CAMEL_WORDS`),
# followed by ":" or "=", starts, and no ``MEFOR_`` name starts. A review measured
# ``smtp://ops:pw@h:587:state=Tk9@Sec_x3`` print ``Sec_x3``: the run reached the value's "@" and
# took ``state=``, so the query filter, which hid that value on ``origin/main``, found no key. That
# order is the store error path's: ``redact_log_line`` runs there first, this module's patterns among
# its passes, and the log chain's query filter reads its output. On the log chain itself
# ``_install_phi_filters`` puts the query filter before this module. The stop is built from those
# tuples, not copied. It
# matches inside a word too, so ``xstate=`` stops the run as well. Stopping early ends the match at
# an earlier "@", which with a user is where ``_DSN_PASSWORD`` already ended it, or not at all; so
# the stop makes this pass hide less, and never makes it take a value a later pass would hide.
#
# THE USER'S FIRST SEGMENT ALSO STOPS AT A PLACEHOLDER (code review, round 9). It was the old class,
# ``[^\s/@]++``, with no stop, and it read across the placeholders earlier passes wrote over text
# that had held a "/" the old class stops at. In ``postgres://svc:accessToken=redis://ops:'@Tok_Sec9``
# the narrow pass hid the quote and a label pass the ``accessToken=`` value, and the segment then
# took ``accessToken=<placeholder><placeholder>`` and the "@", so on the store error path the query
# filter found no label and ``Tok_Sec9`` printed, where ``origin/main`` hid it. Now the segment
# (:data:`_DSN_USER_FIRST_SEGMENT`) is either one word of letters in square or angle brackets,
# which is the shape every placeholder this module's callers pass has, or a run holding no "[",
# "]", "<" or ">" that stops where ``_DSN_RUN_STOP`` stops. The first form is where the narrow
# pass's own ``user:<placeholder>@`` is read, so ``postgres://svc:p@ss@db`` is still hidden whole.
# The cost, at least: a password the narrow pass did not read, because it held whitespace or a "/"
# before its "@", is not read here either once a later pass has put a placeholder or a label inside
# its first segment, and it prints, as it did on ``origin/main``.
#: The qualifier a member key may carry after its word, as :data:`_MEMBER_KEY_RUN` reads it, so
#: :data:`_DSN_QUALIFIED_RUN` stops at ``Pwd2=`` and ``Password_old=`` as at ``pwd=`` (code review of
#: BACKLOG #5386, batch 20010). A test holds it inside :data:`_MEMBER_KEY_RUN`.
_DSN_KEY_QUALIFIER = (
    r"(?:_?(?:secondary|plaintext|previous|primary|current|string|value|plain|next|prev|text|old"
    r"|new|raw|[0-9]++))?"
)
_DSN_RUN_STOP = (
    r"(?!(?:"
    + _alternation(_CREDENTIAL_QUERY_KEYS + _CAMEL_WORDS)
    + r")[:=]|(?-i:"
    + re.escape(_ENV_PREFIX)
    + r"))"
)
#: The run stop of the two readings batch 20010 added: :data:_DSN_RUN_STOP, and a key word with
#: a qualifier before its ":" or "=" too (:data:_DSN_KEY_QUALIFIER).
_DSN_QUALIFIED_RUN_STOP = (
    r"(?!(?:"
    + _alternation(_CREDENTIAL_QUERY_KEYS + _CAMEL_WORDS)
    + r")"
    + _DSN_KEY_QUALIFIER
    + r"[:=]|(?-i:"
    + re.escape(_ENV_PREFIX)
    + r"))"
)
# The placeholder alternatives are a named group, which the tail after the run tests for.
_DSN_USER_FIRST_SEGMENT = (
    r"(?>(?P<dsn_placeholder>\[[a-z]+\]|<[a-z]+>)|(?:" + _DSN_RUN_STOP + r"[^\s/@<>\[\]])++)"
)
#: What the run after the first segment stops at, one class body, shared with the tail's class so
#: the two stop sets cannot drift apart.
_DSN_RUN_STOPS = r"\s/;?#&,()|^~{}<>\[\]%\x27\x22"
#: The run, less the "@" it ends at: the pattern takes that "@" once, last, after the tail
#: (:data:`_DSN_TAIL`).
_DSN_RUN = r"(?:" + _DSN_RUN_STOP + r"[^" + _DSN_RUN_STOPS + r"])*"
#: The run after the two readings batch 20010 added, which stops at a qualified key too: those
#: readings matched nothing on `origin/main`, so the member pass read every key after them, and
#: a run crossing `Pwd2=` or `Password_old=` left it none (code review). The readings
#: `origin/main` had keep :data:_DSN_RUN: given this stop, they hid less where no later pass
#: reads the key, and a differential fuzz measured 2,663 of 600,000 line and surface pairs worse.
_DSN_QUALIFIED_RUN = r"(?:" + _DSN_QUALIFIED_RUN_STOP + r"[^" + _DSN_RUN_STOPS + r"])*"
# One character of a tail group after a user's placeholder (BACKLOG #5386, the
# ``svc:Kv9x@Zq7;w@db`` shape): a ";", or a character of the run's class but ".", ":", "=" or "@",
# so a group holding a host's dot, a port or a ``key=`` member is not taken. The comment above says
# why.
_DSN_TAIL_CHAR = r"(?:;|" + _DSN_RUN_STOP + r"[^" + _DSN_RUN_STOPS + r".:=@])"
# One character of a tail group with no ";": the run's own class, less "@".
_DSN_GROUP_CHAR = r"(?:" + _DSN_RUN_STOP + r"[^" + _DSN_RUN_STOPS + r"@])"
#: The tail after a user's placeholder: each group opens with the "@" before it and ends before
#: the next. Both of :func:`_union`'s readings hold it (:func:`_pre_camel` says why).
_DSN_TAIL = (
    r"(?(dsn_placeholder)(?:@" + _DSN_GROUP_CHAR + r"*+(?=@)|@" + _DSN_TAIL_CHAR + r"++(?=@))*+)"
)
# AN EMPTY USER'S FIRST SEGMENT, THE SEGMENT AFTER A USER HOLDING AN "@", AND THE SEGMENT AFTER A
# PASSWORD'S LEADING "@" SIGNS (BACKLOG #5386, wave 3). One character is a class, a "%" the class
# excludes behind a fixed-width lookahead, a "[" that does not open a bracketed word of letters, or
# a "]". So ``redis://:p[Kv9x]@db`` is hidden whole. A "[" that opens a bracketed word of letters,
# the shape of ``<redacted>``, ``[redacted]`` and ``[REDACTED]``, is refused, and so are "<" and
# ">". The alternatives start on disjoint characters and the repeat is possessive, so it stays
# linear.
_DSN_EMPTY_USER_SEGMENT = (
    r"(?:"
    + _DSN_RUN_STOP
    + r"(?:[^\s/@?#&=;,()|^~{}<>\[\]%\x27\x22]|%(?!7c|7e|5e|26|2c|3b|3f|23|27|22|28|29)"
    r"|\[(?![a-z]++\])|\]))*+"
)
# A USER MAY HOLD AN "@" WHEN A HOST-SHAPED WORD FOLLOWS IT, the ``user@server`` login of a hosted
# database (``postgres://ops@srv:Kv9@srv.example``), and more than one since batch 20010, as an
# e-mail login there holds (``postgres://ops@corp.example@srv:Kv9@srv.example``): each "@" is
# followed by a possessive host word, and the repeats are possessive. A user's password may START
# with "@" (group ``lead``, written back by :func:`_dsn_password_repl`). A user holding an "@" takes the
# empty user's segment (group 2 decides), which stops at ";", ",", "=" and the rest, so
# ``postgres://svc@db:5432;sslpassword=Tail@Sec`` and ``http://user@host:8080,admin@corp``, where
# the "@" ends a user and a port follows, still match nothing; and a segment that opens with a run
# of digits no ASCII letter, digit or "_" follows is a port, not a password, so ``user@host:8080!admin@corp``
# matches nothing either (code review). A password after ``user@host:`` that opens that way prints.
# One that opens with "@" is read since batch 20010: the "@" signs are group ``host_lead``, which
# :func:`_dsn_password_repl` writes back as it writes ``lead``, then the empty user's segment, so
# ``ops@srv:@<placeholder>@`` keeps them. Not on a line :func:`_union` merges: its traced shipped
# reading leaves this reading and ``more_at`` out (:func:`_without_new_dsn_readings` says why), the
# reading before hides the password, and the ":" and "@" signs around it are hidden with it, as in
# ``pwd=Ab9 userPwd=Zq7 x postgres://ops@srv:@Kv9x@db.invalid``, where ``ops@srv`` is followed by
# one placeholder and then ``db.invalid`` on :func:`scrub_credentials`, the write-time chain and
# one log handler; ``support.redact.redact_log_line``, which runs the widened pass outside any
# union, keeps them there. With no "@" signs the "@" is still refused there, so
# ``smtp://u@h:@x``, an empty password, matches nothing. The two readings batch 20010 added, a user
# holding a second "@" (group ``more_at``) and ``host_lead``, refuse a password that opens with
# ``mfb64:``, so they read such a line as ``origin/main`` did, not at all: read, the write-time
# chain hid the blob the bundle's ``_MFB64`` keys on, and the bundle reading that chain line printed
# a camelCase value later in it, ``userPwd='Sec9;PWD='``, that ``origin/main`` hid there (code
# review). The readings ``origin/main`` already had print that value on the same path; that is
# the residual ``tests/test_b532r_redaction_segments.py`` pins for a value after a DSN label.
# After a password's leading "@" signs the segment is the empty user's too, for the reason the
# comment above gives. The lead keeps its "@" signs before the placeholder, so
# ``svc:@<placeholder>@`` is no ``user:password@`` the URL arm of
# :data:`messagefoundry.redaction._CREDENTIAL_AHEAD` reads, as ``svc:@Pw@`` was not.
#
# IN EVERY WIDENED BRANCH, A PLACEHOLDER ALONE BEFORE THE "@" IS READ BACK
# (:data:`_DSN_WIDE_SEGMENT`; code review). The store error text is redacted by
# ``support.redact.redact_log_line``, logged, and read again by it in the bundle. Its first pass
# wrote ``[REDACTED]`` after ``ops@srv:``, ``svc:@`` or ``//:``, where ``origin/main`` wrote none,
# the write-time chain did not read that placeholder back, and the bundle, finding its own
# placeholder in the line, did not split on it, so a camelCase value later in the line printed
# where ``origin/main`` hid it. Read back, the placeholder becomes the write-time one, as a plain
# user's does. Only a placeholder the "@" follows is read, so the segment still crosses none.
_DSN_PLACEHOLDER_WORD = r"(?:\[[a-z]+\]|<[a-z]+>)"
_DSN_WIDE_SEGMENT = r"(?>" + _DSN_PLACEHOLDER_WORD + r"(?=@)|" + _DSN_EMPTY_USER_SEGMENT + ")"
#: The segment of the two readings batch 20010 added: the same, with :data:`_DSN_QUALIFIED_RUN`'s
#: stop, for the reason given there.
_DSN_QUALIFIED_WIDE_SEGMENT = _DSN_WIDE_SEGMENT.replace(_DSN_RUN_STOP, _DSN_QUALIFIED_RUN_STOP)
# NOT IN A VERIFY DETAIL (the Lander's hold on engine PR 3397, code review).
# ``verify_leaf.safe_detail_text``, and so ``safe_exc_detail`` and ``safe_exc_text``, read without
# the two readings batch 20010 added here (:func:`scrub_credentials_without_tails` says why), so a
# verify detail prints the shapes those two readings hide wherever ``origin/main`` printed them:
# at least the value of each line the changelog fragment for BACKLOG #5386 lists, such as
# ``Kv9x`` in ``x postgres://ops@srv:@Kv9x@db.invalid``.
_WIDE_DSN_PASSWORD = re.compile(
    r"(?i)(?<![a-z0-9+.\-])([a-z0-9+.\-]+://[^\s:/@]*+"
    r"(?:(@)[a-z0-9.\-]++(?:(?P<more_at>@)[a-z0-9.\-]++)*+)?):"
    r"(?(2)(?:(?P<host_lead>@++)(?!mfb64:)|(?![0-9]++(?![a-z0-9_])|@)(?(more_at)(?!mfb64:)))"
    + r"(?(more_at)"
    + _DSN_QUALIFIED_WIDE_SEGMENT
    + r"|(?(host_lead)"
    + _DSN_QUALIFIED_WIDE_SEGMENT
    + r"|"
    + _DSN_WIDE_SEGMENT
    + r"))"
    + r"|(?:(?<=//:)"
    + _DSN_WIDE_SEGMENT
    + r"|(?<!//:)(?:(?P<lead>@++)"
    + _DSN_WIDE_SEGMENT
    + r"|"
    + _DSN_USER_FIRST_SEGMENT
    + r")))"
    + r"(?(more_at)"
    + _DSN_QUALIFIED_RUN
    + r"|(?(host_lead)"
    + _DSN_QUALIFIED_RUN
    + r"|"
    + _DSN_RUN
    + r"))"
    + _DSN_TAIL
    + r"@"
)


def _dsn_password_repl(m: re.Match[str], placeholder: str) -> str:
    """The replacement for a match of :data:`_DSN_PASSWORD` or :data:`_WIDE_DSN_PASSWORD`: group 1,
    then ":", the widened match's leading "@" signs (group ``lead``, or ``host_lead`` after
    user@host), the placeholder and the "@". Both surfaces call this one function, so their
    rewrites cannot drift apart.

    The JDBC no-user member tail (BACKLOG #5386) is NOT handled here. On
    ``jdbc:sqlserver://db:1433;user=svc;sslpassword=P@ss_Sec9;`` the narrow match takes the
    member's key and ``ss_Sec9`` prints. Writing the key back was built and backed out: a DSN with a
    real user whose password opens the same way (``jdbc:mysql://svc:2024;Zq7Kpass=Kv9@db``) cannot
    be told apart, and the write-back printed that password's ``;Zq7Kpass=`` where the placeholder
    hid it (code review). A pass that masked the tail word by word was built too, and dropped:
    passes after it that key on a label, a carriage marker or a userinfo opener read the masked
    tail differently, and values ``origin/main`` hid printed (the Lander's holds on engine PR
    3397, and code review)."""
    groups = m.groupdict()
    lead = groups.get("lead") or groups.get("host_lead") or ""
    return f"{m.group(1)}:{lead}{placeholder}@"


#: Words a connection-string member's KEY may hold besides :data:`_CREDENTIAL_WORDS` (BACKLOG
#: #5030), so ``;AccessToken=`` is read as ``;sslpassword=`` is. Its own gate,
#: :data:`_MEMBER_EXTRA_HINT`, admits the member pass beside :data:`_CREDENTIAL_HINT`.
_MEMBER_EXTRA_WORDS = ("token",)

# A connection-string member whose KEY holds a credential word, with at most one qualifier after
# it, its value taken to the next ";" (BACKLOG #5030). The generic dialect sends every ``odbc_params`` value plain, ``sslpassword``
# among them, and such a value may hold a space, "," and "&". A plain password can still reach a
# log by another route, at least a driver's own error text echoing a string, and may also hold
# "="; since BACKLOG #5041 the builder braces every password it sends. ``_CREDENTIAL_KV``'s plain
# value class stops at the first three, so an echoed ``;PWD=Zq7 kx,Pw&mv=Ty9;`` printed
# " kx,Pw&mv=Ty9", and
# ``;sslpassword=...`` printed whole: "ssl" glued to "password" leaves no ``\b`` for a label.
#
# IT IS ITS OWN PASS, AND IT RUNS LAST in :func:`_run`, over the text every other pass left. Its
# first draft was a branch of ``_CREDENTIAL_KV``, tried at the label's own position, and a review of
# that draft found at least four shapes where it printed a value the label pattern hid: a later label
# written with a quoted key, a "}" or "@" that ``_KEY_MATERIAL`` or ``_DSN_PASSWORD`` needed later,
# and a value of only spaces before a line break. Run last, a value an earlier pass hid is already
# the placeholder when this pass reads it.
#
# THE VALUE IS MASKED WORD BY WORD, NOT REPLACED WHOLE (:func:`_mask_member_value`), BECAUSE THE
# SAME TEXT IS REDACTED AGAIN. A record that two or three handlers filter is rewritten in place, so
# each later handler's chain reads the text the one before it left. Store error text is redacted by
# :func:`messagefoundry.support.redact.redact_log_line`, then by the write-time chain, then by the
# bundle. A log line the chain wrote is redacted again when the bundle or ``GET /logs/tail`` reads it.
# A draft that replaced the whole value with the placeholder took characters a later pass reads, and
# that pass then printed values ``origin/main`` hid. A review measured 11 store-path and 5
# two-handler lines of a 20,000-line fuzz, and this rewrite's own differential measured 124 to
# 145 lines of 320,000 on each of the second handler, the third handler, a chain line the bundle
# reads back, and the store path. What it took, at least these: the "&", "^" or "%5E" a later PHI
# pass counts to judge a token an HL7 field run, so a token it hid whole then printed; a later label
# inside the value, such as ``Token=`` or ``?code=``, whose value a later pass reads past the ";" or
# across a line break the control-character filter wrote as text; a segment ID such as ``PID``
# before its "|"; and a long base64 run whose length let the bundle's sweep take a label behind it.
#
# So the mask changes only WORDS, a run of letters, digits, "_", "." and "-", and it masks each
# CHARACTER FOR A CHARACTER (:func:`_masked_word`): an ASCII letter becomes ``x`` and a digit ``0``,
# any other character but "_", "." and "-" becomes "_", and those three stay; right after a "%" the
# two characters of a hex escape stay hex. Every character outside a word stays in place too, the
# separators a PHI pass counts and the spaces that end a token among them. So the text keeps its
# length, and each character keeps its class in every alphabet a later pass counts: a word
# character or not, a digit or not, in the bundle's base64 alphabets or not. A digit masked to a
# letter printed too: under a JSON ``name`` the PHI pass keeps a value holding a digit as an
# operator's, and a value it then hid at once left the text after it for no pass. A mask of another length
# printed values ``origin/main`` hid: ``redacted`` for every word grew ``%5E05/05/1980/`` into a run
# the bundle's long-base64 sweep took with the ``5E`` of the ``%5E``, and a mask shorter than its
# word let a run that the control-character filter later joined fall under the sweep's length. A
# piece of a word between "." or "-" in either token shape of the PHI pass's name run keeps its
# capitals as ``X`` (``Jane`` is ``Xxxx``): in lower case, ``Jane Doe`` was no name run, so the
# bundle's PHI pass no longer replaced it, and on ``origin/main`` that replacement joined the tokens
# either side into one field run the pass hid whole. A second redaction leaves the mask as it is.
# The mask also keeps what a later pass reads in a word, at least these:
#
# * a word that holds one of :data:`_MEMBER_KEEP_WORDS` anywhere inside it, the label and anchor
#   words of the credential passes, the query filter, the support bundle and the PHI pass, stays
#   whole when a ":" or "=" follows the word (after an optional quote and spaces), or a "#" and
#   the word ends in "MRN", and so does a word ending in a scheme word or "MRN" when a space
#   follows it, a "#" after that space included. The whole word stays, not only the anchor, so
#   ``a1qpwd=`` keeps ``a1qpwd``. Anywhere else it is masked, so a password such as
#   ``Passw0rd!2024`` or a token holding ``sig`` is masked like any other;
# * a percent-encoded HL7 separator, a DICOM tag ``(gggg,eeee)``, the ``nonnumeric port: `` opener
#   of the PHI pass's userinfo backstop, and the support bundle's ``mfb64:v1:`` marker stay whole,
#   and a word stops where the opener or the marker starts;
# * a three-character segment ID before a "|" stays, and a prefix glued on by "." or "-" is masked.
#
# ``tests/test_connection_string_member_scrub.py`` switches each of those rules off in turn, and
# swaps the mask for a longer, a shorter and a digit-blind one, and shows a shape that then prints a value
# ``origin/main`` hid. A placeholder an earlier pass wrote also stays whole, so a second redaction
# does not respell ``[REDACTED]``. An XML tag, and an MSH header before a delimiter other than "|",
# are masked like any other text: a probe of 336 XML shapes and the fuzz found no later pass that
# reads either across the member's span.
#
# THE MEASUREMENT, a fuzz result over its corpus and not a proof. The differential feeds random
# lines of labels, separators, HL7, DICOM, userinfo and bundle-marker shapes and planted values
# through nine paths: each surface once, the chain once, twice and three times, a chain line the
# bundle reads back once and twice, and store error text through one and two handlers. It counts a
# line where a planted value prints and does not print with the member pass off, and, run against
# an ``origin/main`` tree, where it does not print there. On its last run, seeds 101 to 110 and
# 201 to 210, 3,000,000 random lines of which 1,215,761 hold a ";" and 807,717 a marker shape, it
# printed no line on any path, against the member pass off and against an ``origin/main`` tree
# alike. That run PREDATES two changes under BACKLOG #5030 and was not repeated: added item 1,
# which took the URL query-credential words off :data:`_MEMBER_KEEP_WORDS` and put the key-label
# words on it, and added item 3, which keeps a hex escape before a segment ID. What covers those
# two is the fixed cases and the seeded sample in ``tests/test_connection_string_member_scrub.py``,
# a far smaller corpus: it holds ``key=``, ``auth=`` and two compound key-label lines, but no
# ``sig`` or ``jwt`` word, and only three fixed cases of a hex escape before a segment ID. The
# word mask before it, ``redacted`` for every word, printed 1 line on a chain line the
# bundle read back on the first ten seeds, and the "#" rule before its fix printed on five later
# paths.
#
# THE COST, at least these. Every character of the value outside a word prints as it was: its
# spaces, its punctuation and symbols, ASCII ones such as "@" and "!" and non-ASCII ones such
# as a currency sign, and its combining marks (``P@ss!w0rd`` is ``x@xx!x0xx``). So a reader sees
# that a password held a space, a "," and an "&", and how many words. The mask prints each word's LENGTH,
# where its digits, "_", "." and "-" sat, and where a name-shaped piece had its capitals. A word that holds
# a kept word anywhere inside it prints whole when a ":" or "=" follows it, such as the ``pass`` of
# ``pass=word`` or the ``a1qpwd`` of ``a1qpwd=``, and so does a three-character segment ID before a
# "|". Each of those printed on ``origin/main`` too, which hid at most the first word. Redacting a
# record ONCE, so a later handler reads nothing this pass wrote, was measured and not taken:
# ``origin/main``'s own second handler hides a value its first prints on 313 to 584 lines per
# 20,000, so a record redacted once would print each of them on every handler after the first.
# ``tests/test_connection_string_member_scrub.py`` holds a seeded sample of the differential, and
# the whole-value draft fails it.
#
# WHERE A MEMBER STARTS. This pattern takes a member right after a ";", with any spaces and tabs
# after the ";" kept with it (``; sslpassword=``). :data:`_CONNECTION_STRING_FIRST_MEMBER` takes
# the FIRST member of a connection string, with no ";" before it: a key with no ASCII letter,
# digit, "_", ".", "-" or ";" right before it, whose plain value runs to a ";" that a second
# member's ``<key>=`` follows, after optional spaces (``Password=a b;Server=h``). That second
# member is the discriminator there, as the ";" in front is for every member after the first, so
# prose such as ``password=a b`` with no member after it is no member. Without it,
# ``accessToken=redis://ops:@Kv9;w@cache,userPwd='Sec_77;PWD='`` was read as a first member, and
# the mask changed what the support bundle's camelCase reading of that line then hid, so
# ``Sec_77`` printed on a chained path where ``origin/main`` hid it. The "=" must follow the key
# directly, as the builder writes it.
#
# THE KEY IS A RUN OF LETTERS, DIGITS AND "_" THAT HOLDS ONE OF THE WORDS, followed by nothing or
# by one qualifier up to its "=". ``sslpassword``, ``SSLPassword`` and ``KeyStorePwd`` glue a word
# on in front; ``ClientSecretValue``, ``PasswordOld`` and ``Password2`` glue a qualifier on behind.
# The qualifiers are ``value``, ``primary``, ``secondary``, ``old``, ``new``, ``next``,
# ``current``, ``previous``, ``prev``, ``plaintext``, ``plain``, ``raw``, ``text``, ``string`` and
# a run of digits, each after an optional "_". A key that holds a word followed by anything else is
# no member, so ``PasswordPolicy``, ``TokenEndpoint`` and ``passive`` keep their values.
# ``;Bypass=1`` is a member too, and its value is masked.
#
# THE VALUE RUNS TO THE NEXT ";", QUOTE OR LINE BREAK, OR THE END OF THE TEXT, over spaces, ",",
# "&", "=" and "://" alike, and over a quote glued between two word characters, so
# ``;sslpassword=P'Kv9_Sec;`` is masked whole (BACKLOG #5386 wave 3; a quote ending the value there
# printed ``Kv9_Sec``). The cost: prose after a glued apostrophe on the same member, as in
# ``;sslpassword=x wasn't accepted``, is masked to the next ";". A key ``_CREDENTIAL_KV`` reads
# first, such as ``;PWD=``, is a residual: that pass ends its value at the quote and writes its placeholder, and this pass, reading a quote after
# the placeholder, stops there, so ``;PWD=P'Kv9_Sec;`` prints ``Kv9_Sec``. Taking a quote after a
# placeholder was tried and changed what the member differential's whole-value control reads. Spaces
# and then one quote may open it. Stopping at a later quote costs
# nothing the builder sends, since every ``odbc_params`` value refuses quotes,
# and it keeps the rest of a quoted echo (``'...;PWD=a b' refused``) readable. A braced value is
# taken by ``_ODBC_BRACED`` with its body kept to one line, and then on to the same stops, so
# ``;sslpassword={a;b} c`` is masked whole, and a "{" not closed on its line takes the rest of the
# line, as ``_ODBC_BRACED_OVERRUN`` does for the label pattern. A brace may not cross a line: a
# traceback keeps its frames, and an unclosed "{" on one line cannot walk the rest of a long record
# from every later ";<key>={". An empty value, or one of spaces only, is no match.
#
# LINEAR. A match of this pattern starts only AT a ";", which group 1 takes with the key so the
# replacement keeps it. A first-member match starts only where no letter, digit, "_", "." or "-"
# sits before the key, so it cannot start inside a key run, and each word is tried once. Its look
# ahead walks the plain value to the ";" and stops at the next key a member could start at, so the
# walks from two failed starts never overlap. Each key test is a look ahead holding a lazy scan
# for a word and at most one qualifier, and each start reads its run a bounded number of times
# per character, set by the word and qualifier counts. The key
# run and the braced and plain walks are possessive, the overrun has nothing after it to retry, and
# the lookbehinds are a fixed set of fixed widths. Every walk stays on its line. A plain walk stops
# at the next ";", so walks from two starts never overlap; a braced walk may cross a ";" on its
# line, and then ends the match there, or fails and the overrun takes that line, so no later start
# re-reads it. The mask walks its value once. ``tests/test_connection_string_member_scrub.py``
# pins the time on a long line and on many lines.
#
# WHAT IT LEAVES, at least these:
#
# * a first member whose value does not reach a ";" on its own line that a second ``<key>=``
#   follows, at least one that ends the text or its line, one that holds a quote not glued between
#   two word characters, and one that holds a key another member could start at
#   (``Password=a b token=c;``). Where ``_CREDENTIAL_KV`` reads its label it hides the first word
#   and the tail after a space prints; where no pass reads it, as for ``sslpassword=a b; then``,
#   the whole value prints;
# * a key that holds a word followed by something other than one of the qualifiers above, at
#   least ``PasswordHint``, ``PasswordHash``, ``PasswordEncrypted``, ``TokenKey``, ``Password__2``
#   (two "_") and ``Password_`` (a "_" and no qualifier), whose whole value prints unless another
#   pass reads its label, as on ``origin/main``; and a key-material label such as ``AccountKey``,
#   which is not one of the words: ``_KEY_MATERIAL`` hides its value up to a space, and the tail
#   after that space prints;
# * a key holding "." or "-", or a space before its "=" (``;PWD =x``), left to ``_CREDENTIAL_KV``,
#   so where it does not read the label, as for ``x.sslpassword=``, the whole value prints;
# * on the write-time chain, a member glued to a percent-encoded HL7 run in one token
#   (``a%7Cb%7Cc;sslpassword=x y``). :mod:`messagefoundry.redaction` runs first and replaces the
#   whole token, ";" and all, so the value's tail after a space prints, as it did before #5030;
# * a quoted value that holds a ";" (``;sslpassword="a;b c"``), which the value stops at, so the text
#   after the ";" prints, as it did before #5030. The builder refuses a quote and a ";" in such a
#   value.
#
# The key words are :data:`_CREDENTIAL_WORDS` and :data:`_MEMBER_EXTRA_WORDS`: the builder's own
# secret keywords, ``transports/database.py`` ``_ODBC_SECRET_KEY_RE``, plus a bare ``pass``, which
# that set lacks and which is why ``;Bypass=1`` is masked. Both patterns are built from the named
# constants below, which the regex scanner in ``tests/test_security_static.py`` resolves, with the
# two brace fragments spelled literally; ``tests/test_connection_string_member_scrub.py`` holds the
# words and qualifiers to their tuples and the fragments to ``_ODBC_BRACED`` and
# ``_ODBC_BRACED_OVERRUN``. ``support/redact.py`` imports both patterns and :func:`_mask_member`,
# and runs them last of its credential passes, so the bundle has no copy to drift.

#: What a member key may carry after its credential word, after an optional "_", beside a run of
#: digits (BACKLOG #5030 added item 4); the comment above says which keys they admit.
_MEMBER_QUALIFIERS = (
    "value",
    "primary",
    "secondary",
    "old",
    "new",
    "next",
    "current",
    "previous",
    "prev",
    "plaintext",
    "plain",
    "raw",
    "text",
    "string",
)
#: A member key: a look ahead that the run holds a word and then at most one qualifier up to its
#: "=", then the run itself, possessive. The "=" is left to the pattern that uses it. Spelled
#: literally, so the regex scanner resolves every pattern built on it; the member test holds the
#: words to :data:`_CREDENTIAL_WORDS` and :data:`_MEMBER_EXTRA_WORDS` and the qualifiers to
#: :data:`_MEMBER_QUALIFIERS`.
_MEMBER_KEY_RUN = (
    r"(?=[A-Za-z0-9_]*?(?:passphrase|credential|password|passwd|secret|token|pass|pwd)"
    r"(?:_?(?:secondary|plaintext|previous|primary|current|string|value|plain|next|prev|text|old"
    r"|new|raw|[0-9]++))?=)[A-Za-z0-9_]++"
)
#: A member value, group 2 of both member patterns: braced, a "{" left open on its line, or plain.
_MEMBER_VALUE = (
    r"(\{(?:[^}\r\n]|\}\})*+\}(?!\})(?:[^;'\"\r\n]|(?<=\w)['\"](?=\w))*+|\{[^\r\n]*"
    r"|[ \t]*+['\"]?(?:[^;'\"\r\n]|(?<=\w)['\"](?=\w))++)"
)
_CONNECTION_STRING_MEMBER = re.compile(r"(?i)(;[ \t]*+" + _MEMBER_KEY_RUN + r")=" + _MEMBER_VALUE)

#: The FIRST member of a connection string, with no ";" before it (BACKLOG #5030 added item 4):
#: the comment above says where it starts and what it leaves. A pattern of its own, so its head is
#: a delimiter lookbehind the scan-prefix guard in ``tests/test_log_redaction_secret_domain.py``
#: reads. After the "=", a look ahead walks the plain value to a ";" that a second ``<key>=``
#: follows, stopping at a key a member could start at. Group 1 is the key and group 2 the value, as
#: above, so :func:`_mask_member` serves both.
_CONNECTION_STRING_FIRST_MEMBER = re.compile(
    r"(?i)(?<![A-Za-z0-9_.\-;])("
    + _MEMBER_KEY_RUN
    + r")=(?=(?:(?!(?<![A-Za-z0-9_.\-])"
    + _MEMBER_KEY_RUN
    + r"=)(?:[^;'\"\r\n]|(?<=\w)['\"](?=\w)))++;[ \t]*+[A-Za-z0-9_]++=)"
    + _MEMBER_VALUE
)

#: Words a member value keeps where a word holds one, matched as a substring ignoring case, and a
#: later pass reads the word there (:func:`_kept_word`; BACKLOG #5030). Each is a word some pass
#: after the member pass reads, so masking it would change what that pass does on a second
#: redaction. At least: this module's credential and token words, its key-label words
#: (:data:`_KEY_LABEL_WORDS`, the compound ones such as ``accessKey`` and ``AccountKey`` among them,
#: which ``_KEY_MATERIAL`` reads) and its ``MEFOR_`` prefix; the write-time query filter's keys
#: (``logging_setup._CREDENTIAL_QUERY_KEYS``: ``code`` and ``state``, the rest hold ``token`` or
#: ``session``); the support bundle's ``mfb64`` marker and ``basic``/``digest`` scheme words; and the
#: PHI pass's anchors: ``mrn``, its JSON key words (``redaction._JSON_PHI_KEY``: ``family``,
#: ``given``, ``birthDate``, ``identifier``, ``telecom`` beside ``name`` and ``address``) and the
#: DICOM label words.
#:
#: NOT the words of :data:`_QUERY_CREDENTIAL_WORDS`, at least ``key``, ``sig``, ``auth`` and ``jwt``,
#: which this list held until BACKLOG #5030 added item 1: :func:`credential_query_params` reads them in a configured
#: URL's parameter names. A log pass reads ``key`` and ``auth`` only inside a longer label this
#: list keeps, at least the key-label words above. Kept alone, they kept a password word that held
#: one before a ":" or "=", so ``;sslpassword=Monkey:Banana42;`` printed ``Monkey``.
#: ``tests/test_connection_string_member_scrub.py`` holds this to those sources.
_MEMBER_KEEP_WORDS = (
    *_CREDENTIAL_WORDS,
    *_TOKEN_WORDS,
    *_KEY_LABEL_WORDS,
    *_MEMBER_EXTRA_WORDS,
    _ENV_PREFIX,
    "code",
    "state",
    "mfb64",
    "basic",
    "digest",
    "mrn",
    "name",
    "address",
    "family",
    "given",
    "birthdate",
    "identifier",
    "telecom",
    "0010",
    "patient",
    "medicalrecordlocator",
    "responsibleperson",
)
#: :data:`_MEMBER_KEEP_WORDS` as one search, reduced by subsumption (``pass`` holds ``password``,
#: ``api_key`` holds ``intake_api_key_next``, ``encryption_key`` holds ``encryption_keys_retired``,
#: ``secret`` holds ``secretkey``, ``accesskey`` holds ``sharedaccesskey``).
#: Spelled literally, so the regex scanner in ``tests/test_security_static.py`` reads it; the member
#: test holds it to the tuple.
_MEMBER_KEEP = re.compile(
    r"(?i)medicalrecordlocator|responsibleperson|subscriptionkey|encryption_key|encryptionkey"
    r"|authorization|secondarykey|private_key|identifier|credential|accountkey|privatekey"
    r"|birthdate|accesskey|masterkey|address|patient|session|telecom|api_key|api-key|authkey"
    r"|mefor_|bearer|family|secret|digest|apikey|given|state|token|basic|mfb64|pass|code|name"
    r"|0010|pwd|mrn"
)

#: One unit of a member value. Group 1 is a WORD, which the mask may replace; every other
#: alternative is kept whole, and a character no alternative takes is kept too: a placeholder an
#: earlier pass wrote, a percent-encoded HL7 separator (``%7C``, ``%7E``, ``%5E``, ``%26``), the
#: PHI pass's userinfo opener, the support bundle's ``mfb64:v1:`` marker and a DICOM tag.
#:
#: The marker is spelled as ``support/redact.py`` ``_MFB64`` spells it, case and all. One more form
#: is kept whole: a marker whose ``mfb64`` an earlier pass replaced with a placeholder
#: (``[redacted]:v1:``), which the log chain's carriage pass still reads as a marker
#: (``redaction._BINARY_CARRIAGE``, BACKLOG #5378). A word ends where the marker or the userinfo opener starts, so a word glued on before either
#: (``amfb64:v1:``, ``xnonnumeric port: ``) cannot take its head: neither reader has a word
#: boundary. Masking the marker's ``v1`` printed, on a chain line the bundle read back, the body
#: ``origin/main`` hid (BACKLOG #5030). :func:`_masked_word` keeps where the marker's base64 run
#: ends, since it keeps the class of each character.
_MEMBER_VALUE_UNIT = re.compile(
    r"(?:<redacted>|\[(?:REDACTED|redacted)\]):v1:"
    r"|<redacted>|\[(?:REDACTED|redacted)\]|%(?:7[CcEe]|5[Ee]|26)|nonnumeric port: |mfb64:v1:"
    r"|\([0-9A-Fa-f]{4}, ?[0-9A-Fa-f]{4}\)|((?:(?!mfb64:v1:|nonnumeric port: )[\w.\-])++)"
)
#: What must follow a word that holds a kept word anywhere inside it for the mask to keep the whole
#: word: an optional quote, spaces, and a ":" or "=", or a "#" (group 1) after a word ending in MRN. Read in the whole text, past
#: the value's end, since a value that opens with a quote ends at the quote that closes a JSON key
#: (``;Token="name": ...``). A "#" keeps only a word that ends in ``mrn``
#: (:data:`_MEMBER_MRN_WORD`), since the PHI pass's MRN label is the only reader of a "#" after a
#: word; ``Passw0rd#2024`` printed ``Passw0rd`` while any kept word kept a word before a "#".
_MEMBER_LABEL_TAIL = re.compile(r"""['"]?[ \t]*+([:=#])""")
_MEMBER_MRN_WORD = re.compile(r"(?i)mrn\Z")
#: Kept words a later pass reads before a space instead: the bearer passes' scheme words and the PHI
#: pass's MRN label. Each reads the word at the END of a word, so only a word that ends in one is
#: kept; a substring search kept ``Basic123`` of a passphrase.
_MEMBER_SPACED_WORD = re.compile(r"(?i)(?:bearer|basic|digest|mrn)\Z")
#: A word that ends in an HL7 segment ID at a word boundary, as ``redaction._HL7_SEGMENT`` reads it
#: before its "|". Group 1 is the ID.
_MEMBER_SEGMENT_ID = re.compile(r"(?:\A|[.\-])([A-Z][A-Z0-9]{2})\Z")
#: The two token shapes of ``redaction._NAME_RUN``, a capital then lower case, or all capitals.
_MEMBER_NAME_TOKEN = re.compile(r"[A-Z][a-z]+|[A-Z]{2,}")
#: What :func:`_masked_word` writes for a lower case letter of a name-shaped piece, whose capitals
#: it writes as ``X``. :data:`_MEMBER_ALNUM_MASK` writes every other ASCII letter as ``x`` and
#: digit as ``0``, and :data:`_MEMBER_HEX_MASK` a hex escape's two characters as ``A`` or ``0``.
_MEMBER_MASK = "x"
_MEMBER_PIECE = re.compile(r"([.\-])")
_MEMBER_NON_ASCII = re.compile(r"[^\x00-\x7f]")
_MEMBER_HEX_ESCAPE = re.compile(r"[0-9A-Fa-f]{2}")
_ASCII_LETTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
_MEMBER_ALNUM_MASK = str.maketrans(_ASCII_LETTERS + "0123456789", "x" * 52 + "0" * 10)
_MEMBER_HEX_MASK = str.maketrans("ABCDEFabcdef0123456789", "A" * 12 + "0" * 10)


def _masked_word(word: str, after_percent: bool = False) -> str:
    """``word`` masked character for character: each ASCII letter becomes ``x`` and each digit
    ``0``, any other character but "_", "." and "-" becomes "_", and those three stay. A piece
    between "." or "-" in either token shape of the PHI pass's name run keeps its capitals as ``X``.
    Right after a "%", the two characters of a hex escape stay hex (``%3B`` is ``%0A``), so the
    escape a label start reads after stays one.

    A digit stays a digit because the PHI pass reads one: under a JSON ``name`` a value holding a
    digit is kept as an operator's, so ``"name":;sslpassword=%3B`` masked to ``%xx`` was hidden by
    the write-time chain where ``origin/main`` left it whole for the bundle, which then hid the
    text after it too.

    The mask keeps the word's LENGTH and the class of each character, so every later pass that
    counts or classes characters reads it as it read the word. Each of these printed a value
    ``origin/main`` hid (BACKLOG #5030): a mask longer than the word (``05`` as ``redacted``) made
    ``%5E05/05/1980/`` a run the bundle's long-base64 sweep took, with the ``5E`` of ``%5E`` that a
    later PHI pass counts; a mask shorter than the word let a run that the control-character
    filter later joined (the escape it writes for a form feed, before it) fall under the sweep's 24 characters; a word
    whose "_" or non-ASCII letter ended the bundle marker's base64 run, masked to letters, let the
    bundle's ``_MFB64`` read on over the next marker; and ``Jane Doe`` in lower case was no name
    run, so the PHI pass no longer replaced it and joined the tokens either side into one field
    run it hid whole."""
    escape = _MEMBER_HEX_ESCAPE.match(word) if after_percent else None
    head = escape.group().translate(_MEMBER_HEX_MASK) if escape is not None else ""
    pieces = _MEMBER_PIECE.split(_MEMBER_NON_ASCII.sub("_", word[len(head) :]))
    for i in range(0, len(pieces), 2):
        piece = pieces[i]
        if _MEMBER_NAME_TOKEN.fullmatch(piece) is not None:
            pieces[i] = "".join("X" if c.isupper() else _MEMBER_MASK for c in piece)
        else:
            pieces[i] = piece.translate(_MEMBER_ALNUM_MASK)
    return head + "".join(pieces)


def _kept_word(text: str, word: str, end: int) -> bool:
    """Whether a later pass reads ``word``, which ends at ``end`` in ``text``, as a label or a scheme
    word, so the mask must leave it."""
    if _MEMBER_KEEP.search(word) is None:
        return False
    tail = _MEMBER_LABEL_TAIL.match(text, end)
    if tail is not None and (tail.group(1) != "#" or _MEMBER_MRN_WORD.search(word) is not None):
        return True
    # A "#" after spaces does not end the scheme-word rule: ``Bearer #`` is still a scheme word
    # before a space, and a later bearer pass reads it there.
    return text[end : end + 1].isspace() and _MEMBER_SPACED_WORD.search(word) is not None


def _mask_member_value(text: str, start: int, end: int) -> str:
    """``text[start:end]``, a member's value, with each WORD masked by :func:`_masked_word` except
    what a later pass reads, and every other character kept in place. See
    :data:`_CONNECTION_STRING_MEMBER` for why. The tests for what follows a word read the whole
    text, past the value's end."""
    out: list[str] = []
    pos = start
    for m in _MEMBER_VALUE_UNIT.finditer(text, start, end):
        word = m.group(1)
        if word is None:
            continue
        word_start, word_end = m.span()
        out.append(text[pos:word_start])
        pos = word_end
        segment = _MEMBER_SEGMENT_ID.search(word)
        after_percent = word_start > 0 and text[word_start - 1] == "%"
        if _kept_word(text, word, word_end):
            out.append(word)
        elif segment is not None and text.startswith("|", word_end):
            # The ID stays for the segment pattern; a prefix before its "." or "-" is masked,
            # and right after a "%" its hex escape stays one, as in the branch below: masked
            # without it, ``%3B.PID|`` became ``%0x.PID|`` (BACKLOG #5030 added item 3).
            prefix = _masked_word(word[: segment.start(1)], after_percent)
            out.append(prefix + segment.group(1))
        else:
            out.append(_masked_word(word, after_percent))
    out.append(text[pos:end])
    return "".join(out)


def _mask_member(m: re.Match[str]) -> str:
    """The replacement for a :data:`_CONNECTION_STRING_MEMBER` or
    :data:`_CONNECTION_STRING_FIRST_MEMBER` match: group 1 kept, the ``;``, any spaces after it and
    the key, or a first member's key alone, then the "=", and the value's words masked (BACKLOG
    #5030). The support bundle runs this one function with the same patterns, so the two surfaces
    cannot drift apart."""
    start, end = m.span(2)
    return f"{m.group(1)}={_mask_member_value(m.string, start, end)}"


def _keep_label(m: re.Match[str], placeholder: str) -> str:
    """Replace a ``<label>=<value>`` match, keeping the label so a reader sees WHICH credential was
    there, and never the value. Group 1 is the label in every pattern that uses this."""
    return f"{m.group(1)}={placeholder}{_braced_tail(m)}"


def _braced_tail(m: re.Match[str]) -> str:
    """Every tail a match took after its old value, each written back masked one character for one,
    in the order they sit in the line, or "" when it took none. The ``braced_tail`` of a match that
    took a braced label has each letter masked to "x"; :data:`_BRACED_RUN_ON` says why the tail is
    written back masked rather than dropped, and why every letter. A ``key_body`` is masked by
    :func:`_mask_key_body`, and every other tail by :func:`_mask_tail` (the comment above
    :data:`_NO_LABEL_BEFORE` says why). A pattern without a group gets "" for it, so a rebuilt
    pattern without the run-on or the tails still works here; the tests that rebuild one are the
    positive controls, and a test holds every shipped stopped pattern of both copies to having the
    braced group."""
    return "".join(_TAIL_MASKS[name](m.group(name)) for name in _taken_tails(m))


def _taken_tails(m: re.Match[str]) -> list[str]:
    """The tail groups ``m`` took text in, in the order they sit in the line."""
    names = [name for name in _TAIL_MASKS if name in m.re.groupindex and m.group(name)]
    return sorted(names, key=m.start)


#: What :func:`_braced_tail` writes for each letter its tail can hold.
_BRACED_TAIL_MASK = _MEMBER_ALNUM_MASK

#: The characters a masked tail keeps: whitespace, both quotes and the HL7 delimiters.
_TAIL_MASKED = re.compile(r"[^\s'\"|^~\\&]")
#: The same for a key body, which also keeps an escaped line break whole, and a ``Proc-Type:`` or
#: ``DEK-Info:`` header line as it was. A header names a cipher and an IV, not key material, and
#: masking one changed what the PHI pass after it reads: on the line before the tails it rewrote
#: ``ENCRYPTED`` and the next line's ``DEK`` as a name run, and the masked line kept its length.
_KEY_BODY_MASKED = re.compile(r"(\\[rn]|(?i:Proc-Type|DEK-Info):[^\r\n\\]*+)|[^\s'\"|^~\\&]++")


def _mask_tail(text: str) -> str:
    """``text`` with every character but whitespace, the quotes and ``|^~\\&`` written as "x"."""
    return _TAIL_MASKED.sub("x", text)


def _mask_key_body(text: str) -> str:
    """:func:`_mask_tail` over a key body, keeping each escaped ``\\n`` and ``\\r``."""
    return _KEY_BODY_MASKED.sub(lambda m: m.group(1) or "x" * (m.end() - m.start()), text)


#: Every tail group a pattern may hold, and how each is written back.
_TAIL_MASKS: dict[str, Callable[[str], str]] = {
    "braced_tail": lambda text: text.translate(_BRACED_TAIL_MASK),
    "scheme_tail": _mask_tail,
    "bytes_tail": _mask_tail,
    "digest_tail": _mask_tail,
    "key_body": _mask_key_body,
}


def _tail_span(m: re.Match[str]) -> tuple[int, int]:
    """Where the tails :func:`_braced_tail` writes back sit in the line, or ``(0, 0)``."""
    names = _taken_tails(m)
    return (m.start(names[0]), m.end(names[-1])) if names else (0, 0)


def _keep_key_marker(m: re.Match[str]) -> str:
    """A :data:`_PRIVATE_KEY_BLOCK` match: its BEGIN marker, and its body masked."""
    return m.group(1) + _braced_tail(m)


def mask_private_key_blocks(text: str) -> str:
    """``text`` with the body of every PRIVATE KEY block masked, one character for one (BACKLOG
    #5550). The block pattern is applied at least here and in the places below, not all through
    this function. ``logging_setup`` and the tray chain run this function before the PHI pass,
    through :func:`mask_private_key_blocks_then`, since that pass would rewrite the markers.
    :func:`scrub_credentials` applies the block pattern itself, as the first pattern its ``_run``
    applies, before its label passes, in each reading that keeps the key-block pass, and then runs
    this function, last, after those passes, over the reading it keeps, where it masks only a block
    whose BEGIN marker that reading still holds (the comment above :data:`_NO_LABEL_BEFORE` says
    why). ``support/redact.py`` applies the pattern itself, in ``redact_log_line`` and across lines
    in ``mask_key_body_lines``, and reaches this function only through the
    :func:`scrub_credentials` layer ``redact_log_line`` runs, so a change here reaches it there and
    not in its own applications of the pattern. At least :func:`scrub_credentials_without_tails`, and so the verify
    details (``verify_leaf.safe_detail_text``) and the audit tee's field scrub
    (``logging_setup.scrub_log_text``), do not run it, by design: they read as the code before it.
    Text holding no ``-----`` returns as the same object."""
    if "-----" not in text:
        return text
    return _PRIVATE_KEY_BLOCK.sub(_keep_key_marker, text)


def _mask_only(before: str, after: str) -> bool:
    """Whether ``after`` is ``before`` with some characters written as "x": the same length, and
    every character that differs is an "x". The comparison the comment above
    :data:`_NO_LABEL_BEFORE` calls the control. It compares the text between the "x" runs of
    ``after``, so it costs one slice per run rather than a step per character."""
    if len(before) != len(after):
        return False
    if before == after:
        return True
    pos = 0
    for run in _X_RUN.finditer(after):
        if before[pos : run.start()] != after[pos : run.start()]:
            return False
        pos = run.end()
    return before[pos:] == after[pos:]


_X_RUN = re.compile("x+")


def mask_private_key_blocks_then(
    text: str, then: Callable[[str], str], after: Callable[[str], str] | None = None
) -> str:
    """``then`` over ``text`` with its PRIVATE KEY block bodies masked, where that output is
    ``then(text)`` with characters written as "x"; ``then(text)`` otherwise (BACKLOG #5550).

    For a caller that runs the PHI pass, which reads a block's markers as a name run and rewrites
    them, so the mask must run before it. The PHI pass may read the masked body differently from
    the body, as it read the ``ENCRYPTED`` header against the next line's ``DEK``, and the comparison
    keeps that from printing anything ``then(text)`` hid. A caller clamps ``text`` first, so the mask
    scans no more than the PHI pass does.

    ``after`` is what the caller runs over the result next, at least its credential passes: the two
    outputs are compared through it, because a masked body line can take away a label those passes
    read (found by code review: a body line ``token`` before a line opening ``: v``)."""
    masked = mask_private_key_blocks(text)
    plain = then(text)
    if masked is text or masked == text:
        return plain
    tailed = then(masked)
    if after is None:
        return tailed if _mask_only(plain, tailed) else plain
    # The two ``after`` readings take the token-key union together (BACKLOG #3038 step 5; code
    # review of that step: a key body printed where one fell back and the other did not).
    kept = token_key_decided_once(lambda: _mask_only(after(plain), after(tailed)))
    return tailed if kept else plain


# --- ADMISSION GATING: what makes a per-record credential pass affordable --------------------------
#
# THE INVARIANT, and it is what makes gating safe rather than merely fast: a pattern whose label
# alternates come from tuple W cannot match text whose :func:`_gate_fold` contains none of W's
# members. So skipping that pattern when no member is present cannot narrow what the pass sees. That
# is a property of building the gate and the pattern from ONE tuple, PLUS one claim about the regex
# engine: that :data:`_GATE_FOLDS` holds every character ``(?i)`` reads as an ASCII letter. That
# claim is measured, not argued; see the table. ``test_the_hint_gates_never_change_the_result``
# compares the gated and ungated passes over every fixture rather than trusting either half.
#
# A FOLDED SUBSTRING TEST, NOT A COMPILED ALTERNATION, and the difference is the whole cost of
# this module. A ``(?i)`` alternation defeats sre's literal-prefix optimisation, so the engine
# trial-matches every branch at every start position: measured on a plain 67-char line, the union
# alternation cost 5.07 us and was 100 percent of what this module added, while one ``casefold()``
# plus ``in`` tests costs 0.40 us. On a real credential line, folding ONCE and reusing the folded
# string for all six per-pass gates took the pass from 8.21 us to 2.93 us.
#
# NEITHER ``lower`` NOR ``casefold`` IS ENOUGH ON ITS OWN, AND IT IS THE TEXT SIDE THAT CARRIES
# THAT. The patterns are ``(?i)`` and Python's case-insensitive matching folds beyond ASCII. ``lower``
# leaves U+017F and U+212A alone, though ``(?i)s`` and ``(?i)k`` match them;
# ``test_the_gate_folds_the_way_the_patterns_match_not_the_way_str_lower_does`` pins that with the
# leaked credential as the control. ``casefold`` handles those two but not U+0130 or U+0131. So
# :data:`_GATE_FOLDS` maps the characters first, and ``casefold`` after it is now defence in depth
# for the two the table also carries. The characters and the leak they closed are stated on the table.
#
# FOLDING THE WORDS IS A NO-OP TODAY and goes through :func:`_gate_fold` only so the two sides cannot
# diverge: every member of every tuple above is ASCII, so ``lower``, ``casefold`` and the gate fold
# agree on all of them. Stated because a mutation run scored the word-side fold as unkillable, which
# is correct and would otherwise read as missing coverage.
#
# ``_MEFOR_SECRET`` is the exception in the other direction: it is case-SENSITIVE, so a folded gate
# merely admits lines it will not match, which is free.


#: Non-ASCII characters that Python's case-insensitive matching treats as an ASCII letter, with that
#: letter: at least every one the scan below finds on the interpreter the suite runs on.
#: :func:`_gate_fold` maps each to its letter before ``casefold``, so the folded text holds a keyword
#: wherever a ``(?i)`` pattern could match one.
#:
#: WHY ``casefold`` NEEDS THIS. ``(?i)i`` matches U+0130 and U+0131, but ``casefold`` turns U+0130
#: into "i" plus a combining dot (U+0307) and leaves U+0131 alone. Neither gives a plain "i", so a
#: label such as ``API_KEY=`` spelled with either one was refused by the gate before any pattern ran.
#: Its value then passed the write-time filters verbatim, which would print the credential on first
#: deployment. ``test_the_old_gate_fails_the_fold_character_test`` reproduces the leak with this table
#: emptied.
#:
#: MEASURED, NOT RECALLED. Scanning every code point above ASCII against ``(?i)[a-z]`` on this
#: interpreter finds at least these four, and
#: ``test_the_gate_fold_table_holds_every_character_case_insensitive_matching_reads_as_a_letter``
#: re-runs that scan and fails on any character this table lacks. That check covers the interpreter
#: the suite runs on; a newer Unicode database is checked only when the suite runs under it. Two of
#: the four ``casefold`` already handles (U+017F and U+212A fold to "s" and "k"). They are listed
#: anyway, so the table is the whole measured set rather than the part one fold happens to miss.
#:
#: Built with ``chr()`` so no encoding layer between here and disk can change a character.
_GATE_FOLDS: tuple[tuple[str, str], ...] = (
    (chr(0x0130), "i"),  # LATIN CAPITAL LETTER I WITH DOT ABOVE: casefolds to "i" + U+0307
    (chr(0x0131), "i"),  # LATIN SMALL LETTER DOTLESS I: casefold leaves it unchanged
    (chr(0x017F), "s"),  # LATIN SMALL LETTER LONG S
    (chr(0x212A), "k"),  # KELVIN SIGN
)


def _gate_fold(text: str) -> str:
    """``text`` folded for the admission gate: each :data:`_GATE_FOLDS` character mapped to its ASCII
    letter, then ``casefold``. An ASCII line skips the mapping, and ``str.isascii`` is a flag read in
    CPython, so the common record pays nothing for it."""
    if not text.isascii():
        for char, letter in _GATE_FOLDS:
            text = text.replace(char, letter)
    return text.casefold()


def _folded(words: tuple[str, ...]) -> tuple[str, ...]:
    """``words`` through :func:`_gate_fold`, for substring admission against gate-folded text."""
    return tuple(_gate_fold(w) for w in words)


_CREDENTIAL_HINT = _folded(_CREDENTIAL_WORDS)
_TOKEN_HINT = _folded(_TOKEN_WORDS)
_MEMBER_EXTRA_HINT = _folded(_MEMBER_EXTRA_WORDS)
_KEY_MATERIAL_HINT = _folded(_KEY_LABEL_WORDS)
_SCHEME_HINT = _folded(("bearer",))
_ENV_HINT = _folded((_ENV_PREFIX,))
_DSN_HINT = (_DSN_MARKER,)
#: The compound key words alone, for :func:`_reads_camel`. Not a pass gate: ``_KEY_MATERIAL_HINT``
#: holds them for that.
_COMPOUND_HINT = _folded(_COMPOUND_KEY_WORDS)
#: :data:`_CAMEL_START` followed by the ":" or "=" every camelCase read, stop and run-on needs, for
#: :func:`_reads_camel`, so a stack frame such as ``getAccessToken (`` takes one reading (found by
#: code review). Folded as the label patterns are, so it finds a start after any lower-case letter
#: any of them reads.
_CAMEL_PROBE = re.compile(_camel_start(r"\b['\"]?\s*+[:=]"), re.IGNORECASE)

#: The union of every per-pass gate, reduced by SUBSUMPTION: a word containing another word of the set
#: is dropped, because any text holding it holds the shorter one too. Derived, so it cannot drift from
#: the tuples above -- ``pass`` subsumes ``password``/``passwd``/``passphrase``, ``encryption_key``
#: subsumes ``encryption_keys_retired``, ``api_key`` subsumes ``intake_api_key_next``, ``accesskey``
#: subsumes ``sharedaccesskey``. One scan of 36 members instead of 43 (counted with BACKLOG #6131's
#: token prefixes), and it rejects the overwhelmingly common record: the one carrying no
#: credential word at all. The member pass's own words (:data:`_MEMBER_EXTRA_HINT`) are in it too,
#: so a word added there and nowhere else still admits the record (BACKLOG #5030).
_ANY_HINT = tuple(
    sorted(
        {
            word
            for word in {
                *_CREDENTIAL_HINT,
                *_TOKEN_HINT,
                *_MEMBER_EXTRA_HINT,
                *_KEY_MATERIAL_HINT,
                *_ENV_HINT,
                *_DSN_HINT,
                *_KEY_BLOCK_HINT,
                *_BARE_TOKEN_HINT,
            }
            if not any(
                other != word and other in word
                for other in {
                    *_CREDENTIAL_HINT,
                    *_TOKEN_HINT,
                    *_MEMBER_EXTRA_HINT,
                    *_KEY_MATERIAL_HINT,
                    *_ENV_HINT,
                    *_DSN_HINT,
                    *_KEY_BLOCK_HINT,
                    *_BARE_TOKEN_HINT,
                }
            )
        }
    )
)


def _admits(folded: str | None, words: tuple[str, ...]) -> bool:
    """Whether the pass over ``words`` may match. ``folded is None`` bypasses gating entirely, which
    is how the suite compares the gated and ungated results."""
    return folded is None or any(word in folded for word in words)


def scrub_credentials(text: str, *, placeholder: str = CREDENTIAL_PLACEHOLDER) -> str:
    """Return ``text`` with credential VALUES replaced by ``placeholder``, keeping the label of
    each match.

    The label survives on purpose: an operator reading a scrubbed line must still be able to tell WHICH
    credential the failing code was handling. Some text after a match is written back masked rather
    than replaced, one character for one, at least a braced run-on, the masked tails and a PRIVATE
    KEY block body (BACKLOG #5546 to #5550); a Digest tail masks the names of the parameters after
    the first, which are labels too. This is a credential pass, not a PHI pass (:mod:`messagefoundry.redaction` owns that) and not a control-char
    pass (:func:`messagefoundry.controlchars.scrub_control_chars` owns that).

    Idempotent on ordinary lines, which matters because a record dispatched to stdout *and* the off-box
    forwarder is filtered once per handler: the placeholder carries no credential word, no ``MEFOR_``
    prefix and no ``://``, so a second pass finds a label whose value is already the placeholder and
    rewrites it to itself. NOT ON EVERY LINE, and it never was. Where one label's value runs into
    another, a second pass can hide more of the line than the first did. Re-measured 2026-10-05 over
    the 40,000 seeded lines of ``_structured_lines(40000)`` in
    ``tests/test_log_redaction_secret_domain.py``, a corpus dense with labels: 5,350 changed on a
    second pass, against 4,394 under that file's ``_pre_change_patterns``. A second pass can only
    replace text, never restore it, so two handlers can differ only in how much one hides. The reject
    path returns the SAME object, so a caller's ``scrubbed != message`` takes CPython's
    pointer-identity fast path.

    A line a camelCase or compound key label could be read on takes :func:`_union`, so the reading
    BACKLOG #5545 added can hide more of this function's output but never print what the reading
    before it hid there. The comment on :data:`_CAMEL_START` says what a later pass still sees.

    Inside :func:`without_bare_tokens` a bare self-identifying token is left in place, for a caller
    that compares this reading with another itself; :func:`_hide_bare_tokens` says why."""
    folded = _gate_fold(text)
    if not _admits(folded, _ANY_HINT):
        return text
    out = _scrub_credentials(text, placeholder, folded)
    if not _BARE_TOKENS_ON.get():
        return out
    return _hide_bare_tokens(out, placeholder, folded, tails=True)


def scrub_credentials_without_tails(
    text: str,
    *,
    placeholder: str = CREDENTIAL_PLACEHOLDER,
    new_dsn_readings: bool = True,
) -> str:
    """:func:`scrub_credentials` as it read before the masked tails and the key-block pass, for a
    caller that compares the two readings itself (``support/redact.py``).

    ``new_dsn_readings`` False also leaves out the two readings batch 20010 added (BACKLOG #5386)
    to the widened DSN pass, a user holding a second "@" and the "@" signs after ``user@host:``
    (:func:`_without_new_dsn_readings`), so the DSN passes read as they did before that batch. For
    ``verify_leaf.safe_detail_text``, which hides a word holding a copy of a fragment a pass hid:
    where one of those readings hid the last copy, nothing was left to mark the word, and it
    printed. The "@"-lead reading hid the second ``P`` in
    ``jdbc:sqlserver://db:1433;sslpassword=P@ss_Sec9;x;postgres://ops@srv:@P@h`` and ``ss_Sec9``
    printed (code review). ``origin/main`` printed one placeholder for each.

    A bare self-identifying token as :func:`scrub_credentials`."""
    folded = _gate_fold(text)
    if not _admits(folded, _ANY_HINT):
        return text
    out = _scrub_credentials(
        text, placeholder, folded, tails=False, new_dsn_readings=new_dsn_readings
    )
    if not _BARE_TOKENS_ON.get():
        return out
    return _hide_bare_tokens(
        out, placeholder, folded, tails=False, new_dsn_readings=new_dsn_readings
    )


def _scrub_credentials(
    text: str,
    placeholder: str,
    folded: str | None,
    *,
    tails: bool = True,
    new_dsn_readings: bool = True,
) -> str:
    """:func:`scrub_credentials` after its gate. With ``tails`` False, the reading without the masked
    tails and the key-block pass (BACKLOG #5546 to #5550), which is what the code before them
    printed. With it True, that reading's output wherever the tailed one is not that output with
    characters written as "x" (:func:`_mask_only`), and the tailed one otherwise, either one with
    the key-block mask run over it once more where a key block's hint is in the text; a line no
    tail could fire on takes one reading, which the two share there. ``new_dsn_readings`` as
    :func:`scrub_credentials_without_tails`, which alone passes it, with ``tails`` False; the
    readings with ``tails`` True never read it."""
    if not tails:
        return _one_reading(
            text,
            placeholder,
            folded,
            _without_tails,
            _without_tails_sub,
            new_dsn_readings=new_dsn_readings,
        )
    if not _could_take_a_tail(folded):
        return _one_reading(text, placeholder, folded, _same, None)

    def readings() -> tuple[str, str]:
        return (
            _one_reading(text, placeholder, folded, _same, None),
            _one_reading(text, placeholder, folded, _without_tails, _without_tails_sub),
        )

    # The two readings take or leave :func:`_token_key_union` together (BACKLOG #3038 step 5); a
    # line it never reads cannot fall back, so it skips the switch.
    tailed, before = token_key_decided_once(readings) if _reads_token_key(text) else readings()
    out = tailed if _mask_only(before, tailed) else before
    # The key-block mask once more, over the reading kept (BACKLOG #5550 added items 14 and 26).
    # Where that reading is one the key-block pass did not run in, the reading before the tails or
    # a text the camelCase union returned its reading before for, whole, a key body printed. The
    # mask writes characters as "x" and nothing else, so the result is the kept reading with
    # characters written as "x", and a body the first pass masked reads the same again.
    return mask_private_key_blocks(out) if _admits(folded, _KEY_BLOCK_HINT) else out


def _one_reading(
    text: str,
    placeholder: str,
    folded: str | None,
    read: Callable[[re.Pattern[str]], re.Pattern[str]],
    sub: _Sub | None,
    *,
    new_dsn_readings: bool = True,
) -> str:
    """One reading of ``text``: each pattern through ``read``, applied by ``sub``, and through
    :func:`_union` on a line the camelCase reading could change, or :func:`_token_key_union` on a
    line a token word's quote before "=" could. ``new_dsn_readings`` as :func:`_run`."""
    if _reads_token_key(text):
        if _TOKEN_KEY_UNION_ON.get():
            kept = _token_key_union(
                text, placeholder, folded, read, sub, new_dsn_readings=new_dsn_readings
            )
            if kept is not None:
                return kept
            fell_back = _TOKEN_KEY_FELL_BACK.get()
            if fell_back is not None:
                fell_back.append(True)
        return _reading_before_token_key(
            text, placeholder, folded, read, sub, new_dsn_readings=new_dsn_readings
        )
    if _reads_camel(text, folded, placeholder):
        return _union(text, placeholder, folded, read, sub, new_dsn_readings=new_dsn_readings)
    return _run(text, placeholder, folded, sub, new_dsn_readings=new_dsn_readings)


#: Query-parameter NAMES that carry a credential in a URL and in nothing else here. Each is too
#: ordinary for :data:`_CREDENTIAL_WORDS` -- ``key=`` is a cache key in log text, which is why that
#: list leaves it out -- but a query parameter is a narrower place, and these are how common partner
#: APIs spell a credential there: an API ``key=`` or ``subscription-key=``, a shared access ``sig=``,
#: a signed URL's ``X-Amz-Signature=``, and a bare ``auth=`` or ``jwt=``.
_QUERY_CREDENTIAL_WORDS = ("key", "sig", "signature", "auth", "jwt")

#: Words matched only as a whole name or after a separator, never as a camelCase tail: as a tail they
#: name ordinary flags (``requireAuth``, ``useOAuth``, ``useJwt``).
_QUERY_NO_CAMEL_WORDS = frozenset({"auth", "jwt"})

#: Credential names written as ONE word with no separator, such as ``accesstoken`` or
#: ``sessionid``. Matched at the end of the name with every separator removed, so ``x_accesstoken``
#: matches too. Kept to compounds, because a bare tail such as ``token`` with no separator would
#: also match ``pagetoken``-style words.
_QUERY_CREDENTIAL_COMPOUNDS = (
    "accesstoken",
    "authtoken",
    "apitoken",
    "idtoken",
    "refreshtoken",
    "sessiontoken",
    "sessionid",
    "authkey",
    "accesskey",
    "secretkey",
    "clientsecret",
)

#: The words a credential parameter NAME may end in, casefolded. Plain string tests rather than a
#: regex composed from these tuples: a composed pattern is one more blind spot for the ReDoS scanner
#: in ``tests/test_security_static.py``, and this needs none of what a regex buys.
_QUERY_CREDENTIAL_TAILS = tuple(
    word.casefold() for word in _CREDENTIAL_WORDS + _TOKEN_WORDS + _QUERY_CREDENTIAL_WORDS
)

#: The separators a parameter name is split on. A space is one because ``parse_qsl`` decodes ``+``
#: to a space, so ``api+key`` reaches the test as ``api key``.
_QUERY_NAME_SEPARATORS = ("_", "-", ".", " ")

#: Every ``<separator><word>`` a name may end in, built once rather than per call.
_QUERY_CREDENTIAL_SUFFIXES = tuple(
    f"{sep}{word}" for word in _QUERY_CREDENTIAL_TAILS for sep in _QUERY_NAME_SEPARATORS
)

#: Key-material names, matched as the whole name. Most of them already end in ``_key``, which the
#: ``key`` tail reaches; ``encryption_keys_retired`` and ``intake_api_key_next`` do not, and this set
#: is what names those two.
_QUERY_KEY_MATERIAL = frozenset(word.casefold() for word in _KEY_MATERIAL_WORDS)

#: Names that END in a credential word and are not credentials: pagination cursors, sort,
#: partition, row and routing keys, idempotency keys and public keys. Compared with every separator
#: removed, so ``pageToken``, ``page_token`` and ``next-page-token`` all match. A short list on
#: purpose: each entry is a name a partner API is known to use for something that is not a secret,
#: and widening it narrows the detector. ``primaryKey`` is NOT here: Azure names a storage account
#: secret that way, beside ``secondaryKey``.
_QUERY_NOT_CREDENTIAL_TAILS = (
    "pagetoken",
    "nexttoken",
    "continuationtoken",
    "publickey",
    "sortkey",
    "partitionkey",
    "rowkey",
    "routingkey",
    "idempotencykey",
)

#: Names the HTTP family's no-escape credential refusals count beside the heuristic, as the whole
#: of any reading :func:`_base_names` gives, ignoring case (``refusal=True``). ``code`` carries an
#: Azure Functions function key, and an OAuth authorization code. The heuristic leaves it out,
#: because it also names an ordinary parameter such as a status ``?code=404``, and what reads the heuristic
#: warns and reports. A refusal of a hop that already relaxed verification, or that crosses plain
#: ``http`` off this machine, takes that over-refusal (vault BACKLOG #3533 item 7).
_QUERY_REFUSAL_NAMES = frozenset({"code"})


def _camel_tail(name: str, word: str) -> bool:
    """Whether ``name`` ends in ``word`` as a camelCase segment, as ``accessToken`` ends in token.

    The segment must open with a capital, after a lower-case letter or a digit (``accessToken``), or
    after a capital when the segment itself is Title-case (``SASToken``, ``HMACSignature``). So
    ``monkey`` is not ``key`` and an all-capitals ``MONKEY`` is not split at all."""
    n = len(word)
    if len(name) <= n or name[-n:].casefold() != word:
        return False
    head, before, rest = name[-n], name[-n - 1], name[-n + 1 :]
    if not head.isupper():
        return False
    return before.islower() or before.isdigit() or (before.isupper() and rest.islower())


def _clean_name(name: str) -> str:
    """``name`` without tab, CR or LF, which ``urlsplit`` drops, so the detector never sees them."""
    return name.replace("\t", "").replace("\r", "").replace("\n", "").strip()


def _strip_digits(name: str) -> str:
    return name.rstrip("0123456789") or name


def _base_name(name: str) -> str:
    """``name`` after :func:`_clean_name`, without a trailing index such as ``[]`` or ``[0]``, and
    without trailing digits. So ``token[]``, ``token[0]``, ``key1`` and ``apiKey2`` are judged as
    ``token``, ``token``, ``key`` and ``apiKey``."""
    return _cut_last_bracket(_clean_name(name))


def _cut_last_bracket(base: str) -> str:
    """:func:`_base_name` over a name :func:`_clean_name` already cleaned."""
    if base.endswith("]") and "[" in base:
        base = base[: base.rfind("[")]
    return _strip_digits(base)


def _base_names(name: str) -> tuple[str, ...]:
    """Every reading of ``name`` the detector judges: :func:`_base_name`'s, and for a bracket-keyed
    name of ``k`` pieces up to ``k`` more (BACKLOG #5379). The name is cut at every ``[`` and
    ``]``, each piece stripped of spaces (``parse_qsl`` decodes ``+`` to one) and empty pieces
    dropped. Trailing pieces that are
    indexes (all digits) are dropped, all of them, so ``token[0][0]`` is judged as ``token``. Then
    the first piece is one reading, and each piece joined by ``.`` to the piece before it is
    another. So ``user[password]`` and ``user[password][x]`` are both judged as ``user.password``,
    which ends in the credential word, and ``sort[key]`` as ``sort.key``, which the non-secret
    list still reads as a sort key. A name matches when any reading does, so this only widens what
    :func:`_base_name` alone matched. Linear in ``name``: one split, and each piece is in at most
    two of the readings this adds, beside the :func:`_base_name` one."""
    cleaned = _clean_name(name)
    readings = [_cut_last_bracket(cleaned)]
    if "[" in cleaned or "]" in cleaned:
        pieces = [piece.strip() for piece in cleaned.replace("]", "[").split("[")]
        pieces = [piece for piece in pieces if piece]
        while pieces and pieces[-1].isdigit():
            pieces.pop()
        if pieces:
            readings.append(_strip_digits(pieces[0]))
            readings.extend(
                _strip_digits(f"{before}.{piece}")
                for before, piece in zip(pieces, pieces[1:], strict=False)
            )
    return tuple(dict.fromkeys(readings))


def _is_credential_param(name: str) -> bool:
    return _readings_are_credential(_base_names(name))


def _readings_are_credential(readings: tuple[str, ...], *, refusal: bool = False) -> bool:
    """Whether any of ``readings`` (from :func:`_base_names`) names a credential, and with
    ``refusal`` also whether any is one of :data:`_QUERY_REFUSAL_NAMES`."""
    if any(_is_credential_base(base) for base in readings):
        return True
    return refusal and any(base.casefold() in _QUERY_REFUSAL_NAMES for base in readings)


def _is_credential_base(base: str) -> bool:
    """:func:`_is_credential_param` over one reading from :func:`_base_names`."""
    folded = base.casefold()
    if folded in _QUERY_KEY_MATERIAL or folded in _QUERY_CREDENTIAL_TAILS:
        return True
    joined = folded
    for sep in _QUERY_NAME_SEPARATORS:
        joined = joined.replace(sep, "")
    if joined.endswith(_QUERY_NOT_CREDENTIAL_TAILS):
        return False
    if joined.endswith(_QUERY_CREDENTIAL_COMPOUNDS) or folded.endswith(_QUERY_CREDENTIAL_SUFFIXES):
        return True
    return any(
        _camel_tail(base, word)
        for word in _QUERY_CREDENTIAL_TAILS
        if word not in _QUERY_NO_CAMEL_WORDS
    )


#: A parameter name shown as written. Anything else is shown by ``repr``.
_PLAIN_NAME = re.compile(r"[A-Za-z0-9._~-]+")


def _display_name(name: str) -> str:
    """A parameter name safe to put in a log line or a ``check`` list. ``parse_qsl`` percent-decodes
    names, so a URL can carry a newline, or a ``); `` that reads as the end of one entry and the
    start of another. A name outside the plain URL-token characters is quoted by ``repr``."""
    return name if _PLAIN_NAME.fullmatch(name) else repr(name)


def credential_query_params(url: str, *, refusal: bool = False) -> list[str]:
    """The query-parameter NAMES in ``url`` that look like a credential, sorted and unique.

    For the ASVS 14.2.1 check on an endpoint URL: a credential in a query string rides the request
    line, so it lands in the server's and every proxy's access log. Returns names only, never a
    value, so a caller can log what it returns. Total: an unparseable URL returns ``[]`` rather than
    raising, because a parser error would quote the URL.

    A heuristic over names, from this module's own vocabulary plus :data:`_QUERY_CREDENTIAL_WORDS`.
    A name is judged after dropping trailing indexes (``[0]``) and trailing digits, with a bracket
    key read as a segment (``user[password]``), by :func:`_base_names`. It matches as a
    whole word, as its last segment after ``.``, ``_``, ``-`` or a space (a decoded ``+``), as a
    one-word compound (:data:`_QUERY_CREDENTIAL_COMPOUNDS`), or as a camelCase tail
    (``accessToken``), unless it is a known non-secret (:data:`_QUERY_NOT_CREDENTIAL_TAILS`). It
    misses a credential under a name it does not know, and it can name a parameter that only looks
    like one. Some callers WARN rather than refuse for that reason. At least the HTTP family's
    ``verify_tls = false`` and off-box cleartext credential rules refuse on a match, with no escape,
    and accept that a name that only looks like one refuses too (vault BACKLOG #3230, #3533).

    ``refusal=True`` also names :data:`_QUERY_REFUSAL_NAMES`, for those refusals alone.

    Not :class:`logging_setup.CredentialQueryScrubFilter`'s list. That one scrubs VALUES out of log
    text and carries ``code`` and ``state`` for the OIDC callback; naming them here would flag
    ordinary query strings."""
    # Imported here, not at module scope: this leaf is imported by every log handler at startup on
    # ``re`` alone, and only configuration checks call this.
    import urllib.parse  # noqa: PLC0415

    try:
        query = urllib.parse.urlsplit(url).query
        pairs = urllib.parse.parse_qsl(query, keep_blank_values=True)
    except ValueError:
        return []
    return sorted(
        {
            _display_name(name)
            for name, _ in pairs
            if _readings_are_credential(_base_names(name), refusal=refusal)
        }
    )


#: The characters that start a ``name=value`` segment for :func:`has_credential_like_segment`: a
#: query (``?``, ``&``), a fragment (``#``), and ``;``, which Rack, servlet path parameters
#: (``;jsessionid=``) and JDBC strings (``;password=``) all split on.
_SEGMENT_SEPARATORS = re.compile(r"[?&#;]")


def has_credential_like_segment(text: str) -> bool:
    """Whether any ``name=value`` segment of ``text``, split at every ``?``, ``&``, ``#`` and ``;``,
    has a name that looks like a credential, by the same name test as :func:`credential_query_params`.

    A deliberately coarser reading than the detector's, which must fail closed: it also reads a
    fragment, a second ``?``, a ``;``-split segment and the first segment of a value with no
    separator at all (``token=...``). It is not a display rule alone. At least the settings views
    withhold a URL on it, and the HTTP family's no-escape verify-off and off-box cleartext
    credential refusals and the FHIR destination's ``conditional_query`` warning count on it,
    through ``transports.rest._query_credentials_sent`` (BACKLOG #5350, #5353). Narrowing it
    narrows those refusals. The detector, which feeds the url construction warning, ``check`` and
    the posture entry, is unchanged by decision and reads only the ``&``-split query ``urlsplit``
    finds; so a url ``;`` or second-``?`` credential is withheld in the views and refused on those
    hops, but is NOT warned about on any other hop. That gap is recorded rather than closed here.

    A name drops tab, CR and LF BEFORE it is percent-decoded, as ``urlsplit`` drops them before
    ``parse_qsl`` decodes: ``api%5<TAB>Fkey`` decodes to ``api_key``. Linear in ``text``; it walks
    the separators lazily and returns at the first match."""
    import itertools  # noqa: PLC0415 -- see credential_query_params
    import urllib.parse  # noqa: PLC0415 -- see credential_query_params

    start = 0
    for match in itertools.chain(_SEGMENT_SEPARATORS.finditer(text), (None,)):
        end = len(text) if match is None else match.start()
        name, equals, _value = text[start:end].partition("=")
        if equals:
            name = name.replace("\t", "").replace("\r", "").replace("\n", "")
            if _is_credential_param(urllib.parse.unquote_plus(name)):
                return True
        if match is not None:
            start = match.end()
    return False


#: False inside :func:`dsn_readings_as_before_batch_20010`, which :func:`_run` reads.
_BATCH_20010_DSN_READINGS: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "messagefoundry_batch_20010_dsn_readings", default=True
)


@contextlib.contextmanager
def dsn_readings_as_before_batch_20010() -> Iterator[None]:
    """Within it, every scrub here reads the DSN passes as before batch 20010 (BACKLOG #5386):
    without the two readings that batch added to :data:`_WIDE_DSN_PASSWORD`, as
    ``new_dsn_readings`` False reads them. For the audit tee's field scrub and line choice
    (``store/audit_tee.py``), which compare readings of a value with its C0 controls written, read
    as spaces, removed and JSON-escaped, and withhold a field, or ship the line from before the
    field scrub, where those readings disagree. Without the switch, the two widened readings
    (``more_at`` and ``host_lead``) make the audit tee ship values ``origin/main``
    (``b72b32490c8``) hides, on its shipped line and every handler sink: ``Kv5Sec7``, on each tee
    actor in ``_TEE_ACTORS_THE_SWITCH_HIDES``, one through each of the two readings
    (``tests/test_b20010_dsn_member_tail_label_whitespace.py``)."""
    token = _BATCH_20010_DSN_READINGS.set(False)
    try:
        yield
    finally:
        _BATCH_20010_DSN_READINGS.reset(token)


#: False inside :func:`without_bare_tokens`, which :func:`scrub_credentials` and
#: :func:`scrub_credentials_without_tails` read.
_BARE_TOKENS_ON: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "messagefoundry_bare_tokens_on", default=True
)


@contextlib.contextmanager
def without_bare_tokens() -> Iterator[None]:
    """Within it, every scrub here leaves a bare self-identifying token in place (BACKLOG #6131),
    for a caller that compares two readings itself, at least: the support bundle, which runs
    :data:`_BARE_TOKEN` over the one it keeps; the query filter, which leaves the token to the
    credential filter after it; and :func:`readings_as_before_batch_20052`, for the audit tee.
    :func:`_hide_bare_tokens` says why. A switch
    rather than an argument, so a test that stands in for :func:`scrub_credentials` keeps its
    signature."""
    token = _BARE_TOKENS_ON.set(False)
    try:
        yield
    finally:
        _BARE_TOKENS_ON.reset(token)


#: False inside :func:`without_escape_readings`, which :func:`_run` reads.
_ESCAPE_READINGS_ON: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "messagefoundry_escape_readings_on", default=True
)


@contextlib.contextmanager
def without_escape_readings() -> Iterator[None]:
    """Within it, every scrub here reads a backslash escape as the code before BACKLOG #6297 did:
    each pattern :func:`_run` applies takes :func:`_pre_escape`'s form. A line holding an escape
    still goes to :func:`_token_key_union`, whose shipped reading is then that form, so the line
    reads as a union of it, the reading before BACKLOG #3038 step 5 and :func:`_pre_camel`'s,
    as a token key before "=" does. For the support bundle, whose own first layer and member mask read
    the label the escape reading wrote and printed a run-on value the bundle hid before (code
    review, round four of this change); ``support/redact.py`` says what that leaves. Also inside
    :func:`readings_as_before_batch_20052`, for the audit tee."""
    token = _ESCAPE_READINGS_ON.set(False)
    try:
        yield
    finally:
        _ESCAPE_READINGS_ON.reset(token)


@contextlib.contextmanager
def readings_as_before_batch_20052() -> Iterator[None]:
    """Within it, a scrub here runs without :func:`_token_key_union` (BACKLOG #3038 step 5), so
    with none of its settle checks, without hiding a bare token (:func:`without_bare_tokens`,
    BACKLOG #6131), and with each backslash escape read as before (:func:`without_escape_readings`,
    BACKLOG #6297). Its output matched the code before batch 20052 on the corpora measured; that is
    not proven. The patterns are not all swapped back: :func:`_pre_escape` leaves the quoted token
    key forms in five of them, and the output matches only because :func:`_reads_token_key`, run
    on the text a scrub is given, sends every line those forms could read to the reading before
    them. A later pass that writes such a form, or a change to that probe, breaks the match.

    For the audit tee's field scrub and line choice (``store/audit_tee.py``), which compare
    readings of a field and withhold it whole where they disagree. The new readings make some of
    those readings agree, so without the switch the tee shipped scrubbed fields the code at
    ``fc6df4db774`` withheld whole, with words that code hid on every sink (Lander hold on PR
    3543). Inside it the tee chooses the line that code chose, measured on synthetic corpora, not
    proven; the handlers still run the new readings over that line, and ``store/audit_tee.py``
    says at least what the tee then leaves. ``tests/test_audit_tee_reads_as_before_batch_20052.py`` pins shapes it covers. An
    improvement to the tee's own choice is left to work of its own."""
    union = _TOKEN_KEY_UNION_ON.set(False)
    try:
        with without_bare_tokens(), without_escape_readings():
            yield
    finally:
        _TOKEN_KEY_UNION_ON.reset(union)


def _sub_pre_escape(
    inner: _Sub, pattern: re.Pattern[str], repl: _Repl, text: str, tail: str | int | None
) -> str:
    return inner(_pre_escape(pattern), repl, text, tail)


#: False while :func:`token_key_decided_once` reads its readings again without
#: :func:`_token_key_union`, and inside :func:`readings_as_before_batch_20052`; :func:`_one_reading`
#: reads it.
_TOKEN_KEY_UNION_ON: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "messagefoundry_token_key_union_on", default=True
)
#: Where :func:`_one_reading` records that :func:`_token_key_union` fell back, inside
#: :func:`token_key_decided_once`; None outside it.
_TOKEN_KEY_FELL_BACK: contextvars.ContextVar[list[bool] | None] = contextvars.ContextVar(
    "messagefoundry_token_key_fell_back", default=None
)


def token_key_decided_once[T](readings: Callable[[], T]) -> T:
    """``readings()``, the readings a caller compares, with :func:`_token_key_union` taken by all
    of them or by none (BACKLOG #3038 step 5).

    The union falls back to the reading before it line by line, and the masked tails' control
    (:func:`_mask_only`) compares two readings. Where one reading took the union and the other fell
    back, it compared a union reading with the code before, which differ by more than an "x", so it
    kept the reading without the tails, and that printed what the code before hid with the tailed
    one: ``MEFOR_DB=b'v w' secret\\"=u`` printed ``w`` (code review, round three of this change).
    So ``readings`` runs once with each fallback recorded, and where any reading fell back it runs
    again with the union off for every one, so the comparison reads the code before against
    itself, as it did before this step. A call nested inside, :func:`scrub_credentials`'s own
    pair included, passes its fallback out to the caller's, so the outer comparison is decided
    once too.

    For a caller that compares readings itself, at least :func:`_scrub_credentials`,
    :func:`mask_private_key_blocks_then`, ``logging_setup._scrub_credential_query`` and
    ``support/redact.py``'s ``redact_log_line``. A comparer that does not run its readings through
    it can read the two fallbacks apart, and nothing finds one that was left out.
    The fallback reads nothing :func:`without_bare_tokens` sets, so the decision is the same inside
    that switch and outside it, and both runs read the switch as the caller set it."""
    fell_back: list[bool] = []
    outer = _TOKEN_KEY_FELL_BACK.get()
    token = _TOKEN_KEY_FELL_BACK.set(fell_back)
    try:
        out = readings()
    finally:
        _TOKEN_KEY_FELL_BACK.reset(token)
    if not fell_back:
        return out
    if outer is not None:
        # The outer call runs every reading again with the union off, this one's among them.
        outer.append(True)
        return out
    union = _TOKEN_KEY_UNION_ON.set(False)
    try:
        return readings()
    finally:
        _TOKEN_KEY_UNION_ON.reset(union)


def _run(
    text: str,
    placeholder: str,
    folded: str | None,
    sub: _Sub | None = None,
    *,
    wide: bool = True,
    new_dsn_readings: bool = True,
) -> str:
    """The pass itself. Straight-line rather than a table, so a test monkeypatching one pattern on this
    module reaches the object this function reads -- a table would hold the pre-patch pattern by
    value and the mutation fixture would silently mutate nothing.

    ``sub`` applies each pattern: ``pattern.sub`` when it is None, and :func:`_union`'s tracing or
    pre-camelCase reading otherwise. Its last argument names the group a replacement writes back
    masked at its end, which only the tracing reads.

    ``wide`` False leaves out the widened DSN pass (BACKLOG #5386). :func:`_union` passes it only
    on the probe its shortcut is decided on, and says why there. Every other run the union makes
    today takes the widened pass wherever ``_DSN_HINT`` admits the line: at least the shipped
    reading alone, where the probe matched nothing and the shortcut returns it; both traced
    readings, where the probe matched; and the reading before alone, on an untraceable line.
    :func:`scrub_credentials`'s own run, on a line it sends to no union, takes it too. So the pass
    also runs where the union returns its reading before whole: on a line where the shipped
    reading would hide a member key's ";", and on an untraceable one. The shipped one of the two
    traced readings takes it without the two readings batch 20010 added
    (:func:`_without_new_dsn_readings` says why).
    The widened pattern holds no camelCase fragment, so :func:`_pre_camel` leaves it as it is,
    the tail after a user's placeholder (:data:`_DSN_TAIL`) included, and the reading before
    applies the whole pattern, the two readings batch 20010 added among it, where
    ``new_dsn_readings`` is True, and the pattern less those two where it is False; the traced
    shipped reading applies it less those two either way, as above. So a line the union returns its reading before for, whole, on either branch
    above, still takes the tail. Its run does not cross a camelCase label only the shipped
    reading reads, because every segment of the widened match stops at a label word
    (``_DSN_RUN_STOP``): on ``redis://:pw@h?accessToken=Tail@Sec`` and
    ``redis://:pw@h;userPassword=Tail@Sec`` the reading before, widened or not, differs only in
    ``pw``, which the pass hides.

    ``new_dsn_readings`` False applies the widened pass less the two readings batch 20010 added
    (:func:`_without_new_dsn_readings`), for
    :func:`scrub_credentials_without_tails`, which says why. Inside
    :func:`dsn_readings_as_before_batch_20010` every run reads as with it False."""
    new_dsn_readings = new_dsn_readings and _BATCH_20010_DSN_READINGS.get()
    apply: _Sub = _plain_sub if sub is None else sub
    if not _ESCAPE_READINGS_ON.get():
        apply = functools.partial(_sub_pre_escape, apply)
    # FIRST, so no label pass reads a key body (BACKLOG #5550; see the pattern).
    if _admits(folded, _KEY_BLOCK_HINT):
        text = apply(_PRIVATE_KEY_BLOCK, _keep_key_marker, text, _BRACED)
    if _admits(folded, _ENV_HINT):
        text = apply(_MEFOR_SECRET, lambda m: _keep_label(m, placeholder), text, _BRACED)
    if _admits(folded, _TOKEN_HINT):
        text = apply(_BEARER, lambda m: _keep_label(m, placeholder), text, _BRACED)
    if _admits(folded, _SCHEME_HINT):
        text = apply(
            _AUTH_SCHEME,
            lambda m: f"{m.group(1)} {placeholder}{_braced_tail(m)}",
            text,
            _BRACED,
        )
    if _admits(folded, _CREDENTIAL_HINT):
        text = apply(_CREDENTIAL_KV, lambda m: _keep_label(m, placeholder), text, _BRACED)
    if _admits(folded, _KEY_MATERIAL_HINT):
        text = apply(_KEY_MATERIAL, lambda m: _keep_label(m, placeholder), text, _BRACED)
    if _admits(folded, _DSN_HINT):

        def dsn_repl(m: re.Match[str]) -> str:
            return _dsn_password_repl(m, placeholder)

        text = apply(_DSN_PASSWORD, dsn_repl, text, None)
        if wide:
            widened = _WIDE_DSN_PASSWORD
            if not new_dsn_readings:
                widened = _without_new_dsn_readings(widened)
            text = apply(widened, dsn_repl, text, None)
    # LAST, over what every pass above left, masking words only (BACKLOG #5030; see the pattern).
    if ";" in text and (_admits(folded, _CREDENTIAL_HINT) or _admits(folded, _MEMBER_EXTRA_HINT)):
        text = apply(_CONNECTION_STRING_MEMBER, _mask_member, text, 2)
        text = apply(_CONNECTION_STRING_FIRST_MEMBER, _mask_member, text, 2)
    return text


def _hide_bare_tokens(
    out: str,
    placeholder: str,
    folded: str | None,
    *,
    tails: bool,
    new_dsn_readings: bool = True,
) -> str:
    """``out``, the reading the comparisons chose, with each bare self-identifying token replaced
    by ``placeholder`` (BACKLOG #6131), unless the reading before, settled over that, prints a word
    it hides when settled over ``out`` (:func:`_settled_before`); then ``out``. A token takes a
    label glued on with no separator, as in ``hvs.<token>pass = {v}w``, and a later handler then
    had no label to hide ``w`` by (code review of this change); :data:`_BARE_TOKEN` says which
    glued labels a token stops before. The replacement is :func:`_bare_token_repl`'s.

    NOT A PASS OF :func:`_run`, ON PURPOSE. Each reading :func:`_run` makes is compared with
    another, by the masked tails' control (:func:`_mask_only`) and by the unions' probes, and the
    token is one value two readings can hide in two ways: a tail writes it as "x", this pass writes
    the placeholder. Inside every reading, it flipped those comparisons to the reading without the
    tails, which printed the other tails' values, and turned off :func:`_union`'s item-4 guard. So
    it runs once, over the reading the comparisons chose; a caller that compares readings itself
    reads them inside :func:`without_bare_tokens` and runs it over the one it keeps."""
    if not _admits(folded, _BARE_TOKEN_HINT):
        return out
    hidden = _BARE_TOKEN.sub(_bare_token_repl(placeholder), out)
    if hidden == out:
        return out
    # Compared settled against settled, the reading with the tokens hidden against the one without:
    # only what the pass itself changes on a later handler counts. Against the settled reading of
    # ``text`` it fell back wherever the reading before is not idempotent, and the token printed
    # (code review, round two of this change).
    read, sub = (None, None) if tails else (_without_tails, _without_tails_sub)
    with_pass = _words(
        _settled_before(hidden, placeholder, read, sub, new_dsn_readings=new_dsn_readings),
        placeholder,
    )
    without = _words(
        _settled_before(out, placeholder, read, sub, new_dsn_readings=new_dsn_readings),
        placeholder,
    )
    # A token cut at a capital leaves the label word it stopped before standing alone, where the
    # reading without the pass printed it as the end of one longer word, ``<token>Secret``: that
    # is no word the pass newly printed (code review, round five of this change).
    newly = [w for w in with_pass - without if not any(o != w and o.endswith(w) for o in without)]
    return out if newly else hidden


# --- THE CAMELCASE READING, APPLIED AS A UNION (BACKLOG #5545) ------------------------------------
#
# :data:`_CAMEL_LABEL_START`, the split :data:`_RUN_UNIT` and :data:`_COMPOUND_KEY_WORDS` read labels
# the patterns before them did not, and :func:`_narrowed_value` gives those labels their own value
# class. Applied alone they were a trade: the passes run one after another over rewritten text, so a
# newly read value could take a later label that hid something, and that something printed (the
# comment on :data:`_CAMEL_START` gives the measurement). So on a line where they can read anything,
# :func:`scrub_credentials` runs :func:`_run` twice, once with the shipped patterns (the widened
# DSN pass less two readings, :func:`_without_new_dsn_readings`) and once with
# :func:`_pre_camel` of each, which is the pattern without them and without the masked tails, with
# the key-block pass as a pattern that never matches, and keeps a character of the
# first output only where the second kept it too. Before those two runs :func:`_union` probes the
# second reading with a search per pattern, stopping at the first match (BACKLOG #5386); a line
# where none matches takes the shipped run alone. So a union line costs that probe and two runs, or
# the probe and one.
#
# A LINE WHERE THEY CANNOT READ ANYTHING TAKES ONE RUN, and that is what keeps this affordable. Each
# needs one of two things in the line. A camelCase label and a split unit's stop both need
# :data:`_CAMEL_START`'s position: the split falls only at a capital after a lower-case letter or a
# digit, and a stop there needs a label word that ends the word, which :data:`_LABEL_HEAD` and
# :data:`_RUN_ON_LABEL` start with; their other branches start at a ``\b``, which a split never is.
# The narrowed class and the same-line test only follow one of those starts. A compound key word
# needs that word. :func:`_reads_camel` looks for both, and
# ``tests/test_secretscrub_camelcase_label.py`` holds the two runs equal on every line it refuses.
# A later pass must not meet a start the first did not, so the probe also admits every line when
# the caller's placeholder ends in a letter or a digit, which could put one before a capital. The
# shipped placeholders end in ">" and "]", a braced tail is masked to lower case up to its closer,
# and the member mask, which may write a capital, runs last.
#
# WHAT THE TRACE KNOWS is where each output character came from. Every replacement here is the
# match's group 1, copied from the line, then fixed text, then optionally the group the pass names
# written back masked one character for one: the braced tail, or a member's value. A replacement of
# any other shape raises :class:`_Untraceable`, and the line takes the pre-camelCase reading alone,
# which is what ``origin/main`` printed before BACKLOG #5545, plus the widened DSN pass (:func:`_run`).
# ONE EXCEPTION, which the trace cannot see: :func:`_dsn_password_repl` writes back, as "fixed"
# text, a password's leading "@" signs (BACKLOG #5386). They are only "@" signs, and the trace reads
# them as text a replacement wrote. The ":" and "@" signs it writes are fixed text too, which the
# union keeps from the shipped reading, so that reading runs the widened pass without the two
# readings batch 20010 added (:func:`_without_new_dsn_readings` says why). The DSN readings
# ``origin/main`` had still write those signs there, and they still print between placeholders
# inside a camelCase value; :func:`_without_new_dsn_readings` states that residual.

#: The group :func:`_keep_label` and ``_AUTH_SCHEME``'s replacement write back masked at their end.
_BRACED = "braced_tail"

#: The member pass as it read before BACKLOG #5030 added item 4: a key right after a ";" that ENDS
#: in a word. :func:`_union` decides its shortcut on the reading with this pass in place of the two
#: above (:func:`_narrow_probe_sub`), and reads its key in the member-key fallback
#: (:data:`_MEMBER_KEY`). Read with the item 4 shapes there, a line that took the shortcut before
#: reached the fallback, which returned the reading before whole, and a camelCase value printed:
#: ``accessToken=Abc9;w=1,userPwd='Sec_77;PWD='`` printed ``Sec_77`` (found by code review).
#: Its head is spelled literally, so the regex scanner resolves both patterns built on it.
_NARROW_KEY_HEAD = (
    r";[A-Za-z0-9_]++(?:(?<=password)|(?<=passwd)|(?<=passphrase)|(?<=pass)|(?<=pwd)"
    r"|(?<=secret)|(?<=credential)|(?<=token))"
)
_NARROW_MEMBER = re.compile(r"(?i)(" + _NARROW_KEY_HEAD + r")=" + _MEMBER_VALUE)
#: A connection-string member's key, ``;<key>=``, as :data:`_NARROW_MEMBER` opens it, for
#: :func:`_union`; ``tests/test_connection_string_member_scrub.py`` holds the head's words to
#: :data:`_CREDENTIAL_WORDS` and :data:`_MEMBER_EXTRA_WORDS`.
_MEMBER_KEY = re.compile(r"(?i)" + _NARROW_KEY_HEAD + r"=")

#: What the reading before did with a character of the line, in :func:`_union`.
_HIDDEN = b"\x00"
_PRINTED = b"\x01"
_MASKED = b"\x02"

type _Repl = Callable[[re.Match[str]], str]
type _Sub = Callable[[re.Pattern[str], _Repl, str, str | int | None], str]

#: The escape readings BACKLOG #6297 added, each with what the patterns held before, swapped back
#: by :func:`_pre_token_key` and :func:`_pre_camel`, so they read only under
#: :func:`_token_key_union`. The value alternates come first, since the label quote sits in no
#: other fragment.
_ESCAPE_FRAGMENTS = (
    (r"(?:" + _ESCAPED_QUOTED_VALUE + r"|", r"(?:"),
    (_GUARDED_QUOTED_VALUE, _GUARDED_QUOTED_VALUE_BEFORE),
    (_DQ_FAST, _DQ_FAST_BEFORE),
    (_LABEL_QUOTE, _LABEL_QUOTE_BEFORE),
)
#: :data:`_QUOTED_KEY_SEPARATOR` without its escaped quote, which BACKLOG #6297 added there.
_QUOTED_KEY_SEPARATOR_UNESCAPED = r"(?:['\"]\s*[:=]|\s*[:=])"
#: What :func:`_pre_escape` swaps back: the escape readings, and the escaped quote a token key
#: before "=" takes.
_ESCAPE_ONLY_FRAGMENTS = (
    *_ESCAPE_FRAGMENTS,
    (_QUOTED_KEY_SEPARATOR, _QUOTED_KEY_SEPARATOR_UNESCAPED),
)
#: Every reading :func:`_token_key_union` puts under the union: BACKLOG #3038 step 5's token key
#: before "=" and BACKLOG #6297's escapes, each with what the patterns held before. The unescaped
#: separator is there for a pattern :func:`_pre_escape` already read.
_LATE_FRAGMENTS = (
    (_QUOTED_KEY_HEAD, _QUOTED_KEY_HEAD_BEFORE),
    (_QUOTED_KEY_SEPARATOR, _QUOTED_KEY_SEPARATOR_BEFORE),
    (_QUOTED_KEY_SEPARATOR_UNESCAPED, _QUOTED_KEY_SEPARATOR_BEFORE),
    *_ESCAPE_FRAGMENTS,
)

#: The camelCase reading, as fragments of a shipped pattern's source, each with what the pattern
#: before BACKLOG #5545 held in its place. Replaced in this order; no fragment sits inside a later one,
#: which ``tests/test_secretscrub_camelcase_label.py`` checks.
_CAMEL_FRAGMENTS = (
    ("(" + _LABEL_OR_CAMEL_START, _LABEL_START + "("),
    *_CAMEL_VALUE_CLASSES,
    *_CAMEL_KEY_VALUE_CLASSES,
    (
        _alternation(_CREDENTIAL_WORDS + _KEY_LABEL_WORDS),
        _alternation(_CREDENTIAL_WORDS + _KEY_MATERIAL_WORDS),
    ),
    (_KEY_LABEL_ALTERNATION, _alternation(_KEY_MATERIAL_WORDS)),
    (_RUN_UNIT, "[A-Za-z0-9]++"),
    (
        "[" + _KEYWORD_INITIALS + "]",
        "["
        + "".join(sorted({w[0] for w in _CREDENTIAL_WORDS + _KEY_MATERIAL_WORDS + _TOKEN_WORDS}))
        + "]",
    ),
    # Not camelCase fragments: :data:`_LATE_FRAGMENTS`, which read under :func:`_token_key_union`,
    # so the camelCase reading before swaps them back too.
    *_LATE_FRAGMENTS,
)

#: The tail fragments each shipped pattern holds, by its id, for :func:`_pre_camel`'s check.
_SHIPPED_TAILS: dict[int, tuple[str, ...]] = {
    id(_BEARER): (_BEARER_TAILS, _BYTES_PROBE, _MARKED_SCHEME_WORDS),
    id(_MEFOR_SECRET): (_MEFOR_TAILS, _BYTES_PROBE),
    id(_CREDENTIAL_KV): (_KV_TAILS, _BYTES_PROBE),
    id(_KEY_MATERIAL): (_KV_TAILS, _BYTES_PROBE),
}

#: :func:`_pre_camel`'s compiled readings, by the id of the pattern each was derived from, beside
#: that pattern, so a recycled id is told apart. Keyed by id because hashing a compiled pattern
#: hashes its whole program on every call.
_PRE_CAMEL: dict[int, tuple[re.Pattern[str], re.Pattern[str]]] = {}


def _pre_camel(pattern: re.Pattern[str]) -> re.Pattern[str]:
    """``pattern`` without the camelCase reading: each of :data:`_CAMEL_FRAGMENTS` swapped back,
    and the masked tails stripped, with the key-block pass as a pattern that never matches (the
    comment in the body says why). Derived from the live pattern, not held beside it, so a test that patches a pattern patches both
    readings, and a pattern change cannot leave this one behind. Compiled once per pattern."""
    found = _PRE_CAMEL.get(id(pattern))
    if found is not None and found[0] is pattern:
        return found[1]
    source = pattern.pattern
    for fragment, before in _CAMEL_FRAGMENTS:
        source = source.replace(fragment, before)
    # The widened DSN pass's tail after a user's placeholder (:data:`_DSN_TAIL`) is not a camelCase
    # fragment, so it stays in. Left out, a line the union returns this reading for whole (a
    # member key's ";", an untraceable replacement) printed the tail, and on
    # ``dbPassword=postgres://svc:Kv9x@Zq7;w@db`` the union printed the ``;w`` of the password
    # (BACKLOG #5386, code review). Kept, that line reads ``dbPassword=<placeholder>db``, and a
    # second redaction's label pass hides the host too: it hides more, never prints a secret.
    # The masked tails (BACKLOG #5546, #5547, #5548) and the key-block pass (#5550) are left out,
    # since the reading before does not run them, so that reading stays the code before them; the
    # control on the tails is :func:`_scrub_credentials`' comparison, not the union. A shipped
    # pattern that should hold a tail and does not raises,
    # as :func:`_narrowed_value` does, so a strip cannot silently change nothing.
    # One expression, not a bare ``source = "..."`` in an ``if``: the ReDoS scanner in
    # ``tests/test_security_static.py`` reads a name bound to one literal anywhere in the file as
    # that literal, so the bare form made it read both ``re.compile(source, ...)`` calls here as
    # compiling the never-matching pattern, and hid the blind spot it pins.
    source = r"(?!x)x" if pattern is _PRIVATE_KEY_BLOCK else source
    for fragment in _SHIPPED_TAILS.get(id(pattern), ()):
        if fragment not in source:
            raise ValueError(f"no {fragment[:40]} to strip")
    source = _strip_tails(source)
    if len(_PRE_CAMEL) >= 64:  # only patched test patterns get here
        _PRE_CAMEL.clear()
    compiled = re.compile(source, pattern.flags)
    _PRE_CAMEL[id(pattern)] = (pattern, compiled)
    return compiled


def _plain_sub(pattern: re.Pattern[str], repl: _Repl, text: str, _tail: str | int | None) -> str:
    return pattern.sub(repl, text)


def _same(pattern: re.Pattern[str]) -> re.Pattern[str]:
    return pattern


#: :func:`_without_tails`' compiled readings, keyed as :data:`_PRE_CAMEL` is.
_WITHOUT_TAILS: dict[int, tuple[re.Pattern[str], re.Pattern[str]]] = {}


def _without_tails(pattern: re.Pattern[str]) -> re.Pattern[str]:
    """``pattern`` without the masked tails, and the key-block pass as a pattern that never
    matches: the reading the code before BACKLOG #5546 to #5550 ran. Compiled once per pattern."""
    found = _WITHOUT_TAILS.get(id(pattern))
    if found is not None and found[0] is pattern:
        return found[1]
    for fragment in _SHIPPED_TAILS.get(id(pattern), ()):
        if fragment not in pattern.pattern:
            raise ValueError(f"no {fragment[:40]} to strip")
    source = r"(?!x)x" if pattern is _PRIVATE_KEY_BLOCK else _strip_tails(pattern.pattern)
    if len(_WITHOUT_TAILS) >= 64:  # only patched test patterns get here
        _WITHOUT_TAILS.clear()
    compiled = re.compile(source, pattern.flags)
    _WITHOUT_TAILS[id(pattern)] = (pattern, compiled)
    return compiled


def _without_tails_sub(
    pattern: re.Pattern[str], repl: _Repl, text: str, _tail: str | int | None
) -> str:
    return _without_tails(pattern).sub(repl, text)


#: The groups the two readings batch 20010 added open with in :data:`_WIDE_DSN_PASSWORD`'s source
#: (BACKLOG #5386), each with a form that cannot match, for :func:`_without_new_dsn_readings`.
_NEW_DSN_READINGS = (
    ("(?P<more_at>@)", "(?P<more_at>(?!)@)"),
    ("(?P<host_lead>@++)", "(?P<host_lead>(?!)@++)"),
)
#: :func:`_without_new_dsn_readings`' compiled readings, keyed as :data:`_PRE_CAMEL` is.
_WITHOUT_NEW_DSN_READINGS: dict[int, tuple[re.Pattern[str], re.Pattern[str]]] = {}


def _without_new_dsn_readings(pattern: re.Pattern[str]) -> re.Pattern[str]:
    """``pattern`` with the two readings batch 20010 added to :data:`_WIDE_DSN_PASSWORD`, a user
    holding a second "@" (group ``more_at``) and the "@" signs after ``user@host:`` (group
    ``host_lead``), unable to match; a pattern holding neither group, as it is. :func:`_union`'s
    shipped reading reads the line with this. Derived from the live pattern, as :func:`_pre_camel`
    is, so a test that patches the pattern patches this reading too. Compiled once per pattern.

    Why (BACKLOG #5386, code review): those readings matched inside a camelCase value, and the
    ":" and "@" signs :func:`_dsn_password_repl` writes are fixed text, which the union keeps from
    the shipped reading. On ``x accessToken=(Bearer Tk9~redis://ops@srv:@Kv9@db`` the reading
    before hid the whole value, and the union printed ``:@`` and ``@`` between its placeholders,
    where ``origin/main``, whose readings matched nothing there, printed one placeholder. Their
    shapes are still read by the reading before, so the union still hides what that reading hid.
    The readings ``origin/main`` had are left in, and their signs still print there, as on
    ``origin/main``, at least through :func:`scrub_credentials`, the write-time chain and one log
    handler: ``x accessToken=(Bearer Tk9~redis://ops@srv:Kv9@db`` prints
    ``x accessToken=<redacted>:<redacted>@<redacted>``."""
    found = _WITHOUT_NEW_DSN_READINGS.get(id(pattern))
    if found is not None and found[0] is pattern:
        return found[1]
    source = pattern.pattern
    for fragment, never in _NEW_DSN_READINGS:
        source = source.replace(fragment, never)
    compiled = pattern if source == pattern.pattern else re.compile(source, pattern.flags)
    if len(_WITHOUT_NEW_DSN_READINGS) >= 64:  # only patched test patterns get here
        _WITHOUT_NEW_DSN_READINGS.clear()
    _WITHOUT_NEW_DSN_READINGS[id(pattern)] = (pattern, compiled)
    return compiled


def _pre_camel_sub(
    pattern: re.Pattern[str], repl: _Repl, text: str, _tail: str | int | None
) -> str:
    return _pre_camel(pattern).sub(repl, text)


class _Changed(Exception):
    """A pattern of :func:`_union`'s shortcut probe matched, so the reading before changes the line."""


def _probe_sub(pattern: re.Pattern[str], _repl: _Repl, text: str, _tail: str | int | None) -> str:
    if _pre_camel(pattern).search(text) is not None:
        raise _Changed
    return text


def _narrow_probe_sub(
    pattern: re.Pattern[str], repl: _Repl, text: str, tail: str | int | None
) -> str:
    """:func:`_probe_sub` with the member pass as it read before BACKLOG #5030 added item 4: the
    first-member pattern skipped, and :data:`_NARROW_MEMBER` probed for the member pattern. The
    comment on :data:`_NARROW_MEMBER` says why the shortcut is decided on that reading."""
    if pattern is _CONNECTION_STRING_FIRST_MEMBER:
        return text
    if pattern is _CONNECTION_STRING_MEMBER:
        pattern = _NARROW_MEMBER
    return _probe_sub(pattern, repl, text, tail)


class _Untraceable(Exception):
    """A replacement whose shape :class:`_Trace` does not read."""


class _Trace:
    """Where each character of the text :func:`_run` is rewriting came from in the line it started
    with: ``runs`` holds ``(start, end, origin, masked)`` for each span carried over from the line,
    in order. ``masked`` marks a span a replacement wrote back masked, character for character, so
    it is not the line's own text. A character no run covers was written by a replacement. ``read``
    maps each pattern :func:`_run` applies to the one this trace runs."""

    def __init__(self, length: int, read: Callable[[re.Pattern[str]], re.Pattern[str]]) -> None:
        self.runs: list[tuple[int, int, int, bool]] = [(0, length, 0, False)] if length else []
        self.read = read

    def sub(self, pattern: re.Pattern[str], repl: _Repl, text: str, tail: str | int | None) -> str:
        pattern = self.read(pattern)
        tails = tail == _BRACED
        out: list[str] = []
        runs: list[tuple[int, int, int, bool]] = []
        cursor = pos = length = 0
        for m in pattern.finditer(text):
            start, end = m.span()
            replacement = repl(m)
            head_end = m.end(1)
            if m.start(1) != start or not replacement.startswith(m.group(1)):
                raise _Untraceable(pattern.pattern[:40])
            if tails:
                tail_start, tail_end = _tail_span(m)
            else:
                tail_start, tail_end = m.span(tail) if tail is not None else (0, 0)
            if tail_start < 0:  # the group took no part
                tail_start = tail_end = 0
            if len(replacement) < head_end - start + tail_end - tail_start:
                raise _Untraceable(pattern.pattern[:40])
            cursor = self._copy(pos, head_end, length, runs, cursor, False)
            length += start - pos
            if tail_end > tail_start:
                at = length + len(replacement) - (tail_end - tail_start)
                cursor = self._copy(tail_start, tail_end, at, runs, cursor, True)
            out.append(text[pos:start])
            out.append(replacement)
            length += len(replacement)
            pos = end
        if not out:
            return text  # most passes match nothing, and the runs still describe ``text``
        self._copy(pos, len(text), length, runs, cursor, False)
        out.append(text[pos:])
        self.runs = runs
        return "".join(out)

    def _copy(
        self,
        start: int,
        end: int,
        at: int,
        runs: list[tuple[int, int, int, bool]],
        cursor: int,
        masked: bool,
    ) -> int:
        """Record in ``runs`` that ``text[start:end]`` of the current text lands at ``at`` in the next
        one, masked if ``masked`` or if it already was, reading :attr:`runs` from index ``cursor``,
        and return where the next call may start. Calls come in increasing ``start`` order within one
        pass, so the cursor only moves forward."""
        previous = self.runs
        while cursor < len(previous) and previous[cursor][1] <= start:
            cursor += 1
        i = cursor
        while i < len(previous) and previous[i][0] < end:
            run_start, run_end, origin, was_masked = previous[i]
            lo, hi = max(run_start, start), min(run_end, end)
            runs.append(
                (at + lo - start, at + hi - start, origin + lo - run_start, masked or was_masked)
            )
            i += 1
        return cursor


#: What a line must hold for a masked tail or the key-block pass to fire, folded: each tail's
#: lookbehind or marker, and the BEGIN marker's tail.
_TAIL_TRIGGERS = (*_KEY_BLOCK_HINT, "'basic", '"basic', "'bearer", '"bearer')
#: Where :data:`_DIGEST_TAIL` can fire: ``digest`` as a scheme word after a label's ":" or "=",
#: not the word anywhere, which a hash mismatch message holds.
_DIGEST_TRIGGER = re.compile(r"[:=]\s*+digest\s")
#: Where :data:`_BYTES_PROBE` can fire: a ``b`` and a quote at a value's start, which follows a
#: ":", an "=" or white space. Searched for rather than a bare ``b'`` substring, which ``'job'``
#: and ``"db":`` hold too.
_BYTES_TRIGGER = re.compile(r"[:=\s]b['\"]")


#: A token word followed by a quote and an "=", the one shape :data:`_QUOTED_KEY_HEAD` and
#: :data:`_QUOTED_KEY_SEPARATOR` read that the forms before them did not (BACKLOG #3038 step 5), for
#: :func:`_reads_token_key`. Folded as the label patterns are, so a fold character in the word is found.
_QUOTED_TOKEN_KEY_PROBE = re.compile(
    r"(?:" + _alternation(_TOKEN_WORDS) + r")['\"]\s*+=", re.IGNORECASE
)
#: A backslash before a quote, a space, "{", ":" or "=", the only place BACKLOG #6297's escape
#: readings in :data:`_ESCAPE_FRAGMENTS` read differently from the forms before them. Each takes a
#: backslash and the character after it as one unit where the form before took the backslash as an
#: ordinary character, so the two part only where that next character is one the walk treats apart,
#: and an escaped quote, value or label quote needs a backslash before a quote.
_ESCAPE_PROBE = re.compile(r"\\[\s'\"{:=]")


def could_read_an_escape(text: str) -> bool:
    """Whether BACKLOG #6297's escape readings could change anything on ``text``, so a caller that
    compares a reading with and without them (``support/redact.py``) must read both."""
    return "\\" in text and _ESCAPE_PROBE.search(text) is not None


def _reads_token_key(text: str) -> bool:
    """Whether a reading of :data:`_LATE_FRAGMENTS` could change anything on ``text``: a token
    word's quote before "=" (BACKLOG #3038 step 5), which :data:`_QUOTED_TOKEN_KEY_PROBE` reads, or
    a backslash escape (BACKLOG #6297), which :data:`_ESCAPE_PROBE` reads and which needs a quote
    too."""
    if "'" not in text and '"' not in text:
        return False
    if could_read_an_escape(text):
        return True
    return _QUOTED_TOKEN_KEY_PROBE.search(text) is not None


def _reads_camel(text: str, folded: str | None, placeholder: str) -> bool:
    """Whether the camelCase reading could change anything on ``text``: the comment above says why
    these tests are enough."""
    if placeholder[-1:].isalnum() or _CAMEL_PROBE.search(text) is not None:
        return True
    # Every compound key word ends in "key", so one substring test rejects most lines.
    return folded is None or ("key" in folded and _admits(folded, _COMPOUND_HINT))


def could_take_a_tail(text: str) -> bool:
    """Whether a masked tail or the key-block pass could fire on ``text`` (BACKLOG #5546 to
    #5550), so a caller must compare the readings with and without them."""
    return _could_take_a_tail(_gate_fold(text))


def _could_take_a_tail(folded: str | None) -> bool:
    if folded is None or any(trigger in folded for trigger in _TAIL_TRIGGERS):
        return True
    if "digest" in folded and _DIGEST_TRIGGER.search(folded) is not None:
        return True
    return _BYTES_TRIGGER.search(folded) is not None


def _union(
    text: str,
    placeholder: str,
    folded: str | None,
    read: Callable[[re.Pattern[str]], re.Pattern[str]] | None = None,
    sub: _Sub | None = None,
    *,
    new_dsn_readings: bool = True,
) -> str:
    """``text`` scrubbed with the shipped patterns, keeping a character of the line only where
    :func:`_pre_camel` of them printed it too: where that reading masked it, its mask, and where it
    hid it, one ``placeholder`` for the run. That reading's own output instead where the shipped one
    would hide a ";" it printed. ``read`` and ``sub`` give the shipped reading, the patterns as
    they are by default; :func:`_scrub_credentials` passes the reading without the tails. The
    traced shipped reading also leaves out the two readings batch 20010 added to the widened DSN
    pass (:func:`_without_new_dsn_readings`); the shortcut, which applies ``sub``, leaves them out
    only when ``new_dsn_readings`` is False. ``new_dsn_readings`` reaches every :func:`_run`
    here, the probes and the reading before included, and with it False no run here applies those
    two readings."""
    before = _Trace(len(text), _pre_camel)
    shipped_read = _same if read is None else read
    # Without the two widened DSN readings batch 20010 added; the function says why.
    shipped = _Trace(len(text), lambda pattern: shipped_read(_without_new_dsn_readings(pattern)))
    try:
        # The shortcut is decided on the reading before WITHOUT the widened DSN pass, as it was
        # before BACKLOG #5386 widened that reading. Decided on the widened one, a line where that
        # pass is the only change, ``redis://:Pw@h failed, userPwd='Sec;PWD='``, left the shortcut,
        # reached the member-key branch below and kept the reading before whole, which reads no
        # camelCase label, so ``Sec`` printed where the shipped reading hid it. Unchanged, the
        # shipped reading, which runs the widened pass itself, is the whole answer. The question is
        # whether any pattern matches: until one does the text is unchanged, so a search per
        # pattern, stopping at the first that finds anything, answers it without rewriting.
        #
        # The probe is asked twice (BACKLOG #5030 added item 4). First with the member pass as it
        # read before item 4 (:func:`_narrow_probe_sub`): a line that changes there takes the union
        # below, member-key fallback and all, as it did. A line that changes only once the item 4
        # shapes are read took the shortcut before item 4, so its answer was the shipped reading
        # whole. It now takes the union without the fallback, which hides what the shipped reading
        # hid and what the reading before hid too, so an item 4 value the shipped camelCase reading
        # swallowed with its key (``cfg userPwd='; sslpassword='Zq7 Kv9``) is still masked. With
        # the fallback, such a line returned the reading before whole, which reads no camelCase
        # label: ``accessToken=Abc9;w=1,userPwd='Sec_77;PWD='`` printed ``Sec_77`` (both found by
        # code review).
        fallback = True
        try:
            _run(
                text,
                placeholder,
                folded,
                _narrow_probe_sub,
                wide=False,
                new_dsn_readings=new_dsn_readings,
            )
        except _Changed:
            pass
        else:
            try:
                _run(
                    text,
                    placeholder,
                    folded,
                    _probe_sub,
                    wide=False,
                    new_dsn_readings=new_dsn_readings,
                )
            except _Changed:
                fallback = False
            else:
                return _run(text, placeholder, folded, sub, new_dsn_readings=new_dsn_readings)
        old = _run(text, placeholder, folded, before.sub, new_dsn_readings=new_dsn_readings)
        new = _run(text, placeholder, folded, shipped.sub, new_dsn_readings=new_dsn_readings)
    except _Untraceable:
        return _run(text, placeholder, folded, _pre_camel_sub, new_dsn_readings=new_dsn_readings)
    # What the reading before did with each character of the line: printed it, masked it, or hid it.
    state, old_masks = _states(len(text), before, old)
    # A ";" opens a connection-string member, whose key a pass AFTER this module reads: the
    # support bundle's member mask runs over the joined line. Where the shipped reading hid a
    # member key's ";" the reading before printed, that pass would lose the key and print the
    # value it masked on origin/main (found by code review), so the line keeps the reading
    # before. Only a member key: any other ";" a value holds costs the line nothing. The key is
    # the one :data:`_NARROW_MEMBER` reads: read with the shapes BACKLOG #5030 added item 4
    # admits, a ";" inside a camelCase value (``userPwd='Abc9; PWD=Zz7'``) or a first member a
    # camelCase value took (``accessToken=Abc9,pwd=Zz7;Server=h``) returned the reading before
    # whole, which reads no camelCase label, so ``Abc9`` printed (found by code review). Those
    # shapes masked nothing before item 4, so the bundle reading their key on the shipped
    # reading or not prints nothing ``origin/main`` hid.
    if fallback and ";" in text and _hides_a_member_key(text, state, shipped, _MEMBER_KEY):
        return old
    return _kept(new, shipped, state, old_masks, placeholder)


def _states(length: int, trace: _Trace, out: str) -> tuple[bytearray, dict[int, str]]:
    """What the reading ``trace`` followed, whose output is ``out``, did with each character of a
    line ``length`` long: :data:`_PRINTED`, :data:`_MASKED` or :data:`_HIDDEN`, and each masked
    character's mask."""
    state = bytearray(length)  # _HIDDEN
    masks: dict[int, str] = {}
    for start, end, origin, masked in trace.runs:
        if masked:
            state[origin : origin + end - start] = _MASKED * (end - start)
            for k in range(end - start):
                masks[origin + k] = out[start + k]
        else:
            state[origin : origin + end - start] = _PRINTED * (end - start)
    return state, masks


def _hides_a_member_key(
    text: str, state: bytearray, shipped: _Trace, key: re.Pattern[str] | None
) -> bool:
    """Whether ``shipped`` hid a ";" that ``state`` printed and that opens what ``key`` reads, a
    connection-string member key for :func:`_union`'s member-key fallback. With ``key`` None, any
    ";". The caller passes the key, read when it runs, so a test that patches it reaches here."""
    carried = bytearray(len(text))
    for start, end, origin, _masked in shipped.runs:
        carried[origin : origin + end - start] = b"\x01" * (end - start)
    at = text.find(";")
    while at != -1:
        if (
            state[at] == _PRINTED[0]
            and not carried[at]
            and (key is None or key.match(text, at) is not None)
        ):
            return True
        at = text.find(";", at + 1)
    return False


def _kept(
    new: str,
    shipped: _Trace,
    state: bytearray,
    old_masks: dict[int, str],
    placeholder: str,
) -> str:
    """``new``, the output of the reading ``shipped`` followed, keeping a character of the line only
    where ``state`` printed it too: where ``state`` masked it, its mask from ``old_masks``, and where
    it hid it, one ``placeholder`` for the run."""
    out: list[str] = []
    pos = 0
    hiding = False
    for start, end, origin, _masked in shipped.runs:
        stop = origin + end - start
        if state.find(_HIDDEN, origin, stop) == -1 and state.find(_MASKED, origin, stop) == -1:
            continue
        if start > pos:
            out.append(new[pos:start])
            hiding = new[pos:start].endswith(placeholder)
        at = origin
        while at < stop:
            kind = state[at]
            # Where this stretch of one kind ends.
            ends = [
                found
                for other in (_PRINTED, _MASKED, _HIDDEN)
                if other[0] != kind and (found := state.find(other, at, stop)) != -1
            ]
            until = min(ends, default=stop)
            if kind == _PRINTED[0]:
                out.append(new[start + at - origin : start + until - origin])
                hiding = False
            elif kind == _MASKED[0]:
                # The reading before's own mask, so the line keeps the length and the character
                # classes later passes read, as origin/main wrote them.
                out.append("".join(old_masks[k] for k in range(at, until)))
                hiding = False
            elif not hiding:
                out.append(placeholder)
                hiding = True
            at = until
        pos = end
    if not out:
        return new
    out.append(new[pos:])
    return "".join(out)


# --- A TOKEN WORD'S QUOTE BEFORE "=", APPLIED AS A UNION (BACKLOG #3038 step 5) -------------------
#
# The reading :data:`_QUOTED_KEY_HEAD` and :data:`_QUOTED_KEY_SEPARATOR` add was a trade alone, as the
# camelCase reading was, and ``_BEARER`` gives the measurement. Its reading before is not one run of
# patterns but what :func:`_one_reading` printed without it, which on a camelCase line is itself
# :func:`_union` of two readings. So on a line it could change, :func:`_token_key_union` traces three
# readings: the shipped one, the one before it (``_BEARER``'s and :data:`_LABEL_HEAD`'s token forms
# swapped back by :func:`_pre_token_key`, camelCase reading and all) and :func:`_pre_camel`'s, and keeps
# a character only where all three printed it. Whatever :func:`_one_reading` printed without the new
# reading, :func:`_reading_before_token_key`, printed at most what those two readings before both
# printed: it is the first alone, or the second alone, or :func:`_union` of the two. Where it would
# return a reading whole rather than trace one, at an untraceable replacement or where the shipped
# reading would hide any ";" the readings before printed, the line takes
# :func:`_reading_before_token_key` instead, which is the code before this step, and so does every
# other reading a caller that runs them through :func:`token_key_decided_once` compares with it.
#
# THAT HOLDS FOR THIS FUNCTION'S OUTPUT, as the camelCase union's guarantee does, and for the same
# reason a pass that reads that output afterwards can differ. ``tests/test_secretscrub_quoted_token_key.py``
# measures the installed chain and the support bundle against the code before this step.

#: :func:`_pre_token_key`'s and :func:`_pre_escape`'s compiled readings, keyed as :data:`_PRE_CAMEL`
#: is.
_PRE_TOKEN_KEY: dict[int, tuple[re.Pattern[str], re.Pattern[str]]] = {}
_PRE_ESCAPE: dict[int, tuple[re.Pattern[str], re.Pattern[str]]] = {}


def _pre_token_key(pattern: re.Pattern[str]) -> re.Pattern[str]:
    """``pattern`` with each of :data:`_LATE_FRAGMENTS` swapped back to the form before it; a
    pattern holding none of them, as it is, so an identity check on a pattern still holds. Derived
    from the live pattern, as :func:`_pre_camel` is. Compiled once."""
    return _swapped_back(pattern, _LATE_FRAGMENTS, _PRE_TOKEN_KEY)


def _pre_escape(pattern: re.Pattern[str]) -> re.Pattern[str]:
    """``pattern`` with BACKLOG #6297's escape readings (:data:`_ESCAPE_FRAGMENTS`) swapped back,
    as :func:`_pre_token_key` swaps all of :data:`_LATE_FRAGMENTS`, for
    :func:`without_escape_readings`."""
    return _swapped_back(pattern, _ESCAPE_ONLY_FRAGMENTS, _PRE_ESCAPE)


def _swapped_back(
    pattern: re.Pattern[str],
    fragments: tuple[tuple[str, str], ...],
    cache: dict[int, tuple[re.Pattern[str], re.Pattern[str]]],
) -> re.Pattern[str]:
    found = cache.get(id(pattern))
    if found is not None and found[0] is pattern:
        return found[1]
    source = pattern.pattern
    for fragment, before in fragments:
        source = source.replace(fragment, before)
    compiled = pattern if source == pattern.pattern else re.compile(source, pattern.flags)
    if len(cache) >= 64:  # only patched test patterns get here
        cache.clear()
    cache[id(pattern)] = (pattern, compiled)
    return compiled


def _reading_before_token_key(
    text: str,
    placeholder: str,
    folded: str | None,
    read: Callable[[re.Pattern[str]], re.Pattern[str]] | None,
    sub: _Sub | None,
    *,
    new_dsn_readings: bool,
) -> str:
    """What :func:`_one_reading` printed before BACKLOG #3038 step 5: its code, with each pattern
    through :func:`_pre_token_key` first."""
    shipped_read = _same if read is None else read
    apply = _plain_sub if sub is None else sub

    def before_read(pattern: re.Pattern[str]) -> re.Pattern[str]:
        return shipped_read(_pre_token_key(pattern))

    def before_sub(pattern: re.Pattern[str], repl: _Repl, t: str, tail: str | int | None) -> str:
        return apply(_pre_token_key(pattern), repl, t, tail)

    if _reads_camel(text, folded, placeholder):
        return _union(
            text, placeholder, folded, before_read, before_sub, new_dsn_readings=new_dsn_readings
        )
    return _run(text, placeholder, folded, before_sub, new_dsn_readings=new_dsn_readings)


def _token_key_union(
    text: str,
    placeholder: str,
    folded: str | None,
    read: Callable[[re.Pattern[str]], re.Pattern[str]] | None,
    sub: _Sub | None,
    *,
    new_dsn_readings: bool,
) -> str | None:
    """``text`` scrubbed with the shipped patterns, keeping a character of the line only where the
    reading before BACKLOG #3038 step 5 and :func:`_pre_camel`'s both printed it too; the comment
    above says why that is enough. ``None`` where the line takes :func:`_reading_before_token_key`
    instead, which the caller reads: :func:`token_key_decided_once` says why the caller and not
    this function. ``read``, ``sub`` and ``new_dsn_readings`` as :func:`_union`."""
    shipped_read = _same if read is None else read
    before = _Trace(len(text), lambda pattern: shipped_read(_pre_token_key(pattern)))
    pre_camel = _Trace(len(text), _pre_camel)
    # Without the two widened DSN readings batch 20010 added, as in :func:`_union`, which says why.
    shipped = _Trace(len(text), lambda pattern: shipped_read(_without_new_dsn_readings(pattern)))
    try:
        old = _run(text, placeholder, folded, before.sub, new_dsn_readings=new_dsn_readings)
        older = _run(text, placeholder, folded, pre_camel.sub, new_dsn_readings=new_dsn_readings)
        new = _run(text, placeholder, folded, shipped.sub, new_dsn_readings=new_dsn_readings)
    except _Untraceable:
        return None
    state, masks = _states(len(text), before, old)
    older_state, older_masks = _states(len(text), pre_camel, older)
    for at, kind in enumerate(older_state):
        # A character either reading hid is hidden, and one either masked is masked with that mask.
        if kind == _HIDDEN[0] or (kind == _MASKED[0] and state[at] == _PRINTED[0]):
            state[at] = kind
            if kind == _MASKED[0]:
                masks[at] = older_masks[at]
    # ANY ";", not only :data:`_MEMBER_KEY`'s: the support bundle's member mask reads a key after its
    # own first layer rewrote the label, so ``; password: 'v w`` is a member there, and with its ";"
    # hidden here that mask printed ``w`` (measured on this step's differential).
    if ";" in text and _hides_a_member_key(text, state, shipped, None):
        return None
    kept = _kept(new, shipped, state, masks, placeholder)
    if kept != old and _prints_a_word_settling_hides(
        kept, text, placeholder, read, sub, new_dsn_readings=new_dsn_readings
    ):
        return None
    return kept


#: The most passes :func:`_settled_before` reads a line through: the most ``logging_setup``'s
#: settled reading takes, its ``_SHIPPED_READING_MAX_PASSES``, which covers the three handlers the
#: installed chain runs. That module imports this one, so the number is copied, not imported.
_SETTLE_PASSES = 12
#: Text longer than this settles in :data:`_LONG_SETTLE_PASSES` passes, not
#: :data:`_SETTLE_PASSES` (Lander hold on PR 3543, item 3). The settle checks run in the logging
#: filters, on text a peer can influence: a 64 KB line cost 1.41 s per handler against 0.038 s on
#: ``origin/main``. ``logging_setup``'s settled reading, the one reader that takes more passes than
#: the installed handlers, reads no field longer than its ``LOG_FIELD_READ_MAX``, this number, so
#: past it the passes that matter are the handlers'. Not proven for that reading's context: a field
#: under its bound whose context carries the line past this one settles in the fewer passes, a
#: residual. Every reading stays on at any length; only the settle is shorter. With every text
#: settled in the fewer passes, the ``tests/test_secretscrub_*`` and log-redaction differentials
#: printed nothing they guard (measured 2026-12-02); that is a corpus result, not a proof. The cost
#: is bounded per character, not removed: a 64 KB line still costs several times ``origin/main``.
_SETTLE_MAX_CHARS = 8192
#: The passes a longer text settles in: the most handlers ``logging_setup`` installs, its
#: ``SHIPPED_HANDLER_COUNT``, copied for the reason :data:`_SETTLE_PASSES` gives.
_LONG_SETTLE_PASSES = 3
#: A word, for :func:`_prints_a_word_settling_hides`: a run of ASCII letters and digits. ASCII
#: only, so a non-ASCII letter beside a token does not stand as a word of its own once the token
#: is hidden. A run of "x" is a mask, not a word, and "redacted" is a placeholder.
_WORD = re.compile(r"[A-Za-z0-9]++")
#: The escapes ``scrub_control_chars`` writes, read as the break they stand for, so an escaped
#: line break does not glue an "n" onto the next word on one side of a comparison only.
_ESCAPE_SEQUENCE = re.compile(r"\\(?:[nrt]|u[0-9A-Fa-f]{4})")


def _words(text: str, placeholder: str) -> Counter[str]:
    """The words ``text`` prints, counted, with control-character escapes, placeholders and mask
    runs left out."""
    text = _ESCAPE_SEQUENCE.sub(" ", text.replace(placeholder, " "))
    return Counter(
        word for word in _WORD.findall(text) if word.strip("xX") and word.lower() != "redacted"
    )


def _settled_before(
    text: str,
    placeholder: str,
    read: Callable[[re.Pattern[str]], re.Pattern[str]] | None,
    sub: _Sub | None,
    *,
    new_dsn_readings: bool,
) -> str:
    """``text`` read by :func:`_reading_before_token_key` again and again, over its own output,
    until it stops changing or :data:`_SETTLE_PASSES` passes have run, :data:`_LONG_SETTLE_PASSES`
    on text longer than :data:`_SETTLE_MAX_CHARS`. Each pass's output has its
    control characters escaped, as the installed chain's last filter writes them before the next
    handler reads the record: ``"v\\n"`` with a real line break is no quoted value, and with the
    escape it is one, which a later pass hides. Each pass after the first reads through the PHI pass
    first, as the chain's first filter does, since it too hid more on a later handler. Not the query
    filter, which lives above this module: a residual."""
    # Imported here: the PHI module is far larger than this one, and only this check needs it.
    from messagefoundry.redaction import redact_untrusted

    out = text
    passes = _SETTLE_PASSES if len(text) <= _SETTLE_MAX_CHARS else _LONG_SETTLE_PASSES
    for at in range(passes):
        read_in = out if at == 0 else redact_untrusted(out)
        again = scrub_control_chars(
            _reading_before_token_key(
                read_in,
                placeholder,
                _gate_fold(read_in),
                read,
                sub,
                new_dsn_readings=new_dsn_readings,
            )
        )
        if again == out:
            break
        out = again
    return out


def _prints_a_word_settling_hides(
    kept: str,
    text: str,
    placeholder: str,
    read: Callable[[re.Pattern[str]], re.Pattern[str]] | None,
    sub: _Sub | None,
    *,
    new_dsn_readings: bool,
) -> bool:
    """Whether ``kept`` prints a word, counted, that the reading before prints on no pass after
    enough passes over ``text``.

    THE UNION HOLDS FOR ONE PASS, AND A HANDLER RUNS THE CHAIN OVER THE RECORD ITS PREDECESSOR LEFT.
    The reading before is not idempotent: its second and third passes hide words its first printed,
    where one label's value runs into another. The readings here leave lines it would erode that
    way stable, so a third handler printed a word the third handler before this change hid (code
    review of this change: 14 to 24 value atoms per 40,000 label-dense lines, on the third handler,
    and more on ``logging_setup``'s settled reading). A pass only ever hides, so a word ``kept``
    prints that the settled reading before also prints is printed by that reading on every pass;
    where ``kept`` prints any other, the line takes the reading before, as it did before this
    change. Counted per word rather than placed, so a value spelled like a word printed elsewhere
    on the line is not caught: a residual.

    ``kept`` is counted through the PHI pass too, since the settled reading runs it between passes
    and the chain runs it before this module on every handler: a date or a name this module prints
    is not a word only the reading before hides. A caller with no PHI pass reads one pass, and the
    union already holds that pass to the reading before."""
    # Imported here: the PHI module is far larger than this one, and only this check needs it.
    from messagefoundry.redaction import redact_untrusted

    printed = _words(redact_untrusted(kept), placeholder)
    if not printed:
        return False
    settled = _words(
        _settled_before(text, placeholder, read, sub, new_dsn_readings=new_dsn_readings),
        placeholder,
    )
    return bool(printed - settled)
