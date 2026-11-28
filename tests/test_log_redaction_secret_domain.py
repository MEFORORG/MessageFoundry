# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Every secret family the shared log redactor applies a pattern for is covered by a fixture that
its own pattern must earn (BACKLOG #1183).

`messagefoundry.support.redact` is the ONLY secret backstop for two surfaces: the app-log tail inside
the support archive (`support/bundle.py`) and `GET /logs/tail` (`api/app.py`, whose docstring says it
is the same redactor). It is a small hand-written regex pass, and before this guard existed it had no
derived domain and no coverage assertion -- the narrow-domain shape that
`test_connection_factory_redaction_domain.py` documents failing four times over on the connection
settings surface.

Three failures this file is built to make impossible. The first two were measured at 4633a295; the
third was added at BACKLOG #1547 and has its own measurements below:

1. **A green that a DIFFERENT pattern bought.** The bearer assertion in `tests/test_support_bundle.py`
   passed while `_BEARER` redacted nothing at all: the pattern consumed the word ``Bearer`` as its own
   value match and emitted the token, and the line went green only because that test's chosen token was
   32 pure-alphanumeric characters and the unrelated long-base64 sweep mopped it up. A realistic token
   carrying a hyphen or an underscore broke the run, missed the sweep, and survived verbatim. So every
   fixture here uses a token with a hyphen and an underscore, and
   ``test_each_family_survives_when_its_own_patterns_are_disabled`` disables the family's declared
   patterns and REQUIRES the secret to leak -- which is the only assertion that can tell "this pattern
   works" apart from "something else happened to cover it".

2. **A domain narrower than the surface.** ``test_the_family_table_covers_every_applied_pattern``
   derives the applied set by AST from the body of ``redact_log_line`` itself, and fails if any applied
   pattern is neither claimed by a family nor named in ``NOT_A_SECRET_PATTERN``. Adding a pattern to the
   module without a fixture reds this file; so does applying one and never declaring what it is for.

3. **A COST domain narrower than the surface**, added at BACKLOG #1547 and the reason this file now
   reads two modules rather than one. A credential pattern can be correct and still be a denial of
   service: an unbounded repetition over a class holding "." or "-" is quadratic in line length, on
   log text an attacker can influence. The guard against that read ONE named pattern, ``_LABEL_PREFIX``
   -- and ``_DSN_PASSWORD`` shipped the identical defect beside it, in this module AND in the
   write-time copy at ``messagefoundry/secretscrub.py``, for as long as the narrow guard existed. So
   the cost guard now derives its subjects the way the coverage guard already did, over BOTH copies of
   the vocabulary: ``test_every_applied_credential_pattern_has_a_contained_scan_prefix`` for the
   structural property and ``test_the_dsn_scan_grows_linearly_in_line_length`` for the growth it is
   bought for. Only the COST guards read ``secretscrub``; the coverage and fixture guards above stay
   scoped to ``support/redact``, which has its own suite in ``tests/test_logging_credential_scrub.py``.

   A COST GUARD NEEDS A COVERAGE ARM BESIDE IT, and #1547 paid for that lesson TWICE on this one
   pattern. The first fix bounded the repetition, which made the cost guard green by making the pattern
   refuse to match a DSN behind a 64-character run -- a credential published in full, in both copies,
   with every cost assertion passing. ``test_the_dsn_scan_still_reaches_every_scheme_shape_that_matters``
   is the arm that catches a cost bought that way; do not leave a cost guard without one.

   THE SECOND TIME, THAT COVERAGE ARM EXISTED AND STILL MISSED IT, which is the sharper half of the
   lesson. The anchored fix that replaced the bound kept a ``[a-z]`` head on the scheme, and every
   entry of ``_DSN_SCHEMES_THAT_MUST_REDACT`` began with a letter -- so a DSN behind a digit-, "+"-,
   "."- or "-"-headed run lost its match on both surfaces while the table it was supposed to be caught
   by stayed green. A table of shapes somebody thought of cannot fail for a shape nobody thought of.
   ``test_the_dsn_head_redacts_everything_both_earlier_heads_did`` is the answer to that one: it is a
   DIFFERENTIAL against the spellings this pattern replaced, so it fails on any narrowing rather than
   on the narrowings a fixture author anticipated. Prefer that shape wherever a change claims to widen
   what a pattern catches.

The sentinel values are invented HERE, never derived from the code under test. They are synthetic and
carry no real credential, host or site.
"""

from __future__ import annotations

import ast
import inspect
import itertools
import logging
import pathlib
import random
import re
import re._constants as sre_constants
import re._parser as sre_parser
import string
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import cache, partial
from types import ModuleType
from typing import Any

import pytest

from messagefoundry import logging_setup as logging_mod
from messagefoundry import secretscrub as scrub_mod
from messagefoundry.logging_setup import CredentialScrubFilter, _install_phi_filters
from messagefoundry.redaction import redact_untrusted, safe_text
from messagefoundry.secretscrub import CREDENTIAL_PLACEHOLDER, scrub_credentials
from messagefoundry.support import redact as redact_mod
from messagefoundry.support.redact import REDACTION_PLACEHOLDER, redact_log_line
from messagefoundry.tray import logscrub as tray_logscrub
from messagefoundry.verify_leaf import safe_detail_text
from tests._ast_sites import named_func
from tests._growth import _growth_between
from tests._pem_fixture import b64_run, pem_block, pem_marker

#: A pattern that can never match, used to disable one redactor pattern for the mutation fixture.
NEVER_MATCHES = re.compile(r"(?!x)x")

#: Module-level patterns that are deliberately NOT secret markers. Each needs a reason, and the exact
#: set is asserted below so adding a member is a deliberate edit rather than a silent widening.
NOT_A_SECRET_PATTERN = {
    # Protects the leading log timestamp from the shared PHI date pass. It matches a timestamp, never
    # a secret, so no secret family can or should claim it.
    "_LEADING_TS",
}


#: The private-key family's short body line, generated (``tests/_pem_fixture.py`` says why).
_FAMILY_KEY_LINE = b64_run(5, 10)


@dataclass(frozen=True)
class Family:
    """One secret family: a log line, the value that must not survive it, and the module patterns
    that are supposed to be doing the work."""

    name: str
    line: str
    secret: str
    patterns: tuple[str, ...] = field(default=())


# --- BACKLOG #1685: a QUOTED credential value, whose tail the shipped pattern wrote to the bundle ---
#
# A value is quoted PRECISELY so it may carry the characters that would otherwise end it -- ";", "="
# and spaces -- and those are what ``_CREDENTIAL_KV``'s value class stopped at. So the shipped pattern
# redacted the HEAD of a quoted password and wrote the tail into the support archive and
# ``GET /logs/tail``. Measured against this module at 1aa2d6a1b:
#
#   PWD={pw-A;B}                     ->  PWD=[REDACTED];B}
#   ad_bind_password='pw-A pw-B'     ->  ad_bind_password=[REDACTED] pw-B'
#
# THE SENTINELS ARE SPLIT IN TWO ON PURPOSE. A family names ONE ``secret``; the defect printed the
# LATER piece, so a family naming the whole value would have gone green throughout. Both halves carry a
# hyphen AND an underscore so ``_LONG_B64`` cannot reach them -- this surface has a backstop the
# write-time one does not, and a sentinel the backstop covers proves nothing about ``_CREDENTIAL_KV``.


@dataclass(frozen=True)
class QuotedValue:
    """One log line carrying a quoted credential, split into the pieces none of which may survive.

    ``survives`` is what the redaction must NOT eat. Over-redaction is the safe direction for a file
    that leaves the box, but it is not free: which server the failing connection named is most of what
    the reader opened the bundle for."""

    name: str
    line: str
    fragments: tuple[str, ...]
    survives: tuple[str, ...]
    #: The module pattern that must do the work, which the mutation fixture disables.
    pattern: str = "_CREDENTIAL_KV"


def odbc_line(value: str) -> str:
    """An ODBC connection-string log line whose password is ``value``, brace-quoted.

    ``value`` is already ODBC-ENCODED, so a doubled ``}}`` here means one ``}`` in the password."""
    return "odbc conn Driver={ODBC Driver 18};UID=svc;PWD={" + value + "};Server=db-1.invalid"


#: What survives an ODBC line: the server, and a brace-quoted value under a NON-credential keyword.
_ODBC_SURVIVES = ("Driver={ODBC Driver 18}", "Server=db-1.invalid")

QUOTED_VALUES: tuple[QuotedValue, ...] = (
    QuotedValue(
        "brace_semicolon",
        odbc_line("pw-Semi_A-13;pw-Semi_B-14"),
        ("pw-Semi_A-13", "pw-Semi_B-14"),
        _ODBC_SURVIVES,
    ),
    QuotedValue(
        "brace_space",
        odbc_line("pw-Spc_A-15 pw-Spc_B-16"),
        ("pw-Spc_A-15", "pw-Spc_B-16"),
        _ODBC_SURVIVES,
    ),
    QuotedValue(
        # A REGRESSION GUARD, NOT A REPRODUCTION, recorded because the difference is invisible from the
        # table. The pre-fix class admitted "=", so this row went green before the fix; it proves only
        # that the new alternates did not narrow it.
        "brace_equals",
        odbc_line("pw-Eq_A-17=pw-Eq_B-18"),
        ("pw-Eq_A-17", "pw-Eq_B-18"),
        _ODBC_SURVIVES,
    ),
    QuotedValue(
        "brace_comma",
        odbc_line("pw-Cma_A-19,pw-Cma_B-20"),
        ("pw-Cma_A-19", "pw-Cma_B-20"),
        _ODBC_SURVIVES,
    ),
    QuotedValue(
        # THE ROW THAT TELLS A CORRECT FIX FROM A NAIVE ONE; the reasoning is on the test that pins it,
        # ``test_a_first_closing_brace_pattern_would_still_leak_the_doubled_brace_row``.
        "brace_doubled",
        odbc_line("pw-Dbl_A-21}}pw-Dbl_B-23;pw-Dbl_C-24"),
        ("pw-Dbl_A-21", "pw-Dbl_B-23", "pw-Dbl_C-24"),
        _ODBC_SURVIVES,
    ),
    QuotedValue(
        # THE MORE REACHABLE HALF OF THE DEFECT. Brace-quoting rides in on the SQL Server store; a
        # password with a SPACE in it reaches every backend, and this is a real engine setting.
        "single_quoted_space",
        "ldap bind failed ad_bind_password='pw-Sq_A-25 pw-Sq_B-26' for svc",
        ("pw-Sq_A-25", "pw-Sq_B-26"),
        ("ldap bind failed", "for svc"),
    ),
    QuotedValue(
        "double_quoted_space",
        'api tls tls_key_password="pw-Dq_A-27 pw-Dq_B-28" could not open the chain',
        ("pw-Dq_A-27", "pw-Dq_B-28"),
        ("api tls", "could not open the chain"),
    ),
    QuotedValue(
        "single_quoted_semicolon",
        "connect failed password='pw-Qsc_A-29;pw-Qsc_B-30' retrying",
        ("pw-Qsc_A-29", "pw-Qsc_B-30"),
        ("connect failed", "retrying"),
    ),
    # BACKLOG #1685's REMAINDER: the other label patterns, which kept their plain classes after the
    # rows above were fixed and printed the tail the same way. Measured at 50a4a3dccb, on both copies:
    # ``MEFOR_A_PW='v w'`` came out as ``MEFOR_A_PW=<redacted> w'``. Each row declares the one pattern
    # that must do the work, so the mutation fixture proves it; the labels are chosen so no other
    # pattern reaches them.
    QuotedValue(
        "mefor_single_quoted_space",
        "startup MEFOR_VALUE_PW='pw-Mq_A-41 pw-Mq_B-42' loaded",
        ("pw-Mq_A-41", "pw-Mq_B-42"),
        ("startup", "loaded"),
        "_MEFOR_SECRET",
    ),
    QuotedValue(
        # A braced value is taken whole only when its closer ENDS the value, here at the space.
        "mefor_braced_space",
        "startup MEFOR_VALUE_PW={pw-Mb_A-43 pw-Mb_B-44} loaded",
        ("pw-Mb_A-43", "pw-Mb_B-44"),
        ("startup", "loaded"),
        "_MEFOR_SECRET",
    ),
    QuotedValue(
        "bearer_double_quoted_space",
        'rest connector bearer_token="tk-Bq_A-45 tk-Bq_B-46" configured',
        ("tk-Bq_A-45", "tk-Bq_B-46"),
        ("rest connector", "configured"),
        "_BEARER",
    ),
    QuotedValue(
        "key_material_single_quoted_space",
        "signing setup private_key='pk-Kq_A-47 pk-Kq_B-48' for IB_ACME_ADT",
        ("pk-Kq_A-47", "pk-Kq_B-48"),
        ("signing setup", "for IB_ACME_ADT"),
        "_KEY_MATERIAL",
    ),
    QuotedValue(
        "key_material_braced_space",
        "store opened encryption_key={ek-Kb_A-49 ek-Kb_B-50} active",
        ("ek-Kb_A-49", "ek-Kb_B-50"),
        ("store opened", "active"),
        "_KEY_MATERIAL",
    ),
    # THE BRACE GUARD'S FAILURE PATH. A closer that does not END the value must not be taken as the
    # end: the plain class used to cover the text after it. Without the guard these print their
    # second fragment, which no other row here exercises -- every row above has a space after "}".
    QuotedValue(
        "mefor_braced_glued",
        "startup MEFOR_VALUE_PW={pw-Mg_A-51}pw-Mg_B-52 loaded",
        ("pw-Mg_A-51", "pw-Mg_B-52"),
        ("startup", "loaded"),
        "_MEFOR_SECRET",
    ),
    QuotedValue(
        "key_material_braced_glued",
        "store opened encryption_key={ek-Kg_A-53}ek-Kg_B-54 active",
        ("ek-Kg_A-53", "ek-Kg_B-54"),
        ("store opened", "active"),
        "_KEY_MATERIAL",
    ),
)

#: The first-member family's needle (BACKLOG #5030 added item 4), joined at runtime so no
#: secret-shaped literal sits in source and gitleaks needs no allowlist entry.
_FIRST_MEMBER_NEEDLE = "-".join(("pw", "Fm1_Memb", "93"))


#: The quoted rows as families, so they inherit this file's four parametrized assertions: the backstop
#: cannot reach the sentinel, the value is redacted, the DECLARED pattern is what did it, and the
#: scoped case fold matches a global one. DERIVED rather than restated, so the two cannot drift.
#:
#: ``secret`` is the LAST fragment -- the piece the shipped pattern printed verbatim.
QUOTED_FAMILIES: tuple[Family, ...] = tuple(
    Family(
        name=f"quoted_{case.name}",
        line=case.line,
        secret=case.fragments[-1],
        # An ODBC line's ``;PWD=`` member is hidden by the connection-string member pass too (BACKLOG
        # #5030), so a family over one declares both, or disabling one leaves the other doing the work.
        patterns=(case.pattern, *(("_CONNECTION_STRING_MEMBER",) if ";PWD=" in case.line else ())),
    )
    for case in QUOTED_VALUES
)


#: Every secret family the redactor applies a pattern for. Tokens carry a hyphen AND an underscore on
#: purpose: that breaks the long-base64 run so no family can be redacted by the backstop by accident.
FAMILIES: tuple[Family, ...] = (
    # --- families that already worked at 4633a295, kept as live positive controls ------------------
    Family(
        # TWO patterns cover this one, and the second arrived later: ``_KEY_MATERIAL`` (BACKLOG #1475)
        # is case-insensitive, so ``_LABEL_PREFIX`` matches "MEFOR_STORE_" and its ``encryption_key``
        # alternate matches the SCREAMING_SNAKE tail. Declaring only ``_MEFOR_SECRET`` reds the
        # mutation fixture below, which is that fixture doing its job: an undeclared second cover is
        # exactly how a family's green stops being evidence about its own pattern.
        name="mefor_env_value",
        line="startup MEFOR_STORE_ENCRYPTION_KEY=kv-Str0ng_Key-11 loaded",
        secret="kv-Str0ng_Key-11",
        patterns=("_MEFOR_SECRET", "_KEY_MATERIAL"),
    ),
    Family(
        name="labelled_token",
        line="cache hit token: mf-sess_9aZ-Qx_7Lp",
        secret="mf-sess_9aZ-Qx_7Lp",
        patterns=("_BEARER",),
    ),
    Family(
        name="api_key_kv",
        line="calling partner api_key=ak-live_7Qp-3Zx",
        secret="ak-live_7Qp-3Zx",
        patterns=("_BEARER",),
    ),
    Family(
        name="mfb64_body",
        line="outbound blob mfb64:v1:SGVsbG9Xb3JsZEhlbGxvV29ybGQ=",
        secret="SGVsbG9Xb3JsZEhlbGxvV29ybGQ=",
        patterns=("_MFB64", "_LONG_B64"),
    ),
    Family(
        name="long_base64_run",
        line="loaded key AAAABBBBCCCCDDDDEEEEFFFFGGGG",
        secret="AAAABBBBCCCCDDDDEEEEFFFFGGGG",
        patterns=("_LONG_B64",),
    ),
    # --- families that survived VERBATIM at 4633a295 ----------------------------------------------
    Family(
        name="authorization_bearer_header",
        line="upstream sent Authorization: Bearer sk-live-AbCdEf_1234-XYZ",
        secret="sk-live-AbCdEf_1234-XYZ",
        patterns=("_BEARER", "_AUTH_SCHEME"),
    ),
    Family(
        name="bare_auth_scheme",
        line="retrying with Bearer sk-live-Zz9_Aa8-QQwe",
        secret="sk-live-Zz9_Aa8-QQwe",
        patterns=("_AUTH_SCHEME",),
    ),
    Family(
        name="password_kv",
        line="connect failed password=pw-Str0ng_Pass-22",
        secret="pw-Str0ng_Pass-22",
        patterns=("_CREDENTIAL_KV",),
    ),
    Family(
        name="odbc_pwd",
        line="odbc conn Driver={ODBC Driver 18};UID=svc;PWD=pw-0dbc_Pass-33;",
        secret="pw-0dbc_Pass-33",
        patterns=("_CREDENTIAL_KV", "_CONNECTION_STRING_MEMBER"),
    ),
    Family(
        # A key glued to its credential word, which no label pattern reads (BACKLOG #5030).
        name="connection_string_member",
        line="odbc conn Driver={ODBC Driver 18};UID=svc;sslpassword=pw-Ss1_Memb-91 x;Server=db",
        secret="pw-Ss1_Memb-91",
        patterns=("_CONNECTION_STRING_MEMBER",),
    ),
    Family(
        # The first member, with no ";" before it (BACKLOG #5030 added item 4).
        name="connection_string_first_member",
        line=f"odbc conn sslpassword={_FIRST_MEMBER_NEEDLE} x;Server=db",
        secret=_FIRST_MEMBER_NEEDLE,
        patterns=("_CONNECTION_STRING_FIRST_MEMBER",),
    ),
    Family(
        name="secret_kv",
        line="provider bind secret=sc-V4ult_Val-44",
        secret="sc-V4ult_Val-44",
        patterns=("_CREDENTIAL_KV",),
    ),
    Family(
        name="dsn_inline_password",
        line="store dsn postgres://svc:pw-D5n_Pass-55@db.invalid:5432/mefor",
        secret="pw-D5n_Pass-55",
        patterns=("_DSN_PASSWORD", "_WIDE_DSN_PASSWORD"),
    ),
    Family(
        # The exact shape resolve_env_settings emits on a cast failure. The producer is fixed too, but
        # the redactor is the backstop for every producer nobody has enumerated, so it must catch it.
        name="quoted_env_value_echo",
        line="setting 'password' (env 'MEFOR_VALUE_PW'='pw-C4st_Val-66'): bad",
        secret="pw-C4st_Val-66",
        patterns=("_MEFOR_SECRET",),
    ),
    # --- families that survived VERBATIM at ebdfa44a6 (BACKLOG #1183, ASVS packet C) ---------------
    # The engine's OWN credential vocabulary is snake_case, and ``\b`` does not fire after an
    # underscore, so a label like ``ad_bind_password=`` never reached the keyword at its tail. Measured
    # leaking verbatim: ``client_secret``, ``bearer_token``, ``basic_password``, ``ad_bind_password``,
    # ``tls_key_password`` and ``vault_token`` — five of the six are real identifiers in this tree.
    # ONE family per widened pattern, because that is what the mutation fixture below can prove.
    Family(
        name="snake_case_credential_label",
        line="ldap bind failed ad_bind_password=pw-Ad_Bind-77 for svc",
        secret="pw-Ad_Bind-77",
        patterns=("_CREDENTIAL_KV",),
    ),
    Family(
        name="snake_case_token_label",
        line="rest connector configured bearer_token=tk-Rest_Tok-88",
        secret="tk-Rest_Tok-88",
        patterns=("_BEARER",),
    ),
    # --- key material: the five names the label-prefix widening still could not reach (#1475) -------
    # No shipped pattern carried these: "key" is ordinary vocabulary and is deliberately absent from
    # ``_CREDENTIAL_KV``, and ``_BEARER``'s ``api[_-]?key`` cannot fire on ``intake_api_key_next``
    # because "_next" follows. FIVE families over FOUR alternates -- one per distinct REACH PATH, which
    # is the granularity the mutation fixture below can prove. ``prefixed_private_key_material`` is not
    # a fifth alternate; it is the only fixture that isolates ``_LABEL_PREFIX`` composing with
    # ``_KEY_MATERIAL``, since the other family covered by two patterns declares both.
    Family(
        name="private_key_material",
        line="signing setup private_key=pk-Priv_Key-33 for IB_ACME_ADT",
        secret="pk-Priv_Key-33",
        patterns=("_KEY_MATERIAL",),
    ),
    Family(
        # The label prefix carries this one: the module has no ``smart_private_key`` alternate.
        name="prefixed_private_key_material",
        line="smart backend smart_private_key=pk-Sm4rt_Key-11 configured",
        secret="pk-Sm4rt_Key-11",
        patterns=("_KEY_MATERIAL",),
    ),
    Family(
        name="store_encryption_key",
        line="store opened encryption_key=ek-Enc_Key-44 active",
        secret="ek-Enc_Key-44",
        patterns=("_KEY_MATERIAL",),
    ),
    Family(
        # A COMMA-JOINED list (``store/keyprovider.py::_split_retired``). Its pattern admits commas so
        # the whole list goes, not just the first element -- the sentinel here is the LAST element,
        # which a comma-terminated value class would have printed verbatim.
        name="retired_encryption_keys_list",
        line="rotation ready encryption_keys_retired=k1-Ret_A-01,k2-Ret_B-02,k3-Ret_C-03 done",
        secret="k3-Ret_C-03",
        patterns=("_KEY_MATERIAL",),
    ),
    Family(
        name="intake_api_key_rotation_partner",
        line="listener armed intake_api_key_next=nk-N3xt_Key-22 pending",
        secret="nk-N3xt_Key-22",
        patterns=("_KEY_MATERIAL",),
    ),
    Family(
        # A SCREAMING_SNAKE key label, declaring ``_KEY_MATERIAL`` ALONE. Measured 2026-09-06 with a
        # mutation harness: dropping the case fold from ``_KEY_MATERIAL`` left this whole file green
        # without this row. ``mefor_env_value`` is the only other family reaching an upper-case key
        # label, and its comment says outright that it declares ``_KEY_MATERIAL`` *because* the pattern
        # folds case -- but it declares ``_MEFOR_SECRET`` too, and the mutation fixture disables both
        # at once, so it could not tell a folding pattern from a non-folding one. This row can.
        # ``ENCRYPTION_KEYS_RETIRED`` rather than a shorter label so the folded reach also crosses the
        # ``(?:s_retired)?`` tail of the factored alternate.
        name="screaming_snake_key_material",
        line="rotation ready ENCRYPTION_KEYS_RETIRED=ek-Upr_Key-12 pending",
        secret="ek-Upr_Key-12",
        patterns=("_KEY_MATERIAL",),
    ),
    Family(
        # A PRIVATE KEY block whose body no label pattern reads (BACKLOG #5550), on one line with
        # escaped breaks as a log line holds it. Its last body line is short, so the long-base64
        # sweep does not reach it.
        name="private_key_block",
        line="key load failed "
        + pem_block("RSA PRIVATE KEY", "\\n", _FAMILY_KEY_LINE + "==")
        + " for svc",
        secret=_FAMILY_KEY_LINE,
        patterns=("_PRIVATE_KEY_BLOCK",),
    ),
    *QUOTED_FAMILIES,
)


#: Settings the ENGINE'S OWN classifier calls credentials that :func:`redact_log_line` deliberately
#: does NOT redact, each with the reason it is out.
#:
#: This table is the point of BACKLOG #1475. It converts "the redactor's credential vocabulary is
#: hand-chosen" from a standing defect into a reviewed statement, and
#: ``test_every_engine_credential_setting_is_redacted_or_excluded`` below goes red the day someone adds
#: a credential setting this module cannot see.
#:
#: ALL SIX ARE THE USERNAME CLASS, and they are out on measured grounds rather than on taste:
#:
#: 1. **The widening buys nothing.** Every string literal the engine passes to a logging call or an
#:    exception constructor was extracted by AST -- 5,826 across 268 modules -- and a candidate username
#:    pattern shaped exactly like ``_CREDENTIAL_KV`` fired **zero** times. The shipped
#:    ``_CREDENTIAL_KV`` fired **4** times on the same corpus in the same run, so the instrument works;
#:    a dead needle returned 0, so the corpus was read. Re-measured 2026-09-06.
#: 2. **It reaches the wrong shape anyway.** A ``label=value`` rule does not match how a username
#:    actually leaks: ``Login failed for user 'svc'`` (ODBC prose), ``UID=svc;PWD=`` (a different
#:    keyword), ``CN=svc,OU=`` (a directory DN), the engine's own ``actor=`` audit field, or userinfo
#:    inside a URL.
#: 3. **The engine already ruled on this class at the layer that owns it.**
#:    ``messagefoundry/redaction.py`` scrubs multi-token name runs, and its module docstring lists a
#:    *single-token* identifier first among the residuals it names (BACKLOG #3464 rewrote the earlier
#:    "adversarially-crafted" wording this note used to quote). A username IS a single-token
#:    identifier. ``docs/PHI.md`` says the same from the other end: the
#:    forwarded log stream "still carries usernames", and that is its stated reason for gating the
#:    off-box hop. Scrubbing usernames here would contradict a documented position two layers deep.
#:
#: THE CONSEQUENCE IS WRITTEN DOWN RATHER THAN LEFT IMPLIED: a support bundle and ``GET /logs/tail``
#: can carry an operator username. ``messagefoundry support-bundle --help`` and ``docs/PHI.md`` stream
#: 14 both say so, so no reader is told the archive is secret-free while the engine's own classifier
#: disagrees.
EXCLUDED_FROM_REDACTION: dict[str, str] = {
    "username": "username class: the generic principal setting",
    "basic_user": "username class: HTTP Basic principal",
    "credential_username": "username class: Windows/UNC share principal (ADR 0132)",
    "http_auth_user": "username class: HTTP Digest/NTLM principal",
    "proxy_user": "username class: forward-proxy principal (ADR 0126)",
    "ws_username": "username class: WS-Security UsernameToken principal (ADR 0015)",
}


def _applied_names(
    module: ModuleType, applier: str, select: Callable[[str, object], bool]
) -> set[str]:
    """Every module-level name matching ``select`` that is USED inside ``module.<applier>``, by AST.

    Reading the function body rather than the module namespace is what makes this a domain rather than
    a list: a pattern defined and never applied cannot silently count as coverage, and a pattern applied
    without a fixture cannot hide. Parameterised by module since BACKLOG #1547, because the cost guard
    below has to read the write-time copy of this vocabulary as well as this one.

    ONE WALK, TWO SELECTORS. The patterns and the admission gates are the same question asked of two
    kinds of module-level value, and a second copy of this walk would have to be fixed twice -- a
    divergence between them would be invisible, since each only ever reports about its own kind."""
    tree = ast.parse(inspect.getsource(module))
    func = named_func(tree, applier)
    wanted = {name for name, value in vars(module).items() if select(name, value)}
    return {node.id for node in ast.walk(func) if isinstance(node, ast.Name) and node.id in wanted}


def _applied_pattern_names(module: ModuleType, applier: str) -> set[str]:
    """Every module-level compiled pattern applied inside ``module.<applier>``."""
    return _applied_names(module, applier, lambda _name, value: isinstance(value, re.Pattern))


def _applied_gate_names(module: ModuleType, applier: str) -> set[str]:
    """Every module-level admission-gate tuple read inside ``module.<applier>``.

    A SEVENTH gate added to ``_run`` must widen what reads it, or an assertion over a hand-written
    list of six keeps passing while covering less than it appears to."""
    return _applied_names(
        module,
        applier,
        lambda name, value: name.endswith("_HINT") and isinstance(value, tuple),
    )


def test_the_family_table_covers_every_applied_pattern() -> None:
    """Every pattern redact_log_line applies is claimed by a family or named as a non-secret."""
    applied = _applied_pattern_names(redact_mod, "redact_log_line")
    # Positive control: the derivation must actually find patterns. A silently-empty domain would make
    # every assertion below vacuously true, which is the failure this whole file exists to prevent.
    assert len(applied) >= 5, f"AST derivation found only {sorted(applied)} -- instrument is broken"

    claimed = {name for fam in FAMILIES for name in fam.patterns}
    unclaimed = applied - claimed - NOT_A_SECRET_PATTERN
    assert not unclaimed, (
        f"applied by redact_log_line but no secret family covers it: {sorted(unclaimed)}"
    )

    # A family must not claim a pattern the redactor never applies -- that is coverage on paper only.
    stale = claimed - applied
    assert not stale, f"declared by a family but never applied: {sorted(stale)}"

    # The exemption set is exact, so widening it is a visible edit rather than a quiet one.
    assert {"_LEADING_TS"} == NOT_A_SECRET_PATTERN

    # The second credential layer (BACKLOG #2694). ``redact_log_line`` calls ``scrub_credentials``,
    # which applies ``secretscrub._run``'s patterns. Every one must carry a name this module applies
    # too, or the mutation test above, which disables by name in both modules, would leave a pattern
    # of the second layer running and its family would go green on the other layer's work.
    shared = _applied_pattern_names(scrub_mod, "_run")
    assert len(shared) >= 5, f"AST derivation found only {sorted(shared)} -- instrument is broken"
    assert shared <= applied, f"applied only by the shared layer: {sorted(shared - applied)}"


@pytest.mark.parametrize("fam", FAMILIES, ids=lambda f: f.name)
def test_no_family_secret_is_reachable_by_the_long_base64_backstop(fam: Family) -> None:
    """A family whose own pattern is not the backstop must not be redactable BY the backstop.

    This is the control that makes every other assertion here mean something. The bearer defect went
    green for months because the suite's chosen token happened to be pure alphanumeric and the sweep
    at ``_LONG_B64`` caught it, so the test could not tell a working pattern from a broken one."""
    if "_LONG_B64" in fam.patterns:
        pytest.skip("this family's declared pattern IS the long-base64 backstop")
    assert not redact_mod._LONG_B64.search(fam.secret), (
        f"{fam.name}: the sentinel {fam.secret!r} is reachable by the long-base64 sweep, so a green "
        "on this family would prove nothing about its own pattern -- pick a token with a hyphen "
        "and an underscore"
    )


@pytest.mark.parametrize("fam", FAMILIES, ids=lambda f: f.name)
def test_every_secret_family_value_is_redacted(fam: Family) -> None:
    """The value must not survive redact_log_line, and the reader must see redaction happened."""
    out = redact_log_line(fam.line)
    assert fam.secret not in out, f"{fam.name}: secret survived redaction -- got {out!r}"
    # The member pass masks each word of a value with a bare word and no brackets, so a later pass
    # reads the same separators (BACKLOG #5030); that word after the "=" is its mark.
    member_only = fam.patterns in (
        ("_CONNECTION_STRING_MEMBER",),
        ("_CONNECTION_STRING_FIRST_MEMBER",),
    )
    marker = f"={scrub_mod._MEMBER_MASK}" if member_only else REDACTION_PLACEHOLDER
    if fam.patterns == ("_PRIVATE_KEY_BLOCK",):
        # A key body is masked one character for one (BACKLOG #5550), so its mark is the "x" run.
        marker = "x" * len(fam.secret)
    assert marker in out, f"{fam.name}: nothing was marked redacted -- got {out!r}"


@pytest.mark.parametrize("fam", FAMILIES, ids=lambda f: f.name)
def test_each_family_survives_when_its_own_patterns_are_disabled(
    fam: Family, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With the family's declared patterns disabled, the secret MUST leak.

    A pass here means the declared patterns are the ones doing the work. A failure means something
    else in the chain -- the shared PHI pass, the long-base64 sweep, another secret pattern -- is
    covering this family, so the family's own green is not evidence about its own pattern.

    Each name is disabled in BOTH credential layers. ``redact_log_line`` runs this module's copy and
    then ``secretscrub``'s pattern of the same name (BACKLOG #2694), so disabling one copy leaves the
    other doing the work. ``test_the_family_table_covers_every_applied_pattern`` checks the two layers
    use the same names, so this cannot quietly disable only one."""
    for name in fam.patterns:
        monkeypatch.setattr(redact_mod, name, NEVER_MATCHES)
        if isinstance(getattr(scrub_mod, name, None), re.Pattern):
            monkeypatch.setattr(scrub_mod, name, NEVER_MATCHES)
    out = redact_log_line(fam.line)
    assert fam.secret in out, (
        f"{fam.name}: disabling {list(fam.patterns)} did NOT make the secret leak -- something else "
        f"is covering it, so this family proves nothing about its declared pattern. Got {out!r}"
    )


@pytest.mark.parametrize("case", QUOTED_VALUES, ids=lambda c: c.name)
def test_no_fragment_of_a_quoted_credential_value_reaches_the_bundle(case: QuotedValue) -> None:
    """EVERY piece of a quoted value must be gone, and the rest of the line must still be there.

    The family assertion above cannot make the first half: it names a single ``secret``, so a pattern
    that replaced the value's head and printed the rest satisfies it for whichever piece it happened to
    name. This surface is the support ARCHIVE and ``GET /logs/tail`` -- a file that leaves the box --
    so the assertion enumerates the fragments instead.

    The second half pulls the other way and is why it shares a test. Over-redaction is the safe
    direction here, but an alternate that ran to end of line on a WELL-FORMED value would pass the
    first half while deleting which server the failing connection named."""
    out = redact_log_line(case.line)

    survivors = [fragment for fragment in case.fragments if fragment in out]
    assert not survivors, f"{case.name}: {survivors} survived a quoted value -- got {out!r}"
    assert REDACTION_PLACEHOLDER in out, f"{case.name}: nothing was marked redacted -- got {out!r}"

    eaten = [context for context in case.survives if context not in out]
    assert not eaten, f"{case.name}: the redaction ate {eaten} -- got {out!r}"


def _write_time_filtered(line: str) -> str:
    """``line`` after :class:`CredentialScrubFilter` alone, as a handler would emit it."""
    record = logging.LogRecord("mefor.test", logging.ERROR, __file__, 1, line, None, None)
    assert CredentialScrubFilter().filter(record)
    return record.getMessage()


@pytest.mark.parametrize("case", QUOTED_VALUES, ids=lambda c: c.name)
def test_no_fragment_of_a_quoted_credential_value_reaches_the_write_time_scrub(
    case: QuotedValue,
) -> None:
    """The same rows on the WRITE-TIME copy of the vocabulary, which the test above cannot reach.

    ``secretscrub`` keeps its own copy of every pattern, and BACKLOG #1685's remainder was fixed in
    both, so both are pinned on the same rows: ``scrub_credentials`` and the handler filter that
    calls it. The rest of the line must survive here too."""
    assert case.fragments, f"{case.name}: no fragments to look for, so the scan checks nothing"
    assert case.survives, f"{case.name}: no context to keep, so the over-redaction scan is empty"
    for surface, out in (
        ("scrub_credentials", scrub_credentials(case.line)),
        ("CredentialScrubFilter", _write_time_filtered(case.line)),
    ):
        survivors = [fragment for fragment in case.fragments if fragment in out]
        assert not survivors, f"{surface} {case.name}: {survivors} survived -- got {out!r}"
        assert CREDENTIAL_PLACEHOLDER in out, f"{surface} {case.name}: nothing redacted -- {out!r}"
        eaten = [context for context in case.survives if context not in out]
        assert not eaten, f"{surface} {case.name}: the redaction ate {eaten} -- got {out!r}"


def test_a_first_closing_brace_pattern_would_still_leak_the_doubled_brace_row() -> None:
    """THE CONTROL THAT MAKES THE DOUBLED-BRACE ROW WORTH ITS PLACE.

    ODBC ends a brace-quoted value at the first ``}`` that is not doubled; an interior literal ``}``
    is written ``}}``. The obvious fix -- ``\\{[^}]*\\}`` -- therefore passes every other row in
    :data:`QUOTED_VALUES` and leaks on this one. Built here rather than described in a comment, because
    a fixture whose discriminating power is only claimed is one nobody notices losing.

    The expected leak is DERIVED, not transcribed: a first-brace pattern stops after the head, so
    everything after ``fragments[0]`` survives by construction."""
    case = next(c for c in QUOTED_VALUES if c.name == "brace_doubled")
    naive = re.compile(r"(?i)\b(pwd)\b\s*[:=]\s*\{[^}]*\}")
    naive_out = naive.sub(lambda m: f"{m.group(1)}={REDACTION_PLACEHOLDER}", case.line)

    assert REDACTION_PLACEHOLDER in naive_out, "the naive pattern did not fire at all"
    assert [f for f in case.fragments if f in naive_out] == list(case.fragments[1:]), (
        f"a first-closing-brace pattern was expected to leak every fragment after the head -- "
        f"{naive_out!r}"
    )


def test_an_unclosed_brace_redacts_to_the_end_of_the_line() -> None:
    """A ``{`` this module cannot close must not fall back to printing the password.

    A truncated connection string reaches this surface as readily as a well-formed one -- a driver
    error string is cut off wherever the driver cut it. Dropping back to the plain value class there
    would emit the tail, so the run takes the rest of the line instead. That over-redacts, which is the
    direction a file leaving the box is allowed to fail in."""
    out = redact_log_line("odbc conn UID=svc;PWD={pw-Uncl_A-31;pw-Uncl_B-32")
    assert "pw-Uncl_A-31" not in out
    assert "pw-Uncl_B-32" not in out
    assert REDACTION_PLACEHOLDER in out
    # The line's own prefix survives, so an operator still sees which connection failed.
    assert out.startswith("odbc conn UID=svc;PWD=")


def test_the_quoted_value_repetitions_stay_non_backtracking() -> None:
    """THE READ-TIME COPY OF THE FRAGMENTS NEEDS ITS OWN BOUND GUARD, and this is it.

    ``test_every_applied_credential_pattern_has_a_contained_scan_prefix`` below pins
    ``_LABEL_PREFIX``'s ``{0,N}``, and every other applied pattern's containment, because an unbounded
    repetition a fresh start position can enter is quadratic. This sentence named that guard's narrow
    predecessor until BACKLOG #1547 widened it from one pattern to the derived applied set.

    THE FRAGMENTS BELOW ARE OUT OF THAT GUARD'S REACH, which is why this one is not redundant: they
    are bare pattern-source strings rather than applied ``re.Pattern`` objects, so the derived set
    never sees them. They reach the same property by the other
    route -- a DETERMINISTIC repetition made POSSESSIVE, which cannot re-walk at all -- so what has to
    be pinned is the ``*+``, not a bound. Without this, the read-time copy could be relaxed to a plain
    ``*`` with the whole suite green, and this is the copy that feeds the support archive and
    ``GET /logs/tail``.

    Structural rather than a stopwatch, for the reason the sibling guard already gives: a timing
    assertion on a shared runner flakes, and the property that matters is that the mitigation is
    there."""
    # Both copies, and the guarded forms too: a review measured ``_GUARDED_QUOTED_VALUE`` going
    # exponential with its ``++`` and ``*+`` made greedy, and nothing structural failed. Every "+"
    # must be possessive as well as every "*", for the same reason.
    for module in (redact_mod, scrub_mod):
        for name in (
            "_ODBC_BRACED",
            "_KV_QUOTED_VALUE",
            "_GUARDED_QUOTED_VALUE",
            "_GUARDED_BRACED_VALUE",
        ):
            fragment = getattr(module, name)
            assert "*+" in fragment, (
                f"{module.__name__}.{name} is {fragment!r} -- its repetition must stay POSSESSIVE. "
                "A plain '*' re-walks a value whose closer never arrives, on attacker-influenceable "
                "log text."
            )
            rest = fragment.replace("*+", "").replace("++", "").replace("?+", "")
            assert "*" not in rest and "+" not in rest, (
                f"{module.__name__}.{name} is {fragment!r} -- it grew a repetition that is neither "
                "possessive nor bounded."
            )

    # Anti-vacuity: every fragment must still be REACHED, or the assertions above pin dead strings.
    # Taken from the table rather than written fresh, so this cannot go green over a shape the suite
    # does not actually cover. The last line reaches ``_KV_QUOTED_VALUE``'s run-on branch, which no
    # table case does: without it "rv-B1" prints.
    for name in ("brace_semicolon", "single_quoted_space"):
        case = next(c for c in QUOTED_VALUES if c.name == name)
        assert REDACTION_PLACEHOLDER in redact_log_line(case.line), name
    assert "rv-B1" not in redact_log_line("password='rv-A1, private_key='rv-B1 rv-B2'")


#: Diagnostics carrying no credential, which the credential patterns must NOT eat. Over-redaction is
#: the safe direction for a file that leaves the box, but not when it costs an operator the message
#: telling them what to fix.
#:
#: The first two lines are the ONLY ones that discriminate on the ``_AUTH_SCHEME`` word set, and that
#: was measured rather than assumed. "basic" and "digest" are ordinary configuration vocabulary in this
#: engine -- ``transports/http_auth.py`` raises "oauth2_auth_style must be 'basic' or 'post'" and
#: ``transports/soap.py`` raises "ws_password_type must be 'text'" -- but BOTH of those real
#: strings quote the word, so ``\s+`` cannot match and they survive a wide pattern and a narrow one
#: alike. Using them as the guard would have looked like coverage and tested nothing. Run against the
#: widened ``(bearer|basic|digest)`` alternative, the first two lines below are eaten and the real
#: engine strings are not, which is why the fixture is written this way.
ORDINARY_DIAGNOSTICS = (
    "falling back to basic auth for this hop",
    "server offered digest challenge, retrying",
    "oauth2_auth_style must be 'basic' or 'post', got 'bogus'",
    "SOAP ws_password_type must be 'text' (ADR 0015, BACKLOG #1171)",
    "INFO engine started on port 8765",
    "connection IB_DEMO_ADT bound, password rotation scheduled",
    # The label-prefix widening (BACKLOG #1183) reaches a credential word at the TAIL of a snake_case
    # label. These two carry the word in the MIDDLE, where the trailing "\b" cannot fire, so a path
    # and a mode name survive — the widening must not turn a filename into a redaction.
    "password_file=/etc/mefor/pw.txt",
    "ws_password_type=text on the SOAP hop",
    # Three lines the key-material pattern (BACKLOG #1475) must leave alone: a header NAME, a PATH and
    # a REFERENCE. Why it uses literal alternates rather than a general rule is stated once, on
    # ``_KEY_MATERIAL`` in ``messagefoundry/support/redact.py``. These pin the line survives INTACT;
    # ``test_the_key_material_pattern_spares_the_engines_non_secret_siblings`` pins the reason.
    "intake_api_key_header=x-acme-key on the listener",
    "private_key_file=/etc/mefor/sign.pem loaded",
    "encryption_key_ref=vault-kv-store-dek resolved",
)


@pytest.mark.parametrize("line", ORDINARY_DIAGNOSTICS)
def test_ordinary_engine_diagnostics_are_not_eaten_by_the_credential_patterns(line: str) -> None:
    """A diagnostic that carries no credential must survive intact."""
    assert redact_log_line(line) == line, (
        f"a credential pattern ate an ordinary diagnostic: {line!r} -> {redact_log_line(line)!r}"
    )


# --- the COST guards: one vocabulary, two copies, every applied pattern ---------------------------
#
# WHY A SECOND KIND OF GUARD AT ALL. Everything above asks whether a pattern REDACTS. These ask what it
# COSTS to ask, which is a security property in its own right on a pass that runs over
# attacker-influenceable log text. A pattern can be perfectly correct and still hand an unauthenticated
# sender a way to hang a worker on first deployment.

#: The credential surfaces the cost guards read: a module, and the function that APPLIES its patterns.
#: BOTH copies, because the defect BACKLOG #1547 fixed shipped in both and a guard reading one of them
#: cannot see the other regress. The pattern set is derived from the applying function by AST, so
#: neither module can grow a pattern these guards do not check.
CREDENTIAL_SURFACES: tuple[tuple[ModuleType, str], ...] = (
    (redact_mod, "redact_log_line"),
    (scrub_mod, "_run"),
)

#: The pattern BACKLOG #1547 replaced, exactly as it shipped. It is the positive control for BOTH cost
#: guards: an instrument that cannot see this one says nothing about the patterns it passes.
_SHIPPED_BEFORE_DSN = r"(?i)\b([a-z][a-z0-9+.\-]*://[^\s:/@]+):[^\s/@]+@"

#: #1547's FIRST anchored spelling, which kept a ``[a-z]`` head on the scheme. Contained and linear,
#: and it silently stopped redacting a DSN whose leading run opens on a digit, "+", "." or "-". Kept as
#: a named subject rather than described, so the differential arm below can compare against the thing
#: itself -- a narrowing is only visible against the spelling that did NOT have it.
_LETTER_HEAD_DSN = r"(?i)(?<![a-z0-9+.\-])([a-z][a-z0-9+.\-]*://[^\s:/@]+):[^\s/@]+@"

#: One WORD character, by the definition ``\b`` itself uses. The structural guard turns on whether a
#: character class can end a word, so it asks ``re`` rather than hard-coding a set.
_WORD_CHAR = re.compile(r"\w")

#: Applied patterns whose scan prefix carries an unbounded repetition BY DESIGN, each with the reason
#: it is not the shape the guard catches. Exact and asserted non-stale below, so an entry cannot outlive
#: the pattern that needed it -- an exemption that has quietly become unnecessary is a false record.
SCAN_UNBOUNDED_BY_DESIGN: dict[str, str] = {
    "_LONG_B64": (
        "the backstop sweep. Its run is >= 24 characters of [A-Za-z0-9+/] and a MATCH CONSUMES the "
        "run, so re.sub resumes past it rather than re-entering it from each interior word boundary. "
        "The failing case is a run SHORTER than 24, which is O(1) per start position. Measured over "
        "four adversarial shapes -- a '+' run, a '/' run, three-letter words, and a long '+' tail that "
        "forces the trailing word-boundary assertion to backtrack -- 6.9x to 8.7x the time for 8x the "
        "length, which is linear. Bounding it would split one long run into several placeholders."
    ),
}


def _class_reach(items: Any) -> tuple[bool, bool]:
    """``(admits a word character, admits a non-word character)`` for one parsed character class.

    Anything this cannot enumerate is reported as BOTH, which FLAGS the pattern rather than waving it
    through. That is the only direction an instrument like this may fail in."""
    if any(op == sre_constants.NEGATE for op, _arg in items):
        return (True, True)  # the complement of a small set spans the boundary for every class here
    word = nonword = False
    for op, arg in items:
        if op == sre_constants.LITERAL:
            chars = chr(arg)
        elif op == sre_constants.RANGE:
            low, high = arg
            if high - low > 256:
                return (True, True)
            chars = "".join(chr(point) for point in range(low, high + 1))
        elif op == sre_constants.CATEGORY:
            if arg in (sre_constants.CATEGORY_DIGIT, sre_constants.CATEGORY_WORD):
                word = True
                continue
            if arg == sre_constants.CATEGORY_SPACE:
                nonword = True
                continue
            return (True, True)
        else:
            return (True, True)
        for char in chars:
            if _WORD_CHAR.fullmatch(char):
                word = True
            else:
                nonword = True
    return (word, nonword)


def _enumerable_class(items: Any) -> frozenset[str] | None:
    """Every character one parsed character class admits, or ``None`` when it cannot be enumerated.

    ``None`` is the cannot-tell answer, and every caller treats it as unsafe -- the same one-way
    failure direction as :func:`_class_reach`."""
    if any(op == sre_constants.NEGATE for op, _arg in items):
        return None
    chars: set[str] = set()
    for op, arg in items:
        if op == sre_constants.LITERAL:
            chars.add(chr(arg))
        elif op == sre_constants.RANGE:
            low, high = arg
            if high - low > 256:
                return None
            chars.update(chr(point) for point in range(low, high + 1))
        else:
            return None  # a CATEGORY (\w, \s, \d) is a set this does not need to reason about
    return frozenset(chars)


def _head_delimiter_class(parsed: Any) -> frozenset[str] | None:
    """The characters a leading ``(?<![...])`` forbids immediately before a match.

    ``None`` when the pattern has no such head, or when the class cannot be enumerated. A
    lookAHEAD is rejected: it constrains what follows a start position, never where one may be."""
    if not len(parsed):
        return None
    op, arg = parsed[0]
    if op != sre_constants.ASSERT_NOT:
        return None
    direction, body = arg
    if direction != -1:
        return None
    items = list(body)
    if len(items) != 1 or items[0][0] != sre_constants.IN:
        return None
    return _enumerable_class(items[0][1])


def _repeat_cannot_restart(body: Any, *, anchored: bool, delimited: frozenset[str] | None) -> bool:
    """Whether an UNBOUNDED repetition over ``body`` is safe to leave in a scan prefix.

    Safe means the engine cannot re-enter it from O(N) start positions. A repetition over a GROUP is
    never safe under either route below: that is the ``(?:[A-Za-z0-9]+[._-])*`` shape
    ``_LABEL_PREFIX``'s bound exists to stop.

    TWO ROUTES REACH THAT PROPERTY, and they attack opposite halves of the O(N) x O(N).

    THE WORD-BOUNDARY ROUTE bounds the START POSITIONS a ``\\b`` head offers: the body must be a
    single character class that does NOT span a word boundary, so a run of it has no interior ``\\b``
    to restart from -- ``[A-Za-z0-9]+`` and ``\\s*`` qualify, ``[a-z0-9+.\\-]*`` does not. It needs
    the ``\\b`` or ``^`` head, because with no head anchor every offset is a start position and even a
    word-only class is quadratic.

    THE DELIMITER ROUTE (BACKLOG #1547) is what ``_DSN_PASSWORD`` uses, and it is why an unbounded
    repetition can be the SAFER spelling. A head ``(?<![C])`` whose class C contains every character
    the repetition admits means a match may not START inside a run of that class: a start is preceded
    by a character outside C, and a walk over C stops at the first character outside C, so the walks
    TILE the line instead of nesting -- O(N) work in total rather than O(N) from each of O(N) offsets.
    (Fixed-width atoms between the head and the repetition shift a walk by at most their own width,
    which is a constant factor and not a second N.) The repetition is then free to be unbounded --
    which matters, because a ``{0,N}`` here bounds the WALK and not the start positions, so it buys
    linearity by silently refusing to match past N characters.

    CONTAINMENT IS NOT CORRECTNESS AND THIS FUNCTION ONLY SEES THE FIRST. ``_DSN_PASSWORD`` once sat at
    ``(?<![a-z0-9+.\\-])([a-z]...``, which satisfies the delimiter route exactly -- and the narrower
    HEAD ATOM meant a start needed the preceding character outside the class and the first character a
    letter, which together hold only at a run's head, so a run opening on a digit or a delimiter
    matched nowhere and the password was published. Passing here has never meant a pattern still
    catches what it used to; ``test_the_dsn_head_redacts_everything_both_earlier_heads_did`` is the arm
    that answers that, and this one must not be read as covering it.
    """
    items = list(body)
    if len(items) != 1 or items[0][0] != sre_constants.IN:
        return False
    run = _enumerable_class(items[0][1])
    if delimited is not None and run is not None and run <= delimited:
        # Both classes sit under the same global fold, so a case-insensitive pattern widens them
        # identically and the subset relation carries.
        return True
    word, nonword = _class_reach(items[0][1])
    return anchored and not (word and nonword)


def _walk_scan_prefix(
    seq: Any, *, anchored: bool, delimited: frozenset[str] | None, seen: bool, found: list[str]
) -> bool:
    """Walk one parsed sequence in order, appending offenders to ``found``.

    Returns whether the sequence REQUIRES a literal character. Once one is required, everything after
    it has left the scan prefix: the engine can only reach it from a start position that already
    matched that literal, so the O(N) multiplier is gone."""
    step = partial(_walk_scan_prefix, anchored=anchored, delimited=delimited, found=found)
    for op, arg in seq:
        if op == sre_constants.LITERAL:
            seen = True
        elif op in (
            sre_constants.MAX_REPEAT,
            sre_constants.MIN_REPEAT,
            sre_constants.POSSESSIVE_REPEAT,
        ):
            low, high, body = arg
            unbounded = high == sre_constants.MAXREPEAT
            safe = _repeat_cannot_restart(body, anchored=anchored, delimited=delimited)
            if not seen and unbounded and not safe:
                found.append(f"{{{low},}} over {list(body)}")
            inner = step(body, seen=seen)
            seen = seen or (low >= 1 and inner)
        elif op == sre_constants.SUBPATTERN:
            seen = step(arg[3], seen=seen)
        elif op == sre_constants.ATOMIC_GROUP:
            seen = step(arg, seen=seen)
        elif op == sre_constants.BRANCH:
            # Every alternative, not the first that matches: a literal is REQUIRED only if all of them
            # require one, and a branch nobody walked is a branch nobody checked.
            required = [step(option, seen=seen) for option in arg[1]]
            seen = bool(required) and all(required)
        elif op == sre_constants.GROUPREF_EXISTS:
            # A conditional, ``(?(name)yes|no)``, as BACKLOG #5545's narrowed value classes are: either
            # branch can run, so both are walked, and an absent "no" requires nothing.
            _group, yes, no = arg
            required = [step(option, seen=seen) for option in (yes, no if no is not None else [])]
            seen = all(required)
        elif op in (sre_constants.ASSERT, sre_constants.ASSERT_NOT):
            step(arg[1], seen=seen)
    return seen


def _unbounded_scan_repeats(source: str) -> tuple[str, ...]:
    """Every unbounded repetition in ``source``'s SCAN PREFIX -- the span a fresh start position can
    enter before the pattern requires a literal character.

    That span is where a quadratic lives. The engine tries it at every start position the text offers,
    and an unbounded repetition over a class holding "." or "-" re-walks O(N) characters from each one.
    AFTER a required literal there is no such multiplier, which is why ``_MFB64``'s ``[A-Za-z0-9+/=]+``
    and every ``label=VALUE`` value class come back clean and need no excusing.

    The head is read TWICE, once for each route :func:`_repeat_cannot_restart` documents: as a
    ``\\b``/``^`` anchor, and as a ``(?<![C])`` delimiter class.

    THE LABEL START COUNTS AS A ``\\b`` ANCHOR, and only spelled exactly as the shipped constant
    (BACKLOG #2999). ``secretscrub._LABEL_START`` is ``\\b`` or a position right after a ``%XX``
    escape. The second half needs a "%" three characters back, so it offers one start per "%" in the
    text. A class that cannot span a word boundary holds no "%", so a run of it reaches past at most
    the two hex digits of the escape before it: each run is entered from a constant number of start
    positions, which is the word-boundary route's own argument with one more start per run. Any other
    lookbehind in that place is not read as an anchor, so it is flagged.

    SO DOES THE CAMELCASE START, ``secretscrub._LABEL_OR_CAMEL_START``, and again only spelled
    exactly as the shipped constant (BACKLOG #5545). Its camelCase half fires at a capital after a
    lower-case letter or a digit, inside a word run, but only where a label word starts there and
    ENDS the run. So a run offers at most one such start per label word that can end it, a constant,
    and the walk from it is that word, since the label patterns' start also needs the separator right
    after it. The pattern opens its label group in front of the start, ``(`` then the start, which is
    the same position. The same capital start without that lookahead is flagged, which is the control
    below."""
    parsed = sre_parser.parse(source)
    head = parsed[0] if len(parsed) else (None, None)
    anchored = head[0] == sre_constants.AT and head[1] in (
        sre_constants.AT_BOUNDARY,
        sre_constants.AT_BEGINNING,
        sre_constants.AT_BEGINNING_STRING,
    )
    anchored = anchored or source.removeprefix("(?i)").startswith(
        (
            scrub_mod._LABEL_START,
            scrub_mod._LABEL_OR_CAMEL_START,
            "(" + scrub_mod._LABEL_OR_CAMEL_START,
        )
    )
    found: list[str] = []
    _walk_scan_prefix(
        parsed,
        anchored=anchored,
        delimited=_head_delimiter_class(parsed),
        seen=False,
        found=found,
    )
    return tuple(found)


def test_every_applied_credential_pattern_has_a_contained_scan_prefix() -> None:
    """No applied pattern may leave an unbounded repetition a fresh start position can enter.

    WIDENED FROM ONE NAMED PATTERN TO EVERY APPLIED ONE, IN BOTH COPIES (BACKLOG #1547). This guard
    used to assert only that ``_LABEL_PREFIX`` carried a ``{0,N}``, and ``_DSN_PASSWORD`` sat two
    definitions below it with ``\\b([a-z][a-z0-9+.\\-]*`` -- the same class, the same open scan, the
    same quadratic -- in this module and in ``messagefoundry/secretscrub.py``, for the whole life of
    the narrow guard. A guard over one named pattern cannot see the next one. A guard over the DERIVED
    applied set can, and reds the day either module grows a pattern with that shape.

    CONTAINED, NOT BOUNDED, AND THE WORD IS THE POINT. The first spelling of this guard asserted a
    ``{0,N}``, and a ``{0,63}`` on ``_DSN_PASSWORD`` satisfied it while silently refusing to match a
    DSN glued to a 64-character run -- a credential published in full, bought with a guard that went
    green. A bound on the WALK is one way to contain a scan and it is the lossy one; a ``(?<![C])``
    head that keeps a match from starting inside such a run is the other, and it costs nothing. Both
    routes are spelled out on :func:`_repeat_cannot_restart`.

    STRUCTURAL RATHER THAN A STOPWATCH, for the reason the narrow version already gave: a timing
    assertion on a shared runner flakes, and the property that matters here is that the containment
    EXISTS. ``test_the_dsn_scan_grows_linearly_in_line_length`` is the separate arm that measures the
    growth it is bought for, and
    ``test_the_dsn_scan_still_reaches_every_scheme_shape_that_matters`` is the arm that catches a
    containment bought by refusing to match.
    """
    # POSITIVE CONTROL ON THE INSTRUMENT, one for each shape it has to catch: the scheme class this
    # widening was written for, and the label prefix the narrow version guarded, shown unbounded. A
    # checker that misses these proves nothing about the patterns it passes.
    assert _unbounded_scan_repeats(_SHIPPED_BEFORE_DSN), "the checker cannot see the #1547 pattern"
    assert _unbounded_scan_repeats(r"\b(?:[A-Za-z0-9]+[._-])*(?:password)\b['\"]?[:=]\S+"), (
        "the checker cannot see an unbounded _LABEL_PREFIX, which the narrow guard could"
    )
    # THE DELIMITER ROUTE'S OWN POSITIVE CONTROL. A lookbehind NARROWER than the repetition it heads
    # leaves the class's other characters -- here "." and "-", the two that carry the quadratic --
    # free to start a match mid-run, so it must still be flagged. Without this, the route added for
    # BACKLOG #1547 would wave through any pattern that merely HAS a lookbehind.
    assert _unbounded_scan_repeats(r"(?i)(?<![a-z])([a-z][a-z0-9+.\-]*://[^\s:/@]+):[^\s/@]+@"), (
        "a lookbehind that does not cover the repetition's own class is not containment"
    )
    # And a lookAHEAD constrains what FOLLOWS a start position, never where one may be.
    assert _unbounded_scan_repeats(
        r"(?i)(?![a-z0-9+.\-])([a-z][a-z0-9+.\-]*://[^\s:/@]+):[^\s/@]+@"
    )
    # NEGATIVE CONTROL: a checker that flags everything is not a checker. Both routes, so neither can
    # rot into an always-flag without a red -- the bound, and the delimiter head shipped today. The
    # letter-headed spelling is kept beside it because this guard PASSED it, correctly: it was
    # contained and linear, and it was still losing credentials. Containment is not correctness, and a
    # control that only ever shows this checker agreeing with the shipped pattern hides that.
    assert not _unbounded_scan_repeats(r"(?i)\b([a-z][a-z0-9+.\-]{0,63}://[^\s:/@]+):[^\s/@]+@")
    assert not _unbounded_scan_repeats(_LETTER_HEAD_DSN)
    # Read off both modules rather than spelled here, so the control tracks what ships (BACKLOG #5386).
    assert not _unbounded_scan_repeats(scrub_mod._DSN_PASSWORD.pattern)
    assert not _unbounded_scan_repeats(redact_mod._DSN_PASSWORD.pattern)
    assert not _unbounded_scan_repeats(scrub_mod._WIDE_DSN_PASSWORD.pattern)
    # THE LABEL START (BACKLOG #2999), both ways. Shipped, a word-only run after it is contained, as
    # after ``\b``. A lookbehind that can fire INSIDE a word run is not the same head, and is flagged.
    assert scrub_mod._LABEL_START == redact_mod._LABEL_START
    assert not _unbounded_scan_repeats(r"(?i)" + scrub_mod._LABEL_START + r"[A-Za-z0-9]+[:=]")
    assert _unbounded_scan_repeats(r"(?i)(?:\b|(?<=[0-9A-Fa-f]{2}))[A-Za-z0-9]+[:=]"), (
        "a lookbehind that fires inside a word run is not the label start, and is not containment"
    )
    # THE CAMELCASE START (BACKLOG #5545), both ways: shipped, it is contained; the same capital
    # start without the lookahead that makes the label word end the run is flagged. The exemption is
    # by spelling, so the shipped constant is held to carrying that lookahead here, or an edit that
    # dropped it would carry the exemption with it.
    assert scrub_mod._CAMEL_START.endswith(
        r"(?=(?i:" + scrub_mod._alternation(scrub_mod._CAMEL_WORDS) + r")\b)"
    )
    # The label patterns' start: the same, with the separator and the value's first character after
    # the word, which still opens on ``\b``.
    assert scrub_mod._SAME_LINE_VALUE.startswith(r"\b")
    assert scrub_mod._CAMEL_LABEL_START.endswith(
        r"(?=(?i:"
        + scrub_mod._alternation(scrub_mod._CAMEL_WORDS)
        + r")"
        + scrub_mod._SAME_LINE_VALUE
        + r")"
    )
    assert scrub_mod._LABEL_OR_CAMEL_START.endswith(
        r"|(?P<camel>)" + scrub_mod._CAMEL_LABEL_START + r")"
    )
    assert not _unbounded_scan_repeats(
        r"(?i)" + scrub_mod._LABEL_OR_CAMEL_START + r"[A-Za-z0-9]+[:=]"
    )
    assert _unbounded_scan_repeats(
        r"(?i)(?:" + scrub_mod._LABEL_START + r"|(?-i:(?<=[a-z0-9])(?=[A-Z])))[A-Za-z0-9]+[:=]"
    ), "a capital start with no label-word lookahead fires all through a word run"

    checked: list[str] = []
    excused: set[str] = set()
    for module, applier in CREDENTIAL_SURFACES:
        applied = _applied_pattern_names(module, applier)
        # Positive control on the derivation, per surface: a silently-empty set passes vacuously.
        assert len(applied) >= 5, (
            f"{module.__name__}.{applier}: AST derivation found only {sorted(applied)} -- the "
            "instrument is broken, not the patterns"
        )
        for name in sorted(applied):
            offenders = _unbounded_scan_repeats(getattr(module, name).pattern)
            if name in SCAN_UNBOUNDED_BY_DESIGN:
                if offenders:
                    excused.add(name)
                continue
            assert not offenders, (
                f"{module.__name__}.{name} leaves {offenders} enterable in its scan prefix, which is "
                "quadratic in line length on log text an attacker can influence. Head it with a "
                "(?<![C]) covering the repetition's own class (lossless, and what _DSN_PASSWORD "
                "does), or bound the repetition (lossy -- read _repeat_cannot_restart first), or add "
                "the name to SCAN_UNBOUNDED_BY_DESIGN with the reason it cannot be re-entered."
            )
            checked.append(f"{module.__name__}.{name}")
    assert len(checked) >= 10, f"only {checked} were checked -- both surfaces should be covered"

    # The exemption table is exact AND non-stale, the two-sided shape this file uses everywhere: an
    # entry excusing a pattern the checker no longer flags tells a reader about a hazard that is gone.
    assert set(SCAN_UNBOUNDED_BY_DESIGN) == {"_LONG_B64"}
    assert excused == set(SCAN_UNBOUNDED_BY_DESIGN), (
        f"SCAN_UNBOUNDED_BY_DESIGN excuses {sorted(set(SCAN_UNBOUNDED_BY_DESIGN) - excused)}, which "
        "the checker does not flag. Remove the entry rather than leaving a false record."
    )


def test_the_label_prefix_bound_still_reaches_the_labels_it_was_added_for() -> None:
    """A bound low enough to be safe and too low to be useful passes the structural guard above while
    silently reverting the widening it was added for.

    This is the half of the old narrow guard the structural widening does NOT subsume, kept and
    extended to both copies of the vocabulary."""
    for module in (redact_mod, scrub_mod):
        assert re.fullmatch(r"\(\?:\[A-Za-z0-9\]\+\[\._-\]\)\{0,\d+\}", module._LABEL_PREFIX), (
            f"{module.__name__}._LABEL_PREFIX is {module._LABEL_PREFIX!r} -- it must carry an explicit "
            "{0,N} bound. With '*' or '+' the credential patterns become quadratic in line length "
            "(827 ms on one 6 KB hyphen run, against 1.5 ms before the widening)."
        )
    for label in ("ad_bind_password", "tls_key_password", "client_secret", "bearer_token"):
        assert REDACTION_PLACEHOLDER in redact_log_line(f"{label}=pw-B0und_Chk-99")
        assert CREDENTIAL_PLACEHOLDER in scrub_credentials(f"{label}=pw-B0und_Chk-99")


#: Text that must still reach the password behind it, standing where a DSN scheme stands. The long
#: entries are the point and they are NOT all schemes: ``\b`` anchors at the head of the whole unbroken
#: run the scheme sits in, so what has to survive is a long run of the scheme CLASS, wherever it came
#: from.
#:
#: THE FIRST SIX ARE REAL SCHEMES. The next two are long but BROKEN by "." and "-", which end a word
#: and so offered ``\b`` a later start position -- they survived the ``{0,63}`` bound, and the bound's
#: own note cited them as evidence that it only cost label text. The NEXT TWO are the shapes that note
#: did not cover: unbroken runs of the class, which took the whole match away and published the
#: password. Measured leaking on both surfaces while the bound stood.
#:
#: THE LAST SIX ARE A SECOND NARROWING THIS TABLE COULD NOT EXPRESS, and the gap is worth naming
#: because the table looked complete. Every entry above begins with a LETTER, and each one is
#: interpolated after "store dsn ", so the character in front of the run is always a space. The head
#: that shipped for #1547 refused a start unless the run's FIRST character was a letter, so a leading
#: run opening on a digit, "+", "." or "-" lost the match entirely -- and no row here could put one
#: there. These six do. They are not schemes and are not pretending to be: a request id, a date stamp,
#: a hex correlation id and three bare punctuation heads are what actually sits glued in front of a DSN
#: in log text. Measured leaking on both surfaces under the letter head.
_DSN_SCHEMES_THAT_MUST_REDACT = (
    "postgres",
    "postgresql+asyncpg",
    "mssql+pyodbc",
    "mongodb+srv",
    "sqlserver",
    "POSTGRES",
    "seg." * 40 + "postgres",
    "seg-" * 40 + "postgres",
    "x" * 200,
    "worker" + "0" * 64 + "postgres",
    "9-postgres",
    "2024-01-01-postgres",
    "8f3a-postgres",
    ".postgres",
    "-postgres",
    "+postgres",
)


def test_the_dsn_scan_still_reaches_every_scheme_shape_that_matters() -> None:
    """The scan's containment must not narrow what the scrubber catches, and once it did.

    THE TWO UNBROKEN ENTRIES ARE A REGRESSION TEST WITH A MEASURED FAILURE BEHIND THEM. While
    ``_DSN_PASSWORD`` carried a ``{0,63}`` bound on its scheme repetition, both leaked their password
    on BOTH surfaces: ``\\b`` anchors at the head of the unbroken run, not at the scheme, so 64
    characters of ``[A-Za-z0-9+.\\-]`` in front of a DSN took the whole match away rather than trimming
    a label. Measured at the 65th character.

    ASSERT THE VALUE IS ABSENT, not merely that a placeholder appeared: a clipped match could leave
    the password on the line beside a placeholder bought by another pattern."""
    secret = "pw-D5n_Pass-55"
    for scheme in _DSN_SCHEMES_THAT_MUST_REDACT:
        line = f"store dsn {scheme}://svc:{secret}@db.invalid:5432/mefor"
        for label, out in (
            ("support.redact", redact_log_line(line)),
            ("secretscrub", scrub_credentials(line)),
        ):
            assert secret not in out, (
                f"{label}: {scheme[:20]}... leaked the password -- got {out!r}"
            )

    # THE SHAPE ANOTHER FILE'S FIXTURE ALREADY HAD, restated here where the pattern lives. This is
    # tests/test_log_write_guard.py's straddling diagnostic: a long run of one letter written straight
    # onto a real scheme, which is what a truncating log line produces. It is the input that caught
    # the bound, and it belongs in this file so the next change to this pattern reds HERE first.
    straddling = f"{'q' * 973}postgres://mefor_svc:{secret}@dbhost:5432/mefor"
    assert secret not in redact_log_line(straddling)
    assert secret not in scrub_credentials(straddling)

    # AND THE WIDENING THE DELIMITER HEAD BROUGHT WITH IT, pinned so it cannot be given back silently.
    # "_" is a word character, so ``\b`` could not place a match after one and this line never redacted
    # under the pre-#1547 spelling; the lookbehind's class does not hold "_", so it does now.
    after_underscore = f"store dsn _postgres://svc:{secret}@db.invalid/mefor"
    assert secret not in redact_log_line(after_underscore)
    assert secret not in scrub_credentials(after_underscore)


@pytest.mark.parametrize(
    ("line", "pieces", "kept"),
    [
        # An empty user: a DSN that sets only a password. It printed in full before BACKLOG #5386.
        (
            "store dsn postgres://:pw-Empty_Usr-71@db.invalid:5432/mefor",
            ("pw-Empty_Usr-71",),
            "://:",
        ),
        # An unencoded "@" inside the password. The pattern stopped at the first "@" and printed the
        # tail; each piece is asserted, since the head alone was already hidden.
        (
            "store dsn postgres://svc:pw-At@Sign_Pw-72@db.invalid:5432/mefor",
            ("pw-At", "Sign_Pw-72"),
            "://svc:",
        ),
        # An empty user's password that starts with "=" or "@": the first segment had to take a
        # character, so these printed whole (code review, round 2). With a user, the same shape is
        # hidden too since BACKLOG #5386's wave 3, pinned by the ``lead_at`` assertion in
        # test_an_empty_user_dsn_hides_an_equals_sign_and_states_its_residual.
        ("store dsn redis://:=Lead_Eq-75@db.invalid", ("Lead_Eq-75",), "redis://:"),
        ("store dsn redis://:@Lead_At-76@db.invalid", ("Lead_At-76",), "redis://:"),
        # Both at once, two "@" signs in the password.
        (
            "store dsn mssql+pyodbc://:pw@Two@Ats-73@db.invalid/mefor",
            ("Two", "Ats-73"),
            "mssql+pyodbc://:",
        ),
    ],
)
def test_a_dsn_password_with_no_user_or_an_at_sign_is_hidden_whole(
    line: str, pieces: tuple[str, ...], kept: str
) -> None:
    """BACKLOG #5386, on the widened DSN reading and through both public entry points. The scheme
    and the user (empty or not) survive, so an operator can still tell which store it was."""
    for label, out in (
        ("support.redact", redact_log_line(line)),
        ("secretscrub", scrub_credentials(line)),
        ("support.redact wide pattern", _sub_dsn(redact_mod._WIDE_DSN_PASSWORD, line)),
        ("secretscrub wide pattern", _sub_dsn(scrub_mod._WIDE_DSN_PASSWORD, line)),
    ):
        for piece in pieces:
            assert piece not in out, f"{label}: {piece!r} printed -- got {out!r}"
        assert kept in out, f"{label}: lost the scheme and user -- got {out!r}"


@pytest.mark.parametrize(
    ("line", "pieces", "kept"),
    [
        # A later member or query value holding an "@" keeps its own label: a password running to
        # the token's last "@" swallowed it and printed the tail (review of BACKLOG #5386).
        (
            "store dsn postgres://svc:pw-M1@db.invalid:5432;sslpassword=Tail@Mem_Sec-76",
            ("pw-M1", "Mem_Sec-76"),
            "://svc:",
        ),
        (
            "store dsn postgres://svc:pw-M2@db.invalid:5432?AccessToken=Tail@Tok_Sec-77",
            ("pw-M2", "Tok_Sec-77"),
            "://svc:",
        ),
        (
            "jdbc:sqlserver://svc:pw-M3@db.invalid:1433;AccessToken=Tail@Tok_Sec-78;",
            ("pw-M3", "Tok_Sec-78"),
            "://svc:",
        ),
    ],
)
def test_a_later_member_holding_an_at_sign_keeps_its_label(
    line: str, pieces: tuple[str, ...], kept: str
) -> None:
    """With a user before the host, the DSN password stops at its own "@" and the widened run after it
    stops before a member or query separator, so the member pass after it still sees its label.
    Through the public entry points only: masking the member is that pass's job.

    NOT TRUE OF EVERY SHAPE. With no user before the host, as in
    ``jdbc:sqlserver://db.invalid:1433;user=svc;sslpassword=P@ss_Sec9;``, the narrow pattern reads
    the host as the user and ``1433;user=svc;sslpassword=P`` as the password, since its password
    class holds ";", so the member's label is inside its match and ``ss_Sec9`` prints. That pattern
    predates BACKLOG #5386, and origin/main prints the same;
    :func:`test_a_jdbc_dsn_with_no_user_before_its_host_prints_a_member_tail` pins it."""
    for label, out in (
        ("support.redact", redact_log_line(line)),
        ("secretscrub", scrub_credentials(line)),
    ):
        for piece in pieces:
            assert piece not in out, f"{label}: {piece!r} printed -- got {out!r}"
        assert kept in out, f"{label}: lost the scheme and user -- got {out!r}"


def test_a_jdbc_dsn_with_no_user_before_its_host_prints_a_member_tail() -> None:
    """The residual the test above states, pinned so a fix shows up as a red here."""
    line = "jdbc:sqlserver://db.invalid:1433;user=svc;sslpassword=P@ss_Sec9;"
    match = scrub_mod._DSN_PASSWORD.search(line)
    assert match is not None and match.group(0) == (
        "sqlserver://db.invalid:1433;user=svc;sslpassword=P@"
    )
    for out in (redact_log_line(line), scrub_credentials(line)):
        assert "ss_Sec9" in out and "sslpassword" not in out, out


@pytest.mark.parametrize(
    ("line", "pieces", "kept"),
    [
        # A user-only DSN with a later member whose value holds an "@". A user running to the first
        # ":" read ``svc@db`` as the user and swallowed the member's label, so its tail printed.
        (
            "store dsn postgres://svc@db.invalid:5432;sslpassword=Tail@Mem_Sec-79",
            ("Tail", "Mem_Sec-79"),
            "postgres://svc@db.invalid:5432;sslpassword=",
        ),
        # No secret at all: a user, a port and a second address. Nothing here may be hidden.
        (
            "proxy http://user@host.invalid:8080,admin@corp.invalid up",
            (),
            "proxy http://user@host.invalid:8080,admin@corp.invalid up",
        ),
    ],
)
def test_a_dsn_user_holding_no_password_is_not_read_as_one(
    line: str, pieces: tuple[str, ...], kept: str
) -> None:
    """The review of BACKLOG #5386 measured both of these regress when the user could hold an "@".
    Both copies of the pattern refuse them, and the public entry points mask only the member's value."""
    for label, pattern in (
        ("support.redact pattern", redact_mod._DSN_PASSWORD),
        ("secretscrub pattern", scrub_mod._DSN_PASSWORD),
        ("secretscrub wide pattern", scrub_mod._WIDE_DSN_PASSWORD),
    ):
        assert pattern.search(line) is None, f"{label} matched {line!r}"
    for label, out in (
        ("support.redact", redact_log_line(line)),
        ("secretscrub", scrub_credentials(line)),
    ):
        for piece in pieces:
            assert piece not in out, f"{label}: {piece!r} printed -- got {out!r}"
        assert kept in out, f"{label}: over-redacted -- got {out!r}"
    # Positive control: the same shape with a password is still read, so the refusal above is the
    # user class and not a pattern that matches nothing.
    with_pw = line.replace("svc@", "svc:pw-Ctl_Pw-80@").replace("user@", "user:pw-Ctl_Pw-80@")
    for pattern in (
        redact_mod._DSN_PASSWORD,
        scrub_mod._DSN_PASSWORD,
        scrub_mod._WIDE_DSN_PASSWORD,
    ):
        assert pattern.search(with_pw) is not None
    assert "pw-Ctl_Pw-80" not in scrub_credentials(with_pw)


@pytest.mark.parametrize(
    ("line", "secret"),
    [
        # An empty user then a port and a query: not a password, and the query label must survive.
        ("ws://:8765?accessToken=Tail@Tok_Sec-9 rest", "Tok_Sec-9"),
        ("redis://:5432?AccessToken=Tok-Sec_9:x@Tail_Sec-8", "Tok-Sec_9"),
        # A literal or encoded HL7 run after a later "@" keeps the separators the PHI pass reads.
        ("x postgres://svc:pw-A1@db|PID|1|x@y|MRN7712345 end", "MRN7712345"),
        ("1MRN4455667redis://:pw@!%26%5E%7E+*+*@", "MRN4455667"),
        # A later member or address after a "|": its label survives, and the host is not rewritten.
        ("dsn postgres://svc:pw-A1@db:5432|dbPassword=Tail@Sec_B2 end", "Sec_B2"),
    ],
)
def test_the_widened_dsn_pattern_does_not_reach_past_a_separator(line: str, secret: str) -> None:
    """Code review of BACKLOG #5386 measured each of these print through the support bundle where
    the pattern before #5386 hid it. Control: the empty-user and at-sign widening still applies."""
    assert secret not in redact_log_line(line), redact_log_line(line)
    assert "pw-A1" not in redact_log_line(line)
    smtp = "smtp://ops:pw-A1@mail.corp:587|cc=admin@corp.invalid"
    assert "@mail.corp:587|cc=admin@corp.invalid" in scrub_credentials(smtp)
    for control in ("postgres://:pw-E1@db/x", "postgres://svc:pw@At-E2@db/x"):
        assert "E1" not in scrub_credentials(control) and "At-E2" not in scrub_credentials(control)


#: Glue a log line can put between a DSN's port and a camelCase credential label after it. The
#: escaped forms are the two characters a JSON or repr'd line carries, a backslash and a letter.
_DSN_LABEL_GLUES = (":", "=", ".", "!", "*", "+", "$", "\\", "-", "_", "\\n", "\\t", "\\r", "~")
_DSN_GLUE_LINES = tuple(
    f"{head}{glue}dbPassword=Tail@Sec_B2"
    for head in ("postgres://svc:pw-G1@db:5432", "postgres://:pw-G1@db:5432")
    for glue in _DSN_LABEL_GLUES
)
_DSN_GLUE_PIECES = ("pw-G1", "Tail", "Sec_B2")


def _printed_pieces(line: str) -> set[str]:
    out = redact_log_line(line)
    return {piece for piece in _DSN_GLUE_PIECES if piece in out}


def test_a_label_glued_after_a_dsn_is_masked_and_main_did_no_better(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Code review of BACKLOG #5386 measured the bundle print ``Sec_B2`` on all 28 of these when its
    first DSN pass was the widened one: that run reached past the glued label to the value's "@".
    The widened reading now runs after the shared vocabulary, so the label is masked first.

    Two controls. Main's shape -- the narrow pattern in both layers and no widened pass -- prints a
    superset of what ships on every line, so the change prints nothing main hid. The round-1 shape --
    the widened pattern as the bundle's first pass, spelled as round 4 shipped it, since the one
    that ships now stops at the label -- prints the tail, so this test can fail."""
    shipped = {line: _printed_pieces(line) for line in _DSN_GLUE_LINES}
    assert not any(shipped.values()), {k: v for k, v in shipped.items() if v}

    with monkeypatch.context() as m:
        m.setattr(redact_mod, "_WIDE_DSN_PASSWORD", NEVER_MATCHES)
        m.setattr(scrub_mod, "_WIDE_DSN_PASSWORD", NEVER_MATCHES)
        main_shape = {line: _printed_pieces(line) for line in _DSN_GLUE_LINES}
    assert all(shipped[line] <= main_shape[line] for line in _DSN_GLUE_LINES)
    assert any(main_shape.values()), (
        "main's shape hid everything, so the empty-user rows test nothing"
    )

    with monkeypatch.context() as m:
        m.setattr(redact_mod, "_DSN_PASSWORD", _ROUND_FOUR_WIDE)
        round_one = [line for line in _DSN_GLUE_LINES if "Sec_B2" in _printed_pieces(line)]
    assert round_one, (
        "the widened first pass no longer prints the tail, so this test proves nothing"
    )


def test_an_empty_user_dsn_hides_an_equals_sign_and_states_its_residual() -> None:
    """Empty-user DSN lines, pinned both ways; tests/test_b532r_redaction_segments.py pins more
    residuals. A red on a residual line means the reading changed, not that a leak opened."""
    for line in ("redis://:pw=Eq_Sec-81@host", "ws://:8765=accessToken=Tail@Tok_Sec-82"):
        for out in (redact_log_line(line), scrub_credentials(line)):
            assert "Eq_Sec-81" not in out and "Tok_Sec-82" not in out, out
    assert "pw;Semi_Sec-83" in scrub_credentials("redis://:pw;Semi_Sec-83@host")
    assert "pw|Pipe_Sec-84" in scrub_credentials("redis://:pw|Pipe_Sec-84@host")
    assert "p%7CKv9x" in scrub_credentials("redis://:p%7CKv9x@host")
    # A user's password that starts with "@" printed here until BACKLOG #5386's wave 3; it is
    # hidden now, so this pin asserts more is hidden, and the "@" stays before the placeholder.
    lead_at = scrub_credentials("store dsn postgres://svc:@Lead_At-74@db.invalid/m")
    assert "Lead_At-74" not in lead_at and "postgres://svc:@<redacted>@db.invalid/m" in lead_at
    # Round 4 review: a placeholder the PHI pass wrote first is a residual. BACKLOG #5386's added
    # item 3 hides the "%" line below; tests/test_b532r_redaction_segments.py holds the rest.
    chained = scrub_credentials(redact_untrusted("connect redis://:Zq7-19800505-Kv9x@host failed"))
    assert "Zq7-" in chained and "-Kv9x" in chained, chained
    assert "Kv9x" not in scrub_credentials("redis://:p%40Kv9x@host")
    # A line where the union keeps the reading before whole is no longer a residual (BACKLOG #5386,
    # added item 2); tests/test_b532r_redaction_dsn.py holds it. The control takes no union.
    assert "Zq-Pw_1" not in scrub_credentials("connect redis://:Zq-Pw_1@h failed")


def _one_handler(text: str) -> str:
    """``text`` after the filter chain ``_install_phi_filters`` puts on one handler, in order."""
    handler = logging.NullHandler()
    _install_phi_filters(handler)
    record = logging.LogRecord("mefor.test", logging.ERROR, __file__, 1, text, None, None)
    for handler_filter in handler.filters:
        assert isinstance(handler_filter, logging.Filter)
        handler_filter.filter(record)
    return record.getMessage()


#: The round-3 widened pattern, for the controls below: its user's first segment could be empty, and
#: its empty user's first segment could hold "|". Spelled here, since nothing ships it now.
_ROUND_THREE_WIDE = re.compile(
    r"(?i)(?<![a-z0-9+.\-])([a-z0-9+.\-]+://[^\s:/@]*):"
    r"(?:(?<=//:)[^\s/@?#&=;,]*+|(?<!//:)[^\s/@]*+)[^\s/;?#&,()|^~{}<>\[\]%\x27\x22]*@"
)


@pytest.mark.parametrize(
    ("line", "secret", "store_path", "wide_in_narrow_place"),
    [
        # Store error text: the bundle's redactor, cut to 300, then one handler. Round 3 read the
        # empty-user DSN to the value's "@", took the camelCase ``PWD=`` label, and printed the
        # value origin/main's handler hid by that label.
        (
            "smtp://:pw@h:587PWD=x@y)postgres://svc:p@Qc7_Sec-03@h",
            "Qc7_Sec-03",
            True,
            True,
        ),
        # Two handlers. Round 3 rewrote ``ops:@S...@`` to ``ops:<redacted>@``, which the PHI pass's
        # URL arm reads, so the encoded run origin/main's second handler applied was switched off.
        (
            "x %7C;~+jdbc:sqlserver://ops:@S9466k2j@h:8765PWD=Tk9466x3q<PWD=pw9466Z4v;"
            "jdbc:sqlserver://u@x:Qc9466_Sec-5w@h:8765\\n%7C",
            "Qc9466_Sec-5w",
            False,
            False,
        ),
        # Two handlers. Round 3's empty-user password took the "|" a second handler's PHI pass read
        # the token by, so an unlabelled value elsewhere in it printed.
        (
            "x ws://svc:Qc7728_Sec-0w@h:587&dbPassword=mrn7728y1t(redis://ops:S7728k2j@h\\Password: "
            "Tk7728x3q;mrn7728y93t<http://a.b:Tk7728x4q@Qc7728_Sec-55w@h:8765+redis://:Tk7728x5q|"
            "mrn7728y56t@Qc7728_Sec-57w:pw7728Z58v@h:587",
            "mrn7728y93t",
            False,
            False,
        ),
    ],
)
def test_the_widened_dsn_reading_prints_nothing_main_hid_on_a_chained_path(
    line: str,
    secret: str,
    store_path: bool,
    wide_in_narrow_place: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Round-4 review repairs of BACKLOG #5386: each line printed ``secret`` on round 3's code where
    origin/main hid it, on the store error path or through two handlers. Main hides each one, and
    the code that ships must too. Control: round 3's shape, patched back in, prints it, so the line
    still reaches the mechanism and this test can fail."""

    def run() -> str:
        if store_path:
            return _one_handler(redact_log_line(line)[:300])
        return _one_handler(_one_handler(line))

    assert secret not in run(), run()
    with monkeypatch.context() as m:
        if wide_in_narrow_place:
            m.setattr(scrub_mod, "_DSN_PASSWORD", _ROUND_FOUR_WIDE)
        else:
            m.setattr(scrub_mod, "_WIDE_DSN_PASSWORD", _ROUND_THREE_WIDE)
            m.setattr(redact_mod, "_WIDE_DSN_PASSWORD", _ROUND_THREE_WIDE)
            m.setattr(scrub_mod, "_DSN_PASSWORD", _ROUND_THREE_WIDE)
        assert secret in run(), "round 3's shape no longer prints it, so this line tests nothing"


#: The widened DSN pattern as round 4 shipped it, before its runs stopped at a label (BACKLOG #5386).
_ROUND_FOUR_WIDE = re.compile(
    r"(?i)(?<![a-z0-9+.\-])([a-z0-9+.\-]+://[^\s:/@]*):"
    r"(?:(?<=//:)[^\s/@?#&=;,()|^~{}<>\[\]%\x27\x22]*+|(?<!//:)[^\s/@]++)"
    r"[^\s/;?#&,()|^~{}<>\[\]%\x27\x22]*@"
)


@pytest.mark.parametrize("key", scrub_mod._CREDENTIAL_QUERY_KEYS)
@pytest.mark.parametrize("user", ["ops", ""])
def test_the_widened_dsn_run_stops_at_a_query_key_on_the_store_error_path(
    key: str, user: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Round-5 review of BACKLOG #5386: ``smtp://ops:pw@h:587:state=Tk9@Sec_x3`` through
    ``redact_log_line(...)[:300]`` and then a handler printed ``Sec_x3``, where origin/main hid
    ``state=<redacted>``. The widened run took ``state=`` and the query filter found no key. Each
    key the query filter reads is read off its tuple, so a key added there is tested here.
    Control: round 4's pattern, patched back in, prints the value on the keys no label pass reads."""
    line = f"smtp://{user}:pw@h:587:{key}=Tk9@Sec_x3 end"

    def run() -> str:
        return _one_handler(redact_log_line(line)[:300])

    assert "Sec_x3" not in run(), run()
    if not key.endswith(scrub_mod._CAMEL_WORDS):  # a key no label pass reads
        with monkeypatch.context() as m:
            m.setattr(scrub_mod, "_WIDE_DSN_PASSWORD", _ROUND_FOUR_WIDE)
            m.setattr(redact_mod, "_WIDE_DSN_PASSWORD", _ROUND_FOUR_WIDE)
            assert "Sec_x3" in run(), "round 4's run no longer prints it, so this tests nothing"


def test_the_widened_dsn_run_stops_where_its_stop_vocabularies_say() -> None:
    """The stop is built from the query filter's keys and secretscrub's label words, not a copy:
    the filter's tuple is secretscrub's own object, and every word in each stops the run, so the
    match ends at the password's own "@". A DSN with no label in its run is still read whole."""
    import messagefoundry.logging_setup as logging_setup_mod

    assert logging_setup_mod._CREDENTIAL_QUERY_KEYS is scrub_mod._CREDENTIAL_QUERY_KEYS
    words = scrub_mod._CREDENTIAL_QUERY_KEYS + scrub_mod._CAMEL_WORDS
    for word in words:
        for sep in ("=", ":"):
            text = f"redis://ops:pw@h:5432.{word}{sep}v@tail"
            m = scrub_mod._WIDE_DSN_PASSWORD.search(text)
            assert m is not None and m.group(0) == "redis://ops:pw@", (word, sep, m)
            assert scrub_mod._WIDE_DSN_PASSWORD.search(f"redis://:{word}{sep}v@tail") is None
    assert scrub_mod._WIDE_DSN_PASSWORD.search("redis://ops:pw@h:MEFOR_X@tail").group(0) == (  # type: ignore[union-attr]
        "redis://ops:pw@"
    )
    for text, hidden in (
        ("redis://:p@ss@host/db", "p@ss"),
        ("postgres://svc:p@ss@db/x", "p@ss"),
        ("redis://:p=ss@host", "p=ss"),
    ):
        assert hidden not in scrub_credentials(text)
        assert hidden not in redact_log_line(text)


#: Round 8's widened pattern, for the control below: the user's first segment was the narrow class
#: with no stop, so it crossed a placeholder and a label. Spelled here, since nothing ships it now.
_ROUND_EIGHT_WIDE = re.compile(
    r"(?i)(?<![a-z0-9+.\-])([a-z0-9+.\-]+://[^\s:/@]*):"
    r"(?:(?<=//:)(?:" + scrub_mod._DSN_RUN_STOP + r"[^\s/@?#&=;,()|^~{}<>\[\]%\x27\x22])*+"
    r"|(?<!//:)[^\s/@]++)(?:" + scrub_mod._DSN_RUN_STOP + r"[^\s/;?#&,()|^~{}<>\[\]%\x27\x22])*@"
)


def test_a_users_first_password_segment_stops_at_a_placeholder_and_a_label(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Round-8 review of BACKLOG #5386: on the store error path,
    ``dsn postgres://svc:accessToken=redis://ops:'@Tok_Sec9 end`` printed ``Tok_Sec9``, where
    origin/main hid it. The narrow pass hid the quote and a label pass the ``accessToken=`` value,
    and the user's first segment, the narrow class with no stop, then read
    ``accessToken=[REDACTED][REDACTED]`` as the password, so the handler found no label.
    Control: round 8's pattern, patched back in, prints it."""
    line = "dsn postgres://svc:accessToken=redis://ops:'@Tok_Sec9 end"

    def run() -> str:
        return _one_handler(redact_log_line(line)[:300])

    assert "Tok_Sec9" not in run(), run()
    with monkeypatch.context() as m:
        m.setattr(scrub_mod, "_WIDE_DSN_PASSWORD", _ROUND_EIGHT_WIDE)
        m.setattr(redact_mod, "_WIDE_DSN_PASSWORD", _ROUND_EIGHT_WIDE)
        assert "Tok_Sec9" in run(), "round 8's pattern no longer prints it, so this tests nothing"


@pytest.mark.parametrize(
    "placeholder", [CREDENTIAL_PLACEHOLDER, REDACTION_PLACEHOLDER, "[redacted]"]
)
def test_a_users_first_password_segment_still_reads_the_narrow_passs_placeholder(
    placeholder: str,
) -> None:
    """The narrow pass rewrites ``svc:p@`` to ``svc:<placeholder>@``, and the widened one reads that
    placeholder as the whole first segment, so the tail after the "@" is still hidden, under each
    placeholder a caller passes: secretscrub's default, the bundle's and verify's. Positive control:
    the narrow pass alone prints the tail."""
    text = "postgres://svc:p@ss_Tail9@db/x"
    assert "ss_Tail9" not in scrub_credentials(text, placeholder=placeholder)
    narrow = scrub_mod._DSN_PASSWORD.sub(lambda m: f"{m.group(1)}:{placeholder}@", text)
    assert "ss_Tail9" in narrow
    assert scrub_mod._WIDE_DSN_PASSWORD.sub("x", narrow) == "x" + "db/x"
    assert "ss_Tail9" not in redact_log_line(text)


#: Text that can sit glued in front of a DSN in a real log line, paired against the scheme table above
#: to build the differential corpus. The empty entry is the control, and the claim has to be made about
#: the PAIR rather than the head alone: a LETTER-headed scheme behind it is a shape every spelling of
#: this pattern has always matched, because the fixture's own "store dsn " puts a space in front. It is
#: not true of the empty head by itself -- an empty head in front of ".postgres" is exactly a case the
#: letter head lost. A literal " " row was tried and removed: the fixture already supplies that space,
#: so it produced a verdict identical to the empty entry on all 16 schemes rather than a second case.
_DSN_LEADING_RUNS = (
    "",
    "_",
    "9-",
    "2024-01-01-",
    "8f3a-",
    ".",
    "-",
    "+",
    "x" * 200,
    "seg." * 40,
)


def _sub_dsn(pattern: re.Pattern[str], line: str) -> str:
    """``line`` with ``pattern``'s password span replaced, keeping group 1 the way both modules do."""
    return pattern.sub(lambda m: f"{m.group(1)}:<pw>@", line)


def test_the_bundle_runs_the_narrow_dsn_copy_then_the_shared_widened_one() -> None:
    """The bundle's DSN readings, pinned so a one-sided edit reds HERE (BACKLOG #1547, #5386).

    Its first pass is the NARROW pattern, on purpose: widened and run first, its run after the
    password reached a glued label's value and printed that value's tail. The widened reading runs
    last in ``redact_log_line``. Both are secretscrub's own objects, not copies, so none can drift.
    This is an interim shape, not the end state: BACKLOG #2694 retires the bundle's first layer, and
    with it this narrow copy and the extra whole-line pass."""
    assert redact_mod._WIDE_DSN_PASSWORD is scrub_mod._WIDE_DSN_PASSWORD
    assert redact_mod._DSN_PASSWORD is scrub_mod._DSN_PASSWORD
    narrow = r"(?i)(?<![a-z0-9+.\-])([a-z0-9+.\-]+://[^\s:/@]+):[^\s/@]+@"
    assert redact_mod._DSN_PASSWORD.pattern == narrow, (
        "support/redact's first DSN pass was widened; the widened reading must run after the "
        "shared vocabulary (BACKLOG #5386), not before it"
    )


#: The leading runs the letter head could not reach AT ALL, which is the #1547 narrowing stated as
#: data. Paired with each earlier spelling below so the corpus control can assert BOTH dimensions: a
#: scheme set alone is blind to the head axis, and the head axis is where this defect lived.
_LETTER_HEAD_BLIND_RUNS = frozenset({"9-", "2024-01-01-", "8f3a-", ".", "-", "+"})


@pytest.mark.parametrize(
    ("earlier", "blind_runs"),
    ((_SHIPPED_BEFORE_DSN, frozenset()), (_LETTER_HEAD_DSN, _LETTER_HEAD_BLIND_RUNS)),
    ids=("pre-1547-word-boundary-head", "first-1547-letter-head"),
)
def test_the_dsn_head_redacts_everything_both_earlier_heads_did(
    earlier: str, blind_runs: frozenset[str]
) -> None:
    """No spelling of this head may redact a password the shipped one leaves on the line.

    THIS IS THE ARM THAT WOULD HAVE CAUGHT #1547's SECOND NARROWING, and it is written as a
    DIFFERENTIAL rather than as more table rows because the table could not state the property. Every
    entry in ``_DSN_SCHEMES_THAT_MUST_REDACT`` begins with a letter and each is interpolated after a
    space, so the head that shipped for #1547 -- which refused a start unless the run's first character
    was a letter -- passed that table while losing every DSN behind a digit-, "+"-, "."- or
    "-"-headed run. A table of shapes somebody thought of cannot fail for a shape nobody thought of.
    Comparing against the spellings this one replaced can, because a narrowing is defined relative to
    them.

    BOTH EARLIER HEADS, NOT JUST THE MOST RECENT. Each lost something the other kept -- ``\\b`` could
    not start after an underscore, the letter head could not start on a non-letter run -- so a
    comparison against either one alone has a blind spot exactly where that one was already blind.

    AND THE OUTPUT MUST MATCH, not merely the match/no-match verdict. A head that starts EARLIER
    captures more into group 1, and group 1 is kept verbatim, so a wider head that redacted the same
    password could still have rewritten the visible line. It does not, AT ONE MATCH SITE: the extra
    leading run sat in front of the old match and sits inside group 1 now, and both emit the same
    characters. THE EQUALITY IS SCOPED TO A ONE-DSN LINE ON PURPOSE, and the precondition is asserted
    rather than assumed. On a line carrying TWO DSNs the earlier head can miss one of them outright --
    ``store _postgres://a:S1@h and 9-mysql://c:S2@h`` is redacted once by the ``\\b`` head and twice by
    the shipped one -- so the outputs differ BECAUSE the shipped head is wider, which is the opposite
    of what this assertion's message would say. A future editor adding a realistic two-DSN row must
    widen the arm rather than read its red as a narrowing."""
    earlier_pattern = re.compile(earlier)
    secret = "pw-D5n_Pass-55"
    schemes_seen: set[str] = set()
    heads_seen: set[str] = set()
    for module in (redact_mod, scrub_mod):
        shipped = module._DSN_PASSWORD
        for head in _DSN_LEADING_RUNS:
            for scheme in _DSN_SCHEMES_THAT_MUST_REDACT:
                line = f"store dsn {head}{scheme}://svc:{secret}@db.invalid:5432/mefor"
                if not earlier_pattern.search(line):
                    continue
                schemes_seen.add(scheme)
                heads_seen.add(head)
                assert shipped.search(line), (
                    f"{module.__name__}: {earlier_pattern.pattern!r} redacts {head[:16]!r}+"
                    f"{scheme[:16]}... and the shipped head does not. That is a credential the "
                    "previous spelling caught, lost to this one."
                )
                assert line.count("://") == 1, (
                    "the output equality below compares whole lines and holds at ONE match site. "
                    f"{head[:16]!r}+{scheme[:16]}... carries more than one DSN -- see this test's "
                    "docstring before widening the corpus."
                )
                assert _sub_dsn(earlier_pattern, line) == _sub_dsn(shipped, line), (
                    f"{module.__name__}: the shipped head rewrites {head[:16]!r}+{scheme[:16]}... "
                    "differently from the spelling it replaced. Widening the head must not change "
                    "what an operator reads back."
                )

    # POSITIVE CONTROL ON THE CORPUS, OVER BOTH OF ITS DIMENSIONS. A differential over lines the
    # earlier pattern never matched is vacuously green, and the `continue` above is how that happens
    # silently. Two weaker spellings were tried and rejected, both measured. A floor on the NUMBER of
    # comparisons tolerates losing most of the corpus. A SCHEME set alone is worse than it looks: the
    # single leading run "x" * 200 reaches all 16 schemes under both earlier heads, so the corpus can
    # be pruned down to that one row -- deleting every non-letter run, which is the axis this defect
    # lived on -- and a scheme-only control still passes both arms. So assert the head axis too.
    assert schemes_seen == set(_DSN_SCHEMES_THAT_MUST_REDACT), (
        f"{sorted(s[:20] for s in set(_DSN_SCHEMES_THAT_MUST_REDACT) - schemes_seen)} never reached "
        f"the comparison -- no leading run puts them within reach of {earlier_pattern.pattern!r}, so "
        "this arm cannot fail for them. Add a run that does, rather than relaxing this."
    )

    # THE HEAD AXIS IS ASSERTED AS AN EXACT SET, INCLUDING THE BLIND SPOT, because "which runs this
    # spelling cannot reach" IS the #1547 narrowing and an inequality would hide it drifting. The
    # ``\b`` head reaches all 11; the letter head reaches 5 and is blind to the 6 in
    # ``_LETTER_HEAD_BLIND_RUNS``. If that blind set shrinks, the letter head was not what this file
    # says it was; if it grows, a run was added that no arm exercises.
    assert heads_seen == set(_DSN_LEADING_RUNS) - blind_runs, (
        f"{earlier_pattern.pattern!r} reached the leading runs "
        f"{sorted(h[:14] for h in heads_seen)}, not the expected "
        f"{sorted(h[:14] for h in set(_DSN_LEADING_RUNS) - blind_runs)}. Either the corpus lost a run "
        "or this spelling does not have the reach this file records for it."
    )


#: The length span the growth arm measures across, in characters. 8x rather than one doubling: linear
#: predicts 8 and the pattern this replaced measured 65 to 81, so the wider span separates the two by
#: more than the clock's noise can close, and both endpoints sit far above the timer's resolution.
_GROWTH_LENGTHS = (2048, 16384)

#: The growth allowed across that span. Measured on this interpreter: the delimiter-headed pattern
#: shipped today 6.9x to 8.1x, the ``\b``-headed one it replaced 62.0x to 63.6x. 24 sits 3x above the
#: slowest linear reading and 2.6x below the fastest quadratic one, so a loaded runner has to distort
#: one endpoint more than twofold before this flakes, and a reverted head cannot hide underneath it.
_MAX_GROWTH = 24.0

# A SHARE OF WALL-CLOCK COST STOOD HERE, AND IT IS DELETED RATHER THAN RETUNED. ``_MIN_DSN_COST_SHARE``
# required ``_DSN_PASSWORD.sub`` to be at least 0.5 of ``scrub_credentials``'s cost on the marked run,
# with the input held constant. It went red on ``test (windows-2025, py3.14)`` at a share of 0.467 --
# 0.591 ms of 1.266 ms, one failure in 15201 -- and the decomposition condemns it more thoroughly than
# the miss does. The share is D / (F + D), F being what the call spends outside the pass. On the box
# this file was written on: D 0.170 ms, F 0.033 ms, share 0.84, across 15 trials spanning 0.817 to
# 0.874. On that runner: D 0.591 ms, F 0.675 ms. D scaled 3.5x and F scaled 20x, so F/D moved from
# 0.19 to 1.14 -- a 6x swing in the composition, against the roughly 1.66x of headroom a quantity
# capped at 1.0 can offer at all. The tight local spread was read as though it said something about
# another box, and it does not.
#
# F IS MEASURED HERE RATHER THAN INFERRED: on that same box the 16 KB casefold costs 0.0033 ms, and
# the seven ``_admits`` calls one ``scrub_credentials`` makes (one at the entry gate, six inside
# ``_run``) cost 0.0295 ms. That is F to three decimal places. On this fixture those seven calls walk
# the folded line 22 times, not once per hint word: ``_admits`` short-circuits, and the entry gate
# hits on its first word. So the denominator is a substring-sweep cost and the numerator a scan -- two
# different primitives, timed separately and divided. WHY they scale apart on a shared runner is not
# established here, and a guess does not belong in a test; THAT they do is the whole finding, since
# the ratio is then a reading about the box as much as about the code.
#
# THE GENERAL SHAPE IS WORTH NAMING, BECAUSE THIS FILE SHIPPED IT TWICE. The deleted arm itself
# replaced a cross-input ratio (marked run over unmarked, 4x), on the correct finding that varying the
# input varies the gate work, so the denominator was not the thing the claim named. Holding the input
# constant fixed that one substitution and kept the shape: A COST SHARE IS A FRAGILE WITNESS WHATEVER
# YOU HOLD CONSTANT, because the denominator still moves for reasons that have nothing to do with the
# subject. Lowering the floor would be the same defect in a third costume, a threshold sized from one
# hosted observation. THIS FILE ALREADY KNEW, twice: both the mitigation guard and the scan-prefix
# guard are structural "for the reason the narrow version already gave: a timing assertion on a shared
# runner flakes". That reason was never carried across to this arm.
#
# THIS IS NOT A RULE AGAINST STOPWATCHES, AND THE GROWTH ARM ABOVE IS THE CONTRAST THAT SHOWS WHY. It
# is also a ratio of two timings, and it is sound for a reason the share could never have: it divides
# THE SAME WORK AT TWO INPUT LENGTHS, so a box that runs everything k times slower multiplies both
# endpoints by k and k cancels. That holds for the composite subjects too, where each endpoint mixes a
# scan with the sweeps: while both components stay linear in length, their relative weight drops out
# of the quotient, so even a component inflated 20x shifts the LEVEL and not the ratio. A slope change
# would move it, and that is the regression the arm is for.
#
# THE RED RUN IS ITSELF THE EVIDENCE FOR THAT, which is why it is worth keeping. On the runner where F
# came back 20x inflated, all five growth subjects passed and only the share failed. The share divided
# a regex scan by a substring sweep -- two different primitives at ONE length -- so nothing cancelled
# and the quotient was never only about the code. Measured over 12 runs here, the growth arm's margins
# run 2.05x to 3.32x against its threshold, where the share had 1.66x in total. ASK OF ANY TIMING
# RATIO WHAT CANCELS OUT OF IT. A tight spread on the box you measured it on answers a narrower
# question, and answers it for that box only.
#
# WHAT THE SHARE WAS REACHING FOR IS ALREADY CARRIED ABOVE, which is why removing it costs at least no
# coverage of #1547. The property #1547 is about is this pattern's own linearity, and the growth loop
# measures that on the BARE ``.sub`` in two subjects, armed by a positive control on the same bare
# call. The surface subjects assert that nothing inside ``scrub_credentials`` or ``redact_log_line`` is
# quadratic, and that stands without attributing the cost to any one pass. What is genuinely gone is a
# bound on the NON-DSN cost inside the ``scrub_credentials`` subject; no assertion here consumed it.
#
# WHAT REPLACES IT IS A COUNT. "Did this pass run, and how often" was always a fact about the code, and
# the recorder below reads it directly.


#: Every ``re.Pattern`` method that APPLIES the pattern to text, whether or not it scans -- ``match``
#: and ``fullmatch`` anchor at a position and are in the set anyway, because over-reporting an
#: application is the safe direction and under-reporting one is the failure this set exists to stop. A
#: recorder watching ``.sub`` alone would miss a future ``_run`` reaching for ``.subn`` or a
#: ``.finditer`` loop: the same walk, the same cost, and an arm below that stays green while a second
#: pass runs on every line. That arm checks this set COVERS every public callable of ``re.Pattern``,
#: because a name dropped or misspelled here narrows the reading and reports nothing.
#: ``prefixmatch`` is CPython 3.15's new name for ``match``. It is listed on 3.14 too, where it simply
#: never fires: a member the runtime lacks is the harmless direction, as the coverage arm says.
_PATTERN_APPLICATIONS = frozenset(
    {
        "findall",
        "finditer",
        "fullmatch",
        "match",
        "prefixmatch",
        "scanner",
        "search",
        "split",
        "sub",
        "subn",
    }
)


class _RecordingPattern:
    """A compiled pattern that counts applications of itself and is otherwise the real object.

    NOT a ``re.Pattern`` subclass, because the type refuses subclassing, so ``isinstance(x,
    re.Pattern)`` is False for the length of a swap. Nothing on the ``scrub_credentials`` path
    type-checks a pattern today and the swap is undone before anything else looks, but a future
    ``_run`` spelled ``re.sub(_DSN_PASSWORD, ...)`` rather than ``_DSN_PASSWORD.sub(...)`` would red
    here with a TypeError from inside ``re``, naming this fixture for a change that is fine.
    """

    def __init__(self, name: str, pattern: re.Pattern[str], seen: Counter[str]) -> None:
        self._name = name
        self._pattern = pattern
        self._seen = seen

    def __getattr__(self, attr: str) -> Any:
        # An instance whose __dict__ is empty -- one built by copy, pickle, or a pytest assertion
        # repr, none of which run __init__ -- would otherwise ask itself for _pattern forever. Raise
        # AttributeError rather than let the lookup fail some other way: it is what `hasattr`
        # swallows, and `copy.copy` probes `hasattr(y, "__setstate__")` on exactly such an instance.
        if "_pattern" not in self.__dict__:
            raise AttributeError(attr)
        target = getattr(self._pattern, attr)
        if attr not in _PATTERN_APPLICATIONS:
            return target
        name, seen = self._name, self._seen

        def recorded(*args: Any, **kwargs: Any) -> Any:
            # Forward verbatim: a bounded `count=` or `pos=` on a future call site must reach the real
            # method, or this fixture reds with a TypeError naming itself instead of the property.
            seen[name] += 1
            return target(*args, **kwargs)

        return recorded


def _patterns_applied_during(
    module: ModuleType, names: set[str], call: Callable[[], object]
) -> Counter[str]:
    """How many times each of ``names`` was applied to text during ``call()``.

    Each is swapped for a recorder that delegates everything else to the real object, so this reads
    what RAN rather than what could have run. ``secretscrub._run`` is straight-line over module
    globals precisely so a swap here reaches the object it reads -- its own docstring says so, and a
    dispatch table would hold the pre-swap pattern by value and record nothing.

    Derive ``names`` BEFORE calling this. The derivation selects on ``isinstance(value, re.Pattern)``
    over the live namespace and a recorder is not one, so a set read during the swap comes back empty
    rather than wrong.

    The swap is module-global, which is why it is undone immediately. A log record scrubbed from
    another thread inside the window lands in this count if it opens a gate, and the caller reads that
    as one pattern applied twice; a record opening no gate applies nothing and leaves the reading
    alone. The window is one call wide and pytest drives it from one thread, so this is a caveat on
    the diagnosis rather than a live hazard.
    """
    seen: Counter[str] = Counter()
    originals = {name: getattr(module, name) for name in names}
    try:
        for name, pattern in originals.items():
            setattr(module, name, _RecordingPattern(name, pattern, seen))
        call()
    finally:
        for name, pattern in originals.items():
            setattr(module, name, pattern)
    return seen


def _adversarial_run(length: int, *, marker: bool) -> str:
    """A hyphen-and-dot run of ``length`` characters naming no credential word.

    "." and "-" both END a word, so the run offers the regex O(N) word-boundary start positions -- the
    shape an unbounded scheme class re-walks from every one of them. With ``marker`` the run ends in
    the "://" a DSN needs and never in the "@" a DSN also needs, so the scan runs to the end of the
    line and matches nothing, which is the worst case rather than a lucky one."""
    body = ("a-b." * (length // 4 + 1))[:length]
    return f"upstream error {body}{'://' if marker else '-nn-'}host"


def test_the_growth_reading_samples_both_lengths_alike() -> None:
    """The three properties :func:`_growth_between` rests on, read from the calls it makes.

    A stopwatch cannot check them, since each exists to remove an effect the clock only sometimes
    shows, so this counts calls instead. Equal windows: every short sample is ``span`` calls back to
    back. No fixed rhythm: the order both repeats and changes from one round to the next, which a
    constant order and a strict alternation each fail. The floor: a call costing almost nothing
    still yields more rounds than asked for.
    """
    short, long = "s" * 2, "l" * 16
    calls: list[str] = []

    def call(text: str) -> None:
        calls.append(text)
        sum(range(64))  # enough work that no sample reads zero on a coarse Windows clock

    _growth_between(call, short, long, rounds=3)
    rounds: list[str] = []
    position = 0
    while position < len(calls):
        if calls[position] == long:
            assert calls[position + 1 : position + 9] == [short] * 8, calls[position : position + 9]
            rounds.append("long first")
        else:
            assert calls[position : position + 9] == [short] * 8 + [long], calls[
                position : position + 9
            ]
            rounds.append("short first")
        position += 9
    assert len(rounds) > 3, "a cheap call met the round count before the sampling floor"
    repeats = {before == after for before, after in itertools.pairwise(rounds)}
    assert repeats == {True, False}, (
        f"the order {'always' if True not in repeats else 'never'} changes between rounds, "
        f"which is a fixed rhythm: {rounds[:20]}"
    )


def _growth(call: Callable[[str], object], *, rounds: int = 5, marker: bool = True) -> float:
    """Time at the long length over time at the short one, both on the adversarial run."""
    return _growth_between(
        call,
        _adversarial_run(_GROWTH_LENGTHS[0], marker=marker),
        _adversarial_run(_GROWTH_LENGTHS[1], marker=marker),
        rounds=rounds,
    )


def test_the_dsn_scan_grows_linearly_in_line_length() -> None:
    """Containment is bought for a GROWTH property, and only a stopwatch can see that one.

    The structural guard above proves containment is written down. It cannot prove the containment is
    the one that matters, and a bound or an anchor in the wrong place would pass it while the scan
    stayed quadratic. This arm measures what an unauthenticated sender would actually pay for: at
    16 KB the shipped-before pattern cost 302 ms against 0.17 ms for the delimiter-headed one, and
    every extra doubling widened that gap fourfold, so one long delimiter-free run would have hung a
    worker on first deployment.

    THE POSITIVE CONTROL IS THE SHIPPED-BEFORE PATTERN, MEASURED IN THIS RUN ON THIS BOX, and it is
    the whole reason this test can fail. A timing assertion with no control passes on a fast machine
    whatever the patterns do -- which is the "green a different pattern bought" failure of this file's
    own docstring, one layer down and wearing a stopwatch.

    THE OTHER WAY THIS COULD GO VACUOUSLY GREEN is an input that never reaches the pattern: that is
    linear for a reason which has nothing to do with the fix. Two arms below close it, and NEITHER
    CARRIES A STOPWATCH, because "did the pass run" is a fact about the code that a clock can only
    infer. One reads which admission gates the marked run opens, and that the unmarked run opens none.
    The other counts which patterns one ``scrub_credentials`` call actually applies. A share of
    wall-clock cost stood beside them until it went red on a hosted runner; the comment above
    ``_PATTERN_APPLICATIONS`` is the record of that, and is the one place this file argues it.

    NEITHER ARM IS RUN AGAINST ``redact_log_line``, and that is a property of the surface rather than
    an omission. Its copy is ungated and scans every line either way, so no input distinguishes
    "reached the pattern" from "did not" there -- measured before #1547 at 429 ms with the marker
    against 516 ms without it, at 16 KB. Its linearity is covered by the growth subjects above.
    """
    before = re.compile(_SHIPPED_BEFORE_DSN)
    before_growth = _growth(lambda text: before.sub("x", text), rounds=2)
    assert before_growth > _MAX_GROWTH, (
        f"the shipped-before pattern grew only {before_growth:.1f}x across {_GROWTH_LENGTHS}, which "
        f"is under the {_MAX_GROWTH}x threshold. This box or this input is not exercising the scan, so "
        "the assertions below cannot fail and prove nothing -- fix the fixture, do not raise the bar."
    )

    # THE GATE-REJECT PATH IS A SUBJECT IN ITS OWN RIGHT, and it is the one that runs on nearly every
    # record: a line naming no credential word at all. It reaches `_ANY_HINT`'s substring sweeps (23
    # since BACKLOG #5545) and then returns, so nothing below it is exercised -- which is exactly why
    # it needs its own timed row rather than being inferred from the marked one. Without it a
    # regression that made that sweep pathological would have no timed coverage anywhere in this file.
    subjects: tuple[tuple[str, Callable[[str], object], bool], ...] = (
        (
            "support.redact._DSN_PASSWORD",
            lambda text: redact_mod._DSN_PASSWORD.sub("x", text),
            True,
        ),
        ("secretscrub._DSN_PASSWORD", lambda text: scrub_mod._DSN_PASSWORD.sub("x", text), True),
        ("secretscrub.scrub_credentials", scrub_credentials, True),
        ("support.redact.redact_log_line", redact_log_line, True),
        ("secretscrub.scrub_credentials (gate-reject path)", scrub_credentials, False),
    )
    for label, call, marker in subjects:
        ratio = _growth(call, marker=marker)
        assert ratio <= _MAX_GROWTH, (
            f"{label} grew {ratio:.1f}x for 8x the line length, over the {_MAX_GROWTH}x threshold. "
            f"Linear is {_GROWTH_LENGTHS[1] // _GROWTH_LENGTHS[0]}x and the pattern this replaced "
            f"measured {before_growth:.0f}x in this same run. A repetition in a scan prefix has lost "
            "its containment, or a new pattern brought a fresh one."
        )

    # THE GROWTH READINGS ARE ONLY EVIDENCE ABOUT THIS PASS IF THIS PASS IS WHAT RAN, and that splits
    # into two questions a single cross-input ratio used to answer as one. The first is which gates the
    # marked run opens, below. The second is which patterns then actually run, further down. Both are
    # structural; a third arm answered the second question with a stopwatch and is deleted, for the
    # reasons recorded once above _PATTERN_APPLICATIONS.
    longest = _GROWTH_LENGTHS[1]
    marked_run = _adversarial_run(longest, marker=True)
    folded = scrub_mod._gate_fold(marked_run)
    gates = _applied_gate_names(scrub_mod, "_run")
    assert "_DSN_HINT" in gates and len(gates) >= 6, (
        f"the gate derivation found {sorted(gates)} in secretscrub._run, which does not look like the "
        "per-pass gates. A hardcoded list here would assert less than it reads as asserting."
    )
    opened = tuple(
        sorted(name for name in gates if scrub_mod._admits(folded, getattr(scrub_mod, name)))
    )
    assert opened == ("_DSN_HINT",), (
        f"the marked adversarial run opens {opened} on secretscrub, not the DSN gate alone, so a "
        "second pass runs on this input and the growth readings above are not about this pattern. "
        "THE LIKELY CAUSE IS THE FIXTURE, NOT THE GATES: _adversarial_run spells its "
        "own prose ('upstream error ... host') and a credential word that is a substring of it opens "
        "a second gate. Change the fixture's wording, and only then look at _run."
    )
    assert not scrub_mod._admits(
        scrub_mod._gate_fold(_adversarial_run(longest, marker=False)), scrub_mod._ANY_HINT
    ), (
        "the unmarked run now names a credential word, so it no longer isolates the marker. The "
        "fixture has drifted -- fix the run, do not drop this assertion."
    )

    # THE SECOND QUESTION IS WHETHER THE PASS ACTUALLY RAN, AND IT IS A COUNT RATHER THAN A CLOCK. The
    # arm above reads which gates ADMIT; this one reads which patterns were APPLIED, and how often.
    # They are not the same reading, and the gap between them is the case the deleted share could only
    # ever report as an unattributed number: a pattern reached WITHOUT a gate admits nothing and still
    # walks every line. Asserting both, a disagreement names that case.
    #
    # DERIVED OVER THE WHOLE ENTRY PATH, NOT `_run` ALONE. `CREDENTIAL_SURFACES` pairs this module with
    # `_run` because that is where its patterns are APPLIED, which is the right domain for the
    # structural guard. This arm asks a different question -- what does one `scrub_credentials` CALL
    # touch -- so a pattern applied in the entry function above `_run` belongs to it too. Reading
    # `_run` alone would be this file's own failure 2, a domain narrower than the surface.
    #
    # THE ENTRY FUNCTION APPLIES NO PATTERN TODAY, so the union adds no name to the six and is a no-op
    # on this tree. It is here for the day that stops being true, which is the day reading `_run`
    # alone would start being wrong with nothing to report it. THE DERIVATION IS ONE LEVEL DEEP either
    # way -- it walks a function body for module-level names and does not follow calls -- so a pattern
    # applied inside a NEW helper that `_run` calls is outside this domain. That limit is shared with
    # the structural guard above, which derives the same way; widening it is one change for both.
    applied = _applied_pattern_names(scrub_mod, "_run") | _applied_pattern_names(
        scrub_mod, "scrub_credentials"
    )
    assert "_DSN_PASSWORD" in applied, (
        f"the pattern derivation found {sorted(applied)} across secretscrub.scrub_credentials and "
        "._run, and _DSN_PASSWORD is not among them. Either the pattern was renamed or it is no "
        "longer applied on this path; nothing below can be about it until that is resolved."
    )
    assert len(applied) >= 6, (
        f"the pattern derivation found only {sorted(applied)}, which does not look like the per-pass "
        "patterns. A hardcoded list here would assert less than it reads as asserting."
    )

    # POSITIVE CONTROL ON THE TWO INSTRUMENTS THIS ARM RUNS ON, because a zero from either is otherwise
    # indistinguishable from the code having stopped.
    #
    # FIRST THE METHOD LIST, AND THE DIRECTION OF THIS CHECK IS THE WHOLE OF IT. The failure that
    # matters is a name MISSING from the set: the recorder is then blind to that way of applying a
    # pattern, and the arm below reads a quiet zero it reports as the pass having stopped. So require
    # every public callable of the real type to be covered. The opposite direction -- a name in the set
    # that `re.Pattern` does not have -- is harmless, since it simply never fires, and checking it
    # would red on a stdlib method being removed, for a reason that has nothing to do with this
    # pattern. A misspelled member fails the check below anyway: the name it should have been is then
    # uncovered.
    public = [
        name
        for name in dir(re.Pattern)
        if not name.startswith("_") and callable(getattr(re.Pattern, name, None))
    ]
    # An empty or near-empty walk proves nothing, and "nothing uncovered" over it would pass. The
    # floor sits well under the real count on purpose: it catches a blind walk, and it must not red
    # on a stdlib method being added or removed.
    assert len(public) >= 5, f"re.Pattern showed only {sorted(public)} as public callables"
    uncovered = {name for name in public if name not in _PATTERN_APPLICATIONS}
    assert not uncovered, (
        f"re.Pattern applies a pattern to text through {sorted(uncovered)} and _PATTERN_APPLICATIONS "
        "does not name it, so the recorder below cannot see it fire. Add it rather than letting the "
        "reading narrow."
    )

    # Then the recorder, driven through the module global by a line that MUST match, so a broken swap
    # reds here rather than being read as "the pass stopped running" thirty lines down.
    control = _patterns_applied_during(
        scrub_mod,
        {"_DSN_PASSWORD"},
        lambda: scrub_mod._DSN_PASSWORD.sub("x", "postgres://user:pw@host"),
    )
    assert control == Counter({"_DSN_PASSWORD": 1}), (
        f"the recorder read {dict(control)} for one direct application of _DSN_PASSWORD through the "
        "module global. The swap or the counting is broken, so every reading below is about this "
        "fixture rather than about secretscrub."
    )

    ran = _patterns_applied_during(scrub_mod, applied, partial(scrub_credentials, marked_run))
    # The DSN gate opens two passes since BACKLOG #5386: the narrow pattern where it always ran, and
    # the widened reading after the labels. Both are behind that one gate, so both count here.
    assert ran == Counter({"_DSN_PASSWORD": 1, "_WIDE_DSN_PASSWORD": 1}), (
        f"one scrub_credentials call on the marked adversarial run applied {dict(ran)}, not "
        "the DSN gate's two passes once each, so the growth readings above are not about them alone. "
        "Read it this way. AN EMPTY reading means the pass stopped running at all. A COUNT ABOVE ONE "
        "means one pattern is now walked repeatedly per call. A SECOND NAME, while the gate arm above "
        f"still sees only {opened} open, means that pattern is reached with no gate in front of it -- "
        "a cost defect in _run or in scrub_credentials. A second name WITH a red on the gate arm is "
        "the fixture drifting instead; fix the run's wording, as that assertion says."
    )


#: Patterns whose case fold is scoped to an inline ``(?i:...)`` rather than set for the whole regex.
#: The set is exact, so scoping a fourth pattern is a deliberate edit that also lands in the guard.
SCOPED_CASE_FOLD_PATTERNS = ("_BEARER", "_CREDENTIAL_KV", "_KEY_MATERIAL")

#: Lines the fold guard below runs in four case spellings each. Built from the fixtures this file
#: already maintains, so it widens automatically as families and diagnostics are added, plus the
#: label shapes that only ``_BEARER``'s second alternation reaches.
_CASE_FOLD_CORPUS: tuple[str, ...] = (
    *(fam.line for fam in FAMILIES),
    *ORDINARY_DIAGNOSTICS,
    "upstream sent Authorization: Bearer sk-live-AbCdEf_1234-XYZ",
    "upstream sent Authorization: Basic sk-live-AbCdEf_1234-XYZ",
    "upstream sent Authorization: Digest sk-live-AbCdEf_1234-XYZ",
    "a.b.c.d.e.f.encryption_keys_retired=k1-Ret_A-01,k2-Ret_B-02",
    "a-b-c-d-e-f-private_key=pk-Priv_Key-33",
    "svc_client_secret='sc-V4ult_Val-44';UID=svc",
)


@pytest.mark.parametrize("name", SCOPED_CASE_FOLD_PATTERNS)
def test_a_scoped_case_fold_matches_exactly_what_a_global_one_would(name: str) -> None:
    """Scoping ``(?i)`` down to ``(?i:...)`` is an OPTIMIZATION, so it must change no match.

    Three patterns fold case on an alternation of literal keywords instead of on the whole regex,
    because a global fold also folds the scanned ``_LABEL_PREFIX`` class and costs 18 to 30 percent for
    nothing. The reasoning and the numbers are on ``_BEARER`` in the module.

    THE CONTROL IS THE PATTERN'S OWN SOURCE RECOMPILED WITH ``re.IGNORECASE``, which is the thing the
    scoped form is claiming to be equivalent to. That makes this a structural guard rather than an
    enumeration: it covers every ``(?i:...)`` site at once -- ``_BEARER`` has TWO, and its second one
    is the load-bearing auth-scheme group -- and it covers the fourth site the day someone adds one.
    Nine hand-picked spellings would cover only the sites that exist today.

    THE HAZARD IT EXISTS FOR IS A PARTIAL EDIT. With one global flag, the fold could not be half
    removed. As a local token repeated per alternation, a tidy-up can drop it from one site and leave
    the others, and the shipped fixtures cannot see that: the family covering the auth-scheme line
    declares ``_AUTH_SCHEME`` alongside ``_BEARER``, so it stays green on the other pattern's work --
    this file's own "green a DIFFERENT pattern bought" failure, one layer down.
    """
    scoped: re.Pattern[str] = getattr(redact_mod, name)
    globally_folded = re.compile(scoped.pattern, re.IGNORECASE)

    # Positive control: a corpus that never exercises a case difference would make this vacuous.
    assert any(line != line.upper() for line in _CASE_FOLD_CORPUS)

    for line in _CASE_FOLD_CORPUS:
        for variant in (line, line.upper(), line.lower(), line.title()):
            assert [(m.span(), m.group(1)) for m in scoped.finditer(variant)] == [
                (m.span(), m.group(1)) for m in globally_folded.finditer(variant)
            ], (
                f"{name}: the scoped (?i:...) does not match what a global (?i) would, on {variant!r}. "
                "A fold has been dropped from one alternation, or added to a span that changes a match."
            )


@pytest.mark.parametrize("scheme", ("bearer", "Bearer", "basic", "Basic", "digest", "Digest"))
def test_the_bearer_pattern_folds_case_on_the_auth_scheme_word(
    scheme: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``_BEARER``'s optional ``(?:bearer|basic|digest)\\s+`` group must consume the auth scheme.

    THIS IS NOT THE FOLD GUARD -- ``test_a_scoped_case_fold_matches_exactly_what_a_global_one_would``
    is, and it covers this group's ``(?i:...)`` along with every other. This one covers what an
    equivalence check structurally cannot: DELETING the scheme group leaves the scoped and the globally
    folded spellings equivalent to each other, and leaks the credential. Without the group, ``\\S+``
    matches the scheme WORD rather than the token, so "Authorization: Bearer <tok>" redacts "Bearer"
    and prints <tok>. That is BACKLOG #1183's original defect.

    NOTHING ELSE IN THIS FILE CAN SEE THAT EITHER. ``authorization_bearer_header`` declares
    ``_AUTH_SCHEME`` beside ``_BEARER``, so it stays green on the other pattern's work -- this file's
    own "green a DIFFERENT pattern bought" failure, one layer down. So ``_AUTH_SCHEME`` is disabled
    here and ``_BEARER`` has to do the whole job alone.

    ONE LOWERCASE AND ONE CAPITALISED SPELLING PER SCHEME WORD, and each pair has a job: the lowercase
    proves the word is still IN the alternation, the capitalised proves the group folds. Further
    spellings of the same word (BEARER, BeArEr) cannot fail independently of the pair, so they would be
    one case wearing three names.
    """
    monkeypatch.setattr(redact_mod, "_AUTH_SCHEME", NEVER_MATCHES)
    secret = "sk-live-AbCdEf_1234-XYZ"
    out = redact_log_line(f"upstream sent Authorization: {scheme} {secret}")
    assert secret not in out, (
        f"{scheme}: the credential survived _BEARER with _AUTH_SCHEME disabled, so the scheme group is "
        f"not folding case -- it matched the scheme word as the value instead. Got {out!r}"
    )
    assert REDACTION_PLACEHOLDER in out, f"{scheme}: nothing was marked redacted -- got {out!r}"


#: A sentinel carrying a hyphen AND an underscore, so ``_LONG_B64`` cannot reach it. Without that the
#: derived test below would score a name as covered on the strength of the backstop sweep -- the exact
#: false green this file was built to make impossible. The property is ASSERTED in the derived test
#: rather than only claimed here, the same way the Family sentinels are checked above.
_REGISTRY_SENTINEL = "zz-Sekr3t_Val-99"


def _engine_credential_settings() -> set[str]:
    """Every setting name the ENGINE classifies as a credential, read from the engine.

    Two registries, because the engine keeps two and they do not agree:
    ``config/wiring.py::_SECRET_SETTING_KEYS`` is the connector-settings set ``/metadata`` redacts, and
    ``config/settings.py::_FILE_SECRET_KEYS`` is the service-settings set that must live in the
    environment rather than the config file. ``encryption_key``, ``encryption_keys_retired``,
    ``ad_bind_password``, ``oidc_client_secret`` and ``email_password`` are in the second and not the
    first, so reading either one alone is a domain narrower than the engine's own belief."""
    from messagefoundry.config.settings import _FILE_SECRET_KEYS
    from messagefoundry.config.wiring import _SECRET_SETTING_KEYS

    return set(_SECRET_SETTING_KEYS) | {key for _section, key in _FILE_SECRET_KEYS}


def test_every_engine_credential_setting_is_redacted_or_excluded() -> None:
    """THE VOCABULARY IS DERIVED FROM THE ENGINE, NOT HAND-CHOSEN HERE (BACKLOG #1475).

    Before this guard, ``support/redact.py`` picked its credential words by hand. That is the
    narrow-domain defect ``test_connection_factory_redaction_domain.py`` records failing five times on
    the sibling surface, and it fails silently in the one direction that matters: a credential setting
    the redactor cannot see does not error, it just prints.

    So the domain is read from the engine's own two registries, and every name in it must be either
    redacted by ``redact_log_line`` or carry a reason in :data:`EXCLUDED_FROM_REDACTION`.

    Measured 2026-09-06 on the merged tree, with ``_SECRET_SETTING_KEYS | _FILE_SECRET_KEYS`` at 30
    names: 27 survived verbatim before the snake_case label prefix, 11 after it, and 6 after the
    key-material pattern -- and those 6 are the whole of the username class, which is out on the
    grounds recorded above the table.

    THE ASSERTION IS TWO-SIDED ON PURPOSE. A one-sided "everything leaked is excused" version goes
    green forever once the table is wide enough, and an exclusion that has quietly become false is a
    worse record than no record: it tells a reader the engine leaks something it now scrubs."""
    names = _engine_credential_settings()

    # Positive control on the derivation itself. A registry import that silently returned an empty or
    # tiny set would make every assertion below vacuously true.
    assert len(names) >= 25, (
        f"the engine's credential registry read as {sorted(names)} -- too small"
    )

    # And on the sentinel: were it reachable by the long-base64 sweep, every name below would score as
    # covered on the backstop's work rather than on its own pattern's.
    assert not redact_mod._LONG_B64.search(_REGISTRY_SENTINEL), (
        f"{_REGISTRY_SENTINEL!r} is reachable by the long-base64 sweep, so this test would measure the "
        "backstop instead of the credential patterns -- give it a hyphen and an underscore"
    )

    leaked = {
        name
        for name in names
        if _REGISTRY_SENTINEL
        in redact_log_line(f"connect failed {name}={_REGISTRY_SENTINEL} for endpoint")
    }

    unexplained = leaked - set(EXCLUDED_FROM_REDACTION)
    assert not unexplained, (
        "the engine classifies these settings as credentials, but redact_log_line prints their values "
        f"verbatim and no reason is recorded for it: {sorted(unexplained)}. A support bundle and GET "
        "/logs/tail both pass through this module, so a hole lands on both. Either widen the module or "
        "add the name to EXCLUDED_FROM_REDACTION with the reason it is deliberately out."
    )

    stale = set(EXCLUDED_FROM_REDACTION) - leaked
    assert not stale, (
        f"EXCLUDED_FROM_REDACTION excuses these, but redact_log_line already redacts them: "
        f"{sorted(stale)}. A stale exclusion is a false record -- it tells a reader the engine leaks "
        "something it does not. Remove the entry."
    )

    # And the table must not invent a name. An entry outside the registry is excusing nothing, and it
    # would survive the registry dropping the setting entirely.
    unknown = set(EXCLUDED_FROM_REDACTION) - names
    assert not unknown, (
        f"EXCLUDED_FROM_REDACTION names settings the engine's registries do not carry: "
        f"{sorted(unknown)}. The table must excuse real names, or it excuses nothing."
    )


def test_the_excluded_settings_are_the_username_class_the_engine_itself_names() -> None:
    """The exclusion is a CLASS THE ENGINE ALREADY NAMES, not a list of whatever happened to leak.

    Pinned separately from the derived test because the two fail for different reasons: that one dies
    if the domain regresses, this one dies if the exclusion drifts off the class the ruling covers.
    Nothing but a username is excusable here -- a password, token or key that ends up in this table is
    a hole being annotated rather than fixed, and it would pass the derived test above.

    MEMBERSHIP, NOT A SUBSTRING, AND THE DIFFERENCE IS THE WHOLE ASSERTION.
    ``wiring._NON_ROTATABLE_SECRET_SETTING_KEYS`` is the engine's own statement of exactly this class
    -- its docstring calls it the single source of truth for "settings keys that are IDENTIFIERS
    (usernames), not rotatable credentials" -- and measured 2026-09-06 it is character-for-character
    this table's key set. An earlier version of this test asked ``"user" in name`` instead, which
    ACCEPTS ``db_user_password``, ``user_token`` and ``superuser_api_key``: a future maintainer could
    excuse a leaked password by writing a username reason beside it and pass both guards. That is the
    falsely-accepting checker this test exists to be, so it reads the engine's set."""
    from messagefoundry.config.wiring import _NON_ROTATABLE_SECRET_SETTING_KEYS

    assert set(EXCLUDED_FROM_REDACTION) == set(_NON_ROTATABLE_SECRET_SETTING_KEYS), (
        "the settings this module deliberately does not redact must be exactly the identifier class "
        "the engine names in _NON_ROTATABLE_SECRET_SETTING_KEYS. Excused here but not there: "
        f"{sorted(set(EXCLUDED_FROM_REDACTION) - set(_NON_ROTATABLE_SECRET_SETTING_KEYS))}; named "
        f"there but redacted here: {sorted(set(_NON_ROTATABLE_SECRET_SETTING_KEYS) - set(EXCLUDED_FROM_REDACTION))}"
    )
    for name, reason in EXCLUDED_FROM_REDACTION.items():
        assert reason.startswith("username class:"), f"{name}: reason does not state the class"


def test_the_key_material_pattern_spares_the_engines_non_secret_siblings() -> None:
    """The five names #1475 widened onto have non-secret siblings one word away.

    The reason literal alternates were chosen over a general rule is stated ONCE, on ``_KEY_MATERIAL``
    in ``messagefoundry/support/redact.py``; this asserts the property that argument turns on rather
    than restating it. ``intake_api_key_header`` is the sharpest case, and this test pins WHY it
    survives -- the engine does not classify it as a credential -- where ORDINARY_DIAGNOSTICS pins only
    that the line comes back unchanged.

    THE SENTINEL VALUES DIFFER FROM THE FAMILY FIXTURES ON PURPOSE. These lines are bare
    ``label=value`` with no surrounding words, so they also cover start-of-string anchoring, which no
    Family line reaches."""
    from messagefoundry.config.wiring import _SECRET_SETTING_KEYS

    assert "intake_api_key_header" not in _SECRET_SETTING_KEYS  # the engine's own classification
    for sibling in ("intake_api_key_header", "private_key_file", "encryption_key_ref"):
        line = f"{sibling}=nonsecret-value_01 in use"
        assert redact_log_line(line) == line, f"{sibling} was eaten by the key-material pattern"

    # And the targets themselves must still go. Assert the VALUE IS ABSENT, not merely that a
    # placeholder appeared: a value class narrowed to stop at "-" leaves the secret's tail on the line
    # beside a placeholder, which a placeholder-only assertion reports as a pass.
    for target in (
        "private_key",
        "smart_private_key",
        "encryption_key",
        "encryption_keys_retired",
        "intake_api_key_next",
    ):
        out = redact_log_line(f"{target}=km-K3y_Mat-77")
        assert "km-K3y_Mat-77" not in out, f"{target}: the value survived -- got {out!r}"
        assert REDACTION_PLACEHOLDER in out, f"{target}: nothing was marked redacted -- got {out!r}"


def test_redactor_is_the_backstop_for_both_named_surfaces() -> None:
    """The support archive and the log-tail route both go through this module, so a hole lands twice.

    Asserted by reading the two sources rather than by trusting the docstrings, so moving either call
    off the shared redactor reds this test instead of quietly halving the coverage."""
    pkg = pathlib.Path(redact_mod.__file__).resolve().parent.parent
    bundle = (pkg / "support" / "bundle.py").read_text(encoding="utf-8")
    api = (pkg / "api" / "app.py").read_text(encoding="utf-8")
    assert "from messagefoundry.support.redact import redact_log_text" in bundle
    # redact_log_record applies redact_log_line to each piece of a line (vault BACKLOG #2563);
    # tests/test_log_tail_line_split.py pins that it redacts exactly what redact_log_line does.
    assert "from messagefoundry.support.redact import redact_log_record" in api


# --- the admission gate admits every character (?i) reads as a keyword letter -----------------------
#
# Why the gate needs a fold table at all is stated once, on ``secretscrub._GATE_FOLDS``. These tests
# drive the interpreter's own fold set, found by scanning, rather than the table under test.

#: The value every fold-character line carries. Synthetic.
_FOLD_VALUE = "Zq7-F0ld_Val-31"


def _gated_keywords() -> tuple[str, ...]:
    """Every word any per-pass gate in ``secretscrub._run`` keys on, read from the gates themselves
    so a gate added to ``_run`` widens this corpus without an edit here. Some words (``bearer``,
    ``pwd``, ``://``) hold none of the folded letters and so yield no line."""
    gates = _applied_gate_names(scrub_mod, "_run")
    assert "_CREDENTIAL_HINT" in gates and len(gates) >= 6, sorted(gates)
    # The key-block gate (BACKLOG #5550) keys on a marker, not a label with a value after it, so
    # its fold lines are built by ``test_the_key_block_gate_admits_a_marker_spelled_with_a_fold``.
    gates.discard("_KEY_BLOCK_HINT")
    return tuple(sorted({word for name in gates for word in getattr(scrub_mod, name)}))


def test_the_key_block_gate_admits_a_marker_spelled_with_a_fold() -> None:
    """A BEGIN marker spelled with a character ``(?i)`` reads as an ASCII letter is still a marker
    the key-block pass matches, so the gate must admit it and the body must be masked."""
    for fold in (chr(0x0130), chr(0x0131)):
        body = b64_run(7, 8)
        line = "\n".join(
            (
                pem_marker(f"BEG{fold}N", f"RSA PR{fold}VATE KEY"),
                body,
                pem_marker("END", "RSA PRIVATE KEY"),
            )
        )
        assert scrub_mod._run(line, CREDENTIAL_PLACEHOLDER, None) == scrub_credentials(line)
        assert body not in scrub_credentials(line), ascii(line)


@cache
def _measured_letter_folds() -> dict[str, str]:
    """Every non-ASCII character Python's case-insensitive matching reads as an ASCII letter, mapped to
    that letter. Found by scanning every code point above ASCII, so it reports what THIS interpreter
    does rather than what anybody remembers."""
    every_char = "".join(chr(cp) for cp in range(0x80, 0x110000))
    found: dict[str, str] = {}
    for match in re.finditer("(?i)[a-z]", every_char):
        char = match.group()
        found[char] = next(
            letter for letter in string.ascii_lowercase if re.fullmatch("(?i)" + letter, char)
        )
    return found


def _fold_lines(folds: dict[str, str]) -> list[str]:
    """Lines whose credential label carries fold characters, each with :data:`_FOLD_VALUE` as the
    value. At least: one line per keyword, case spelling, fold character and position of its letter;
    one with every such position replaced; and, per keyword, one MIXED line with a fold character for
    every letter that has one (rotating where a letter has several), written as a snake_case label
    with a ``:`` separator."""
    by_letter: dict[str, list[str]] = {}
    for char, letter in folds.items():
        by_letter.setdefault(letter, []).append(char)
    lines: list[str] = []
    for word in _gated_keywords():
        for spelling in (word, word.upper()):
            for char, letter in folds.items():
                spots = [i for i, c in enumerate(spelling) if c.lower() == letter]
                labels = [spelling[:i] + char + spelling[i + 1 :] for i in spots]
                if len(spots) > 1:
                    labels.append("".join(char if c.lower() == letter else c for c in spelling))
                lines.extend(f"connect failed {label}={_FOLD_VALUE} for svc" for label in labels)
        used: Counter[str] = Counter()
        mixed = []
        for c in word:
            options = by_letter.get(c)
            mixed.append(options[used[c] % len(options)] if options else c)
            used[c] += 1
        if "".join(mixed) != word:
            lines.append(f"connect failed svc_{''.join(mixed)}: {_FOLD_VALUE} for svc")
    return lines


def _through_write_time_filters(line: str) -> tuple[str, str, bool]:
    """``line`` after :class:`CredentialScrubFilter` alone; after the whole chain
    ``_install_phi_filters`` puts on every handler, in production order (the chain NSSM's stdout
    capture and the off-box forwarder read); and whether the value was still on the record when the
    chain reached ``CredentialScrubFilter``. The last one is how the caller tells a chain green this
    filter earned from one an earlier filter bought."""
    alone = logging.LogRecord("mefor.test", logging.ERROR, __file__, 1, line, None, None)
    assert CredentialScrubFilter().filter(alone)
    handler = logging.NullHandler()
    _install_phi_filters(handler)
    chained = logging.LogRecord("mefor.test", logging.ERROR, __file__, 1, line, None, None)
    reached = False
    for handler_filter in handler.filters:
        assert isinstance(handler_filter, logging.Filter)
        if isinstance(handler_filter, CredentialScrubFilter):
            reached = _FOLD_VALUE in chained.getMessage()
        handler_filter.filter(chained)
    return alone.getMessage(), chained.getMessage(), reached


def test_the_gate_fold_table_holds_every_character_case_insensitive_matching_reads_as_a_letter() -> (
    None
):
    """``_GATE_FOLDS`` must hold every character the scan finds, each with the right letter.

    A character missing from the table is one the gate may refuse while a ``(?i)`` pattern behind it
    would match. That is the one direction a gate must never fail in. The table may hold more than the
    scan finds; extra entries only admit more lines, which is free."""
    measured = _measured_letter_folds()
    # The scan must find something, or it proves nothing. These four are what it found when the table
    # was written. The message is ASCII, so a cp1252 console can print the failure.
    expected = {0x0130, 0x0131, 0x017F, 0x212A}
    found = {ord(c) for c in measured}
    assert expected <= found, f"the scan found {sorted(f'U+{cp:04X}' for cp in found)}"
    # The same floor, counted on the mapping the absence assertion below walks.
    assert len(measured) >= len(expected), f"the scan found only {len(measured)} fold character(s)"
    table = dict(scrub_mod._GATE_FOLDS)
    missing = {
        f"U+{ord(c):04X}->{letter}" for c, letter in measured.items() if table.get(c) != letter
    }
    assert not missing, f"the gate fold table lacks {sorted(missing)}"


def test_the_gate_admits_every_keyword_spelled_with_a_fold_character() -> None:
    """Every keyword, spelled with fold characters, must lose its value on ``scrub_credentials``, on
    ``CredentialScrubFilter`` alone and on the production filter chain. The gated pass must also
    equal the ungated one.

    The ungated ``_run`` must redact each line first, so there IS something for the gate to be wrong
    about. ``test_the_old_gate_fails_the_fold_character_test`` is the control showing this test can
    fail."""
    lines = _fold_lines(_measured_letter_folds())
    assert lines, "the corpus is empty, so this test proves nothing"
    failures: list[str] = []
    for line in lines:
        if _FOLD_VALUE in scrub_mod._run(line, CREDENTIAL_PLACEHOLDER, None):
            failures.append(f"ungated pattern misses {ascii(line)}")
        if scrub_credentials(line) != scrub_mod._run(line, CREDENTIAL_PLACEHOLDER, None):
            failures.append(f"the gate changed the result on {ascii(line)}")
        alone, chained, reached = _through_write_time_filters(line)
        if _FOLD_VALUE in alone:
            failures.append(f"CredentialScrubFilter printed the value on {ascii(line)}")
        if _FOLD_VALUE in chained:
            failures.append(f"the production filter chain printed the value on {ascii(line)}")
        # The chain arm is ARMED for the characters this fix is about. An earlier filter may remove
        # some other values first (CredentialQueryScrubFilter takes a bare ``token=``), but a U+0130
        # or U+0131 line must reach CredentialScrubFilter with its value, or the chain green above
        # says nothing about the gate.
        if (chr(0x0130) in line or chr(0x0131) in line) and not reached:
            failures.append(f"an earlier filter removed the value first on {ascii(line)}")
    assert not failures, "\n".join(failures)


def test_the_old_gate_fails_the_fold_character_test(monkeypatch: pytest.MonkeyPatch) -> None:
    """The positive control. With the fold table emptied, the gate is ``casefold`` alone, which is
    what shipped before, and some lines must then leak. Every line that leaks must carry U+0130 or
    U+0131: ``casefold`` handles the other fold characters by itself. Not every such line leaks,
    because some still hold a shorter keyword the old gate admits."""
    monkeypatch.setattr(scrub_mod, "_GATE_FOLDS", ())
    leaked = [
        line
        for line in _fold_lines(_measured_letter_folds())
        if _FOLD_VALUE in scrub_credentials(line)
    ]
    assert leaked, "emptying the fold table leaked nothing, so the fold test cannot fail"
    assert all(chr(0x0130) in line or chr(0x0131) in line for line in leaked), [
        ascii(line) for line in leaked
    ]


# --- a plain value must not run on into a LATER quoted label ----------------------------------------
#
# A plain value class ran across a separator into a later credential label and ended at that label's
# opening quote. The later pattern never saw its label, so the quoted value printed. Measured on both
# copies at 50a4a3dccb, in plain ASCII. Why the fix stops only before a QUOTE, and where in the label it
# stops, is stated once, on ``_NOT_BEFORE_QUOTED_LABEL`` in ``messagefoundry/secretscrub.py``.

#: The patterns whose plain value class carries the stop, in both modules.
_STOPPED_PATTERNS = ("_MEFOR_SECRET", "_BEARER", "_AUTH_SCHEME", "_CREDENTIAL_KV", "_KEY_MATERIAL")

#: The three shapes the finding was filed with, and a fourth for ``_AUTH_SCHEME``: the line, every
#: value piece that must not print, and the labels that must stay visible so a reader can tell which
#: credentials were there.
SWALLOW_EXAMPLES: tuple[tuple[str, tuple[str, ...], tuple[str, ...]], ...] = (
    (
        'connect failed api_token=tk-Sw_A-61;password="pw-Sw_B-62 pw-Sw_C-63" for svc',
        ("tk-Sw_A-61", "pw-Sw_B-62", "pw-Sw_C-63"),
        ("api_token=", "password="),
    ),
    (
        'connect failed session=ss-Sw_D-64;private_key="pk-Sw_E-65 pk-Sw_F-66" for svc',
        ("ss-Sw_D-64", "pk-Sw_E-65", "pk-Sw_F-66"),
        ("session=", "private_key="),
    ),
    (
        'connect failed pwd=pw-Sw_G-67:password="pw-Sw_H-68 pw-Sw_I-69" for svc',
        ("pw-Sw_G-67", "pw-Sw_H-68", "pw-Sw_I-69"),
        ("pwd=", "password="),
    ),
    (
        # _AUTH_SCHEME's value class carries the stop too. The bearer token is TWO characters on
        # purpose: asked of the stopped run "q7:" instead of the lookahead, the four-character floor
        # would fail, the scheme would not match, and "q7" would print.
        'retrying with Bearer q7:password="pw-Au_B-72 pw-Au_C-73" now',
        ("q7", "pw-Au_B-72", "pw-Au_C-73"),
        ("password=",),
    ),
)

#: The generated family: a first label from every family, each separator the finding named, then a
#: second label from every family with a quoted value holding a space. Underscored labels are in both
#: positions on purpose; ``client_secret`` after a separator is the shape a stop at the keyword missed.
_SWALLOW_FIRST_LABELS = (
    "password",
    "pwd",
    "client_secret",
    "api_token",
    "session",
    "authorization",
    "private_key",
    "encryption_keys_retired",
    "MEFOR_STORE_PW",
)
#: The separators the finding named, plus "-" and "_", the two that pin the residual's other forms.
_SWALLOW_SEPARATORS = (";", "&", ",", ":", "=", "|", ".", "-", "_")
_SWALLOW_SECOND_LABELS = (
    "password",
    "ad_bind_password",
    "secret",
    "token",
    "api_key",
    "bearer_token",
    "private_key",
    "intake_api_key_next",
    "MEFOR_VALUE_PW",
)
_SWALLOW_VALUES = ("fv-Fst_V-01", "sv-Snd_A-02", "sv-Snd_B-03")


def _swallow_family_cases() -> list[tuple[str, str, str, str]]:
    """``(first label, separator, second label, line)`` for every member of the family."""
    first_value, second_head, second_tail = _SWALLOW_VALUES
    return [
        (
            first,
            sep,
            second,
            f"connect failed {first}={first_value}{sep}{second}={q}{second_head} {second_tail}{q}"
            " for svc",
        )
        for first in _SWALLOW_FIRST_LABELS
        for sep in _SWALLOW_SEPARATORS
        for second in _SWALLOW_SECOND_LABELS
        for q in ("'", '"')
    ]


def _swallow_family() -> list[str]:
    return [line for _first, _sep, _second, line in _swallow_family_cases()]


#: The pattern that reads each family label.
_LABEL_FAMILY = {
    **dict.fromkeys(
        ("password", "pwd", "client_secret", "ad_bind_password", "secret"), "_CREDENTIAL_KV"
    ),
    **dict.fromkeys(
        ("api_token", "session", "authorization", "token", "api_key", "bearer_token"), "_BEARER"
    ),
    **dict.fromkeys(
        ("private_key", "encryption_keys_retired", "intake_api_key_next"), "_KEY_MATERIAL"
    ),
    **dict.fromkeys(("MEFOR_STORE_PW", "MEFOR_VALUE_PW"), "_MEFOR_SECRET"),
}


def _is_known_residual(first: str, sep: str, second: str) -> bool:
    """The family shapes the stop leaves open, stated in ``secretscrub``'s RESIDUALS.

    * A second label of the SAME family glued on by "_", or whose keyword carries an underscored
      prefix after "." or "-". The stop lands on the keyword, and the pass cannot resume after "_".
    * A ``MEFOR_`` name glued on by "_", of any family. ``_MEFOR_SECRET`` needs a ``\\b`` there, so
      no pattern reads it as a label at all, then or now."""
    same = _LABEL_FAMILY[first] == _LABEL_FAMILY[second]
    if sep == "_":
        return same or second.startswith("MEFOR_")
    return sep in ".-" and same and second in ("ad_bind_password", "bearer_token")


def _is_known_bundle_residual(sep: str, second: str) -> bool:
    """The part of :func:`_is_known_residual` that ``redact_log_line`` still prints: a ``MEFOR_``
    name glued on by "_". Its second credential layer (BACKLOG #2694) closes the same-family shapes,
    because it runs on the text after the first layer's placeholder, where the second label now
    starts a piece of its own. Nothing reads ``X_MEFOR_...`` as a label in either layer."""
    return sep == "_" and second.startswith("MEFOR_")


#: Every surface the stop protects: the write-time pass, the handler filter that calls it, and the
#: read-time bundle redactor.
_SWALLOW_SURFACES: tuple[tuple[str, Callable[[str], str]], ...] = (
    ("scrub_credentials", scrub_credentials),
    ("CredentialScrubFilter", _write_time_filtered),
    ("redact_log_line", redact_log_line),
)


@pytest.mark.parametrize(
    "example",
    SWALLOW_EXAMPLES,
    ids=("token-then-password", "session-then-key", "pwd-then-password", "bearer-then-password"),
)
def test_a_plain_value_does_not_swallow_a_later_quoted_label(
    example: tuple[str, tuple[str, ...], tuple[str, ...]],
) -> None:
    """No value piece prints, and both labels stay visible, on every surface."""
    line, values, labels = example
    assert values, f"no value pieces to look for in {line!r}, so the scan checks nothing"
    assert labels, f"no labels to keep in {line!r}, so the swallow scan checks nothing"
    for surface, apply in _SWALLOW_SURFACES:
        out = apply(line)
        printed = [value for value in values if value in out]
        assert not printed, f"{surface}: {printed} printed -- got {out!r}"
        hidden = [label for label in labels if label not in out]
        assert not hidden, f"{surface}: the labels {hidden} were swallowed -- got {out!r}"


def test_no_two_label_line_prints_either_value() -> None:
    """The generated family, every line on every surface: neither value may print, except on the one
    residual shape, and that one must still print. TWO-SIDED, so the residual can neither grow nor be
    closed without this test being edited to say so."""
    cases = _swallow_family_cases()
    assert len(cases) == 9 * 9 * 9 * 2
    write_time_residual = {
        line for first, sep, second, line in cases if _is_known_residual(first, sep, second)
    }
    bundle_residual = {
        line for first, sep, second, line in cases if _is_known_bundle_residual(sep, second)
    }
    assert bundle_residual < write_time_residual, "the bundle residual must be a strict subset"
    for surface, apply in _SWALLOW_SURFACES:
        residual = bundle_residual if apply is redact_log_line else write_time_residual
        assert residual, f"{surface}: the residual predicate matched nothing, so half is vacuous"
        printed = {
            line
            for _first, _sep, _second, line in cases
            if any(value in apply(line) for value in _SWALLOW_VALUES)
        }
        unexpected = sorted(printed - residual)
        assert not unexpected, f"{surface}: {len(unexpected)} lines printed, first {unexpected[:3]}"
        closed = sorted(residual - printed)
        assert not closed, (
            f"{surface}: the residual no longer prints on {closed[:3]}. Good news -- update "
            "_is_known_residual and secretscrub's RESIDUALS comment to say it is closed."
        )


def _without_the_stop(module: ModuleType) -> dict[str, re.Pattern[str]]:
    """``module``'s stopped patterns rebuilt with the stop cut out of their source.

    What remains is each plain class as it was before the stop, beside the quoted and braced forms.
    So this is the pre-fix value behaviour for the swallow shapes, which is what a positive control
    for them needs. Each source must CONTAIN the stop, or the cut changed nothing and proves nothing."""
    rebuilt: dict[str, re.Pattern[str]] = {}
    for name in _STOPPED_PATTERNS:
        pattern: re.Pattern[str] = getattr(module, name)
        source = pattern.pattern
        assert module._NOT_BEFORE_QUOTED_LABEL in source, f"{module.__name__}.{name} has no stop"
        assert module._NOT_AT_QUOTED_LABEL in source, f"{module.__name__}.{name} has no first stop"
        source = source.replace(module._NOT_BEFORE_QUOTED_LABEL, "")
        source = source.replace(module._NOT_AT_QUOTED_LABEL, "")
        rebuilt[name] = re.compile(source, pattern.flags)
    return rebuilt


def _patched_without_the_stop(monkeypatch: pytest.MonkeyPatch) -> None:
    for module in (scrub_mod, redact_mod):
        for name, pattern in _without_the_stop(module).items():
            monkeypatch.setattr(module, name, pattern)


def test_the_swallow_tests_fail_without_the_stop(monkeypatch: pytest.MonkeyPatch) -> None:
    """THE POSITIVE CONTROL. With the stop cut out of both copies, every example must print a value
    on every surface, and so must most of the family. Otherwise the two tests above cannot fail."""
    _patched_without_the_stop(monkeypatch)
    for line, values, _labels in SWALLOW_EXAMPLES:
        for surface, apply in _SWALLOW_SURFACES:
            out = apply(line)
            assert any(value in out for value in values), f"{surface}: {line!r} did not leak"
    leaked = [
        line
        for line in _swallow_family()
        if any(value in scrub_credentials(line) for value in _SWALLOW_VALUES)
    ]
    # Measured 2026-10-04: every line whose first label's class does not already stop at the
    # separator. A floor rather than the exact count, so a later widening of a terminator set does not
    # red this for the wrong reason; it is far above zero, which is the property that matters.
    assert len(leaked) >= 500, f"only {len(leaked)} family lines leaked without the stop"


# --- BACKLOG #2966: a plain value running on into a later braced password --------------------------
#
# A plain value ran on over a later ``_CREDENTIAL_KV`` label and stopped at the space inside its
# braces, so the braced value's tail printed. Why the value now takes that label up to the closer and
# writes the tail back masked, and which shapes are left, is stated once, on ``_BRACED_RUN_ON`` in
# ``messagefoundry/secretscrub.py``.

#: The braced value's two words. Synthetic. The first, before the space, holds "-" and "_", so the
#: bundle's long-base64 sweep cannot be what hides it; the second is the tail, and holds only lower
#: case letters, because a tail holding anything else is refused and prints as before.
_BRACED_WORDS = ("bv-br_a-71", "bvbrbwq")

#: The five shapes the row was measured on: a ``MEFOR_`` value, a ``MEFOR_`` DSN, and the token,
#: session and api_key labels, each then ``;PWD=`` with a braced value holding a space.
BRACED_AFTER_PLAIN = tuple(
    f"connect failed {first}={value};PWD={{{_BRACED_WORDS[0]} {_BRACED_WORDS[1]}}} for svc"
    for first, value in (
        ("MEFOR_X", "bv-Fst_0-70"),
        ("MEFOR_STORE_DSN", "Server=h"),
        ("token", "bv-Fst_0-70"),
        ("session", "bv-Fst_0-70"),
        ("api_key", "bv-Fst_0-70"),
    )
)


@pytest.mark.parametrize(
    "line", BRACED_AFTER_PLAIN, ids=("mefor", "mefor-dsn", "token", "session", "api-key")
)
def test_a_plain_value_does_not_print_a_later_braced_password(line: str) -> None:
    """No word of the braced value prints on any surface, and the first label stays visible.

    The installed chain is not one of these surfaces: its query filter still prints the tail on the
    ``token=`` line, before this pass runs. That half is the query filter's own."""
    first = line.split()[2].split("=")[0]
    # Each "-" or "_" piece of the words, not the whole words, so a tail printed in part counts.
    pieces = {piece for word in _BRACED_WORDS for piece in re.split(r"[-_]", word)}
    # The five pieces are "bv", "br", "a", "71" and "bvbrbwq"; an empty set would pass the absence below.
    # Top level, not inside the loop, so the lint counts it as having run.
    assert len(pieces) >= 5, pieces
    for surface, apply in _SWALLOW_SURFACES:
        out = apply(line)
        printed = sorted(
            piece
            for piece in pieces
            if re.search(rf"(?<![A-Za-z0-9]){piece}(?![A-Za-z0-9])", out) and piece not in first
        )
        assert not printed, f"{surface}: {printed} printed -- got {out!r}"
        assert f"{first}=" in out, f"{surface}: the label {first} was lost -- got {out!r}"


def test_the_braced_tail_is_written_back_masked_with_its_closer() -> None:
    """The tail keeps its spaces and closer, and each of its letters is masked to "x". Pinned exactly, on both copies and the store path."""
    assert scrub_credentials("MEFOR_X=a;PWD={pp ww}") == "MEFOR_X=<redacted> xx}"
    assert scrub_credentials("token=a;PWD={pp w  ab} tail") == "token=<redacted> x  xx} tail"
    assert redact_log_line("MEFOR_X=a;PWD={pp ww}") == f"MEFOR_X={REDACTION_PLACEHOLDER} xx}}"
    assert _store_detail("MEFOR_X=a;PWD={pp ww}") == f"MEFOR_X={REDACTION_PLACEHOLDER} xx}}"


def _without_the_braced_run_on(module: ModuleType) -> dict[str, re.Pattern[str]]:
    """``module``'s stopped patterns with the braced stop and run-on cut out. That is not the plain
    classes as they stood before BACKLOG #2966: the fast path still refuses a "{". It is enough for the
    braced shapes, which hold none in front of the label. Each source must hold both fragments, or the
    cut proves nothing."""
    never = NEVER_MATCHES.pattern
    rebuilt: dict[str, re.Pattern[str]] = {}
    for name in _STOPPED_PATTERNS:
        pattern: re.Pattern[str] = getattr(module, name)
        source = pattern.pattern
        assert module._BRACED_LABEL in source, f"{module.__name__}.{name} has no braced stop"
        assert module._BRACED_RUN_ON in source, f"{module.__name__}.{name} has no braced run-on"
        source = source.replace(module._BRACED_RUN_ON, never).replace(module._BRACED_LABEL, never)
        rebuilt[name] = re.compile(source, pattern.flags)
    return rebuilt


def test_the_braced_shapes_print_without_the_run_on(monkeypatch: pytest.MonkeyPatch) -> None:
    """THE POSITIVE CONTROL. With the braced stop and run-on cut out of both copies, every shape
    prints the braced value's second word on the write-time pass and the bundle, as it did before
    BACKLOG #2966. Otherwise the test above cannot fail."""
    for module in (scrub_mod, redact_mod):
        for name, pattern in _without_the_braced_run_on(module).items():
            monkeypatch.setattr(module, name, pattern)
    for line in BRACED_AFTER_PLAIN:
        for surface, apply in (
            ("scrub_credentials", scrub_credentials),
            ("bundle", redact_log_line),
        ):
            out = apply(line)
            assert _BRACED_WORDS[1] in out, f"{surface}: {line!r} did not print -- got {out!r}"


#: Lines review found printing a value on the first form of the braced run-on, each hidden by the
#: patterns before BACKLOG #2966, with the value that printed. A label inside the braces after their
#: first white space, which the old class left for the pass that wrote the placeholder and every pass
#: after it; a placeholder in the tail; a line break before the separator; and white space after it,
#: where the fast path and the walk disagreed. Each must print nothing on the write-time pass or the
#: bundle. On the first form each one printed its value, or for the line break joined three lines.
_BRACED_REVIEW_LINES: tuple[tuple[str, str], ...] = (
    ("MEFOR_X=a;PWD={pp token=tA1-x}tB2-x", "tB2-x"),
    ("token=a;PWD={pp Bearer bA1-xyzw}bB2-x", "bB2-x"),
    ("password=a.PWD={pp private_key=kA1-x}kB2-x", "kB2-x"),
    ("api_key=a&passwd={pA1-x session=sA1-x}sB2-x", "sB2-x"),
    ("passwd='qA1-x{pa\u017f\u017fword={qB2-x x_pwd=qC3-x}qD4-x", "qD4-x"),
    # Review round 2: a scheme word when the run-on is in the scheme pass itself, and a label after
    # a percent escape, where the check in front of each run does not look.
    ("retry Bearer abcd.PWD={c Bearer dA1-x}eB2-x tail", "eB2-x"),
    ("password=a.PWD={b %3Bpassword=cA1-x}dB2-x x", "dB2-x"),
    ("token=A0a;secret={Ba1 %26token=Bb2}cC3-x", "cC3-x"),
    # A value-class terminator inside the braces: the run-on took the ``;password=`` a later pass
    # reads, which the old class stopped in front of.
    ("x_pwd='a/PWD:{b;password=c=Bearer d }eA1-x", "eA1-x"),
)


@pytest.mark.parametrize("line, value", _BRACED_REVIEW_LINES, ids=range(len(_BRACED_REVIEW_LINES)))
def test_a_label_inside_the_braces_is_left_to_the_passes(line: str, value: str) -> None:
    """A braced value holding a label after its first white space is not taken by the run-on, so the
    later label's value is hidden as it was before BACKLOG #2966."""
    for surface, apply in _SWALLOW_SURFACES:
        out = apply(line)
        assert value not in out, f"{surface}: {value} printed -- got {ascii(out)}"


def test_a_placeholder_and_a_line_break_in_a_braced_value_survive() -> None:
    """A tail holding the bundle's ``[REDACTED]`` or a later label is refused by the run-on, so the
    line reads as before and the placeholder stays, and the run-on does not cross a line break before
    the separator. A tail holding the PHI pass's placeholder is refused too, pinned last."""
    bundled = redact_log_line("token=a;PWD={p mfb64:v1:QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=} next")
    assert bundled == f"token={REDACTION_PLACEHOLDER} {REDACTION_PLACEHOLDER}}} next"
    assert (
        scrub_credentials("token=a;PWD={p MEFOR_Y=b c}") == "token=<redacted> MEFOR_Y=<redacted> c}"
    )
    for surface, apply in _SWALLOW_SURFACES:
        out = apply("MEFOR_X=a;PWD\n=\n{b c} rest")
        assert out.count("\n") == 2, f"{surface}: a line break was lost -- got {ascii(out)}"
    # A record break the log and bundle readers split at is not white space the run-on may cross.
    for brk in ("\v", "\f", "\x1c", "\x85", "\u2028", "\u2029"):
        assert scrub_credentials(f"token=a;PWD={{pp{brk}ww}}") == f"token=<redacted>{brk}ww}}"
    assert scrub_credentials("token=a;PWD={p [redacted] vq9}") == "token=<redacted> [redacted] vq9}"
    # A capital letter after the first white space refuses the braced label: the line reads as before.
    assert scrub_credentials("token=a;PWD={p w Summer2024}") == "token=<redacted> w Summer2024}"


def test_the_bundle_copy_of_the_braced_tail_is_the_write_time_one() -> None:
    """The bundle restates the braced fragments so the regex scanner can read them. Its tail and its
    braced head are the write-time ones, and its braced label takes the same credential words."""
    assert redact_mod._SPACED_BRACED_HEAD == scrub_mod._SPACED_BRACED_HEAD
    assert redact_mod._SPACED_BRACED_TAIL == scrub_mod._SPACED_BRACED_TAIL
    heads = [re.compile(module._BRACED_HEAD) for module in (scrub_mod, redact_mod)]
    for word in (*scrub_mod._CREDENTIAL_WORDS, "token", "session", "pwds", "xpwd", "PWD"):
        for sep in ("=", ":", " =", "'="):
            readings = {head.fullmatch(word + sep) is not None for head in heads}
            assert len(readings) == 1, f"the copies disagree on {word + sep!r}"


def test_white_space_after_the_separator_gives_the_old_result_on_both_paths() -> None:
    """``PWD= {b c}`` is not a braced label, so the fast path and the walk agree: the line prints as
    it did before BACKLOG #2966 whether or not a "{" comes earlier in the value. A residual."""
    for apply in (scrub_credentials, redact_log_line):
        assert apply("token=a;PWD= {b c}").endswith(" {b c}")
        assert apply("token=a{;PWD= {b c}").endswith(" {b c}")


#: White space between a braced label's keyword and its separator. The log and bundle readers split
#: a record at most of these, and the run-on would delete them.
_BRACED_HEAD_BREAKS = (
    " ",
    "\t",
    "\v",
    "\f",
    "\x1c",
    "\x1d",
    "\x1e",
    "\x85",
    "\u2028",
    "\u2029",
    "\u00a0",
)


def _braced_head_line(brk: str) -> str:
    return f"MEFOR_X=a;PWD{brk}={{pp ww}} rest"


#: A braced label with white space before its separator, and a scheme word, a label or an HL7
#: segment ID in the braces before their first white space, with the value it must not print. The
#: value in front stops at that white space, so the head of the braces is left to the later passes,
#: which hid the value past the closer. Review round 4 found each printing it while the head took
#: spaces and tabs there; the last on the bundle only.
_BRACED_SPACED_HEAD_LINES: tuple[tuple[str, str], ...] = (
    ("MEFOR_STORE_DSN=Server=h;PWD ={Bearer vq1}vq2", "vq2"),
    ("MEFOR_X=a;PWD ={MEFOR_Y: vq1}vq2 rest", "vq2"),
    ("api_key=a;passwd :{token: vq1}vq2", "vq2"),
    ("MEFOR_X=a;PWD\t:{x%3Bbearer vq1}vq2", "vq2"),
    ("token=a;PWD ={PID|vq1 vq2} rest vq3", "vq3"),
)


def _widen_the_braced_head(monkeypatch: pytest.MonkeyPatch, gap: str) -> None:
    """Both copies' stopped patterns with ``gap`` allowed between the braced label's keyword and its
    separator, which takes none now."""
    for module in (scrub_mod, redact_mod):
        head = module._BRACED_HEAD
        assert head.endswith(r"\b[:=]"), f"{module.__name__}._BRACED_HEAD takes a gap"
        wide = head[: -len("[:=]")] + gap + "[:=]"
        for name in _STOPPED_PATTERNS:
            pattern: re.Pattern[str] = getattr(module, name)
            assert head in pattern.pattern, f"{module.__name__}.{name} has no braced head"
            monkeypatch.setattr(
                module, name, re.compile(pattern.pattern.replace(head, wide), pattern.flags)
            )


def test_a_break_before_the_braced_separator_is_kept() -> None:
    """A braced label takes its ":" or "=" right after the keyword, so the run-on never deletes white
    space there. Anything else gives the old result, which keeps the character."""
    for brk in _BRACED_HEAD_BREAKS:
        for surface, apply in _SWALLOW_SURFACES:
            out = apply(_braced_head_line(brk))
            assert brk in out, f"{surface}: {ascii(brk)} was deleted -- got {ascii(out)}"


def test_a_break_before_the_braced_separator_is_deleted_by_a_wider_head(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """THE POSITIVE CONTROL. With the braced label's head widened back to any white space but a
    line feed or carriage return, as it was before, the run-on deletes each break but the space,
    which the tail writes back, on both copies."""
    _widen_the_braced_head(monkeypatch, r"[^\S\r\n]*+")
    for brk in _BRACED_HEAD_BREAKS[1:]:
        for surface, apply in (
            ("scrub_credentials", scrub_credentials),
            ("bundle", redact_log_line),
        ):
            out = apply(_braced_head_line(brk))
            assert brk not in out, f"{surface}: {ascii(brk)} was kept -- got {ascii(out)}"


@pytest.mark.parametrize(
    ("line", "value"), _BRACED_SPACED_HEAD_LINES, ids=range(len(_BRACED_SPACED_HEAD_LINES))
)
def test_white_space_before_the_braced_separator_leaves_the_head_to_the_passes(
    line: str, value: str
) -> None:
    """The run-on does not take a braced label with white space before its separator, so the head of
    the braces is still read by the passes that hid the value past the closer."""
    for surface, apply in _SWALLOW_SURFACES:
        out = apply(line)
        if "PID|" in line and surface != "redact_log_line":
            continue  # The HL7 segment is read by the bundle's PHI pass alone, on either code.
        assert value not in out, f"{surface}: {value} printed -- got {ascii(out)}"


def test_the_spaced_head_lines_print_when_the_head_takes_a_space_or_tab(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """THE POSITIVE CONTROL. With spaces and tabs allowed before the separator, as the previous form
    did, and the round-2 denylist tail, which took the digits in these tails, each line prints its
    value on the write-time pass or the bundle."""
    _widen_the_braced_head(monkeypatch, r"[ \t]*+")
    _restore_an_earlier_tail(monkeypatch)
    for line, value in _BRACED_SPACED_HEAD_LINES:
        outs = [scrub_credentials(line), redact_log_line(line)]
        assert any(value in out for out in outs), f"{line!r} printed no value -- got {outs!r}"


#: The run class and segment checks the earlier, denylist forms of the tail had, for the positive
#: controls: the round-2 form took lower case letters and digits, and the forms before it any letter.
_DENYLIST_TAIL_RUN = "(?-i:[a-z0-9])++"
_EARLIER_TAIL_RUN = "(?-i:[A-Za-z0-9])++"
_EARLIER_SEGMENT_CHECKS = (
    r"|(?-i:[A-Z][A-Z0-9]{2})(?![A-Za-z0-9])|[A-Za-z0-9]*?(?-i:MSH|BHS|FHS)(?![A-Za-z0-9])"
)


def _denylist_tail(
    module: ModuleType,
    *,
    run: str = _DENYLIST_TAIL_RUN,
    segment_checks: bool = False,
    take_lt: bool = False,
) -> str:
    """The braced tail as the denylist forms spelled it, before the allowlist: a space or a tab, then
    anything but the characters and words each review refused, with ``module``'s own label refusal."""
    refused = "%;,&" if take_lt else "%;,&<"
    checks = _EARLIER_SEGMENT_CHECKS if segment_checks else ""
    return (
        r"[ \t](?:[^{}'\""
        + refused
        + r"\r\n\v\f\x1c-\x1eA-Za-z0-9\x80-\U0010ffff]|\}\}"
        + r"|(?!"
        + module._RUN_ON_LABEL
        + r"|(?i:bearer|basic|digest)\s"
        + checks
        + r")"
        + run
        + r")*+"
    )


def _member_masked_tail(m: re.Match[str]) -> str:
    """The braced tail as the denylist forms wrote it back: masked by the connection-string member
    mask, which keeps a digit's class and some words whole."""
    if "braced_tail" not in m.re.groupindex:
        return ""
    start, end = m.span("braced_tail")
    return "" if start < 0 else scrub_mod._mask_member_value(m.string, start, end)


def _restore_an_earlier_tail(
    monkeypatch: pytest.MonkeyPatch,
    *,
    run: str = _DENYLIST_TAIL_RUN,
    segment_checks: bool = False,
    take_lt: bool = False,
) -> None:
    """Both copies' stopped patterns with the braced tail put back to a denylist form, and the tail
    written back by the connection-string member mask, as the denylist forms wrote it."""
    for module in (scrub_mod, redact_mod):
        monkeypatch.setattr(module, "_braced_tail", _member_masked_tail)
        tail = module._SPACED_BRACED_TAIL
        bare = _denylist_tail(module, run=run, segment_checks=segment_checks, take_lt=take_lt)
        for name in _STOPPED_PATTERNS:
            pattern: re.Pattern[str] = getattr(module, name)
            assert tail in pattern.pattern, f"{module.__name__}.{name} has no braced tail"
            monkeypatch.setattr(
                module, name, re.compile(pattern.pattern.replace(tail, bare), pattern.flags)
            )


#: Lines whose braced tail holds something outside the allowlist, a date glued to a label and an
#: ``mrn`` before a "[", that the round-2 denylist took, with the value it then printed in the bundle
#: and on the store path, and what the code before the run-on wrote on the write-time pass and in the
#: bundle and the store path, which they write again. The write-time pass alone printed the value
#: before too; the bundle and the store path are where the PHI pass after it hid it.
_OUTSIDE_THE_ALLOWLIST_LINES: tuple[tuple[str, str, str, str], ...] = (
    (
        "Bearer abcd.PWD={pp 2024-01-01t09:15private_key=vq9}vq10 rest",
        "vq10",
        "Bearer <redacted> 2024-01-01t09:15private_key=vq9}vq10 rest",
        f"Bearer {REDACTION_PLACEHOLDER} [redacted]private_key={REDACTION_PLACEHOLDER} rest",
    ),
    (
        "token=a;PWD={pp mrn[vq7code=x}",
        "vq7code",
        "token=<redacted> mrn[vq7code=x}",
        f"token={REDACTION_PLACEHOLDER} mrn[[redacted]=x}}",
    ),
)


@pytest.mark.parametrize(
    ("line", "value", "scrubbed", "bundled"), _OUTSIDE_THE_ALLOWLIST_LINES, ids=range(2)
)
def test_a_braced_tail_outside_the_allowlist_prints_as_before(
    line: str, value: str, scrubbed: str, bundled: str
) -> None:
    """The braced label is refused, so the line reads exactly as it did before the run-on, pinned on
    the write-time pass, the bundle and the store path."""
    assert scrub_credentials(line) == scrubbed
    assert redact_log_line(line) == bundled
    assert _store_detail(line) == bundled
    assert safe_text(redact_log_line(line)) == bundled
    assert value not in bundled


def test_the_outside_lines_print_their_value_under_the_denylist_tail(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """THE POSITIVE CONTROL. With the tail put back to the round-2 denylist, each line prints its
    value in the bundle and on the store path."""
    _restore_an_earlier_tail(monkeypatch)
    for line, value, _, _ in _OUTSIDE_THE_ALLOWLIST_LINES:
        for surface, out in (("bundle", redact_log_line(line)), ("store", _store_detail(line))):
            assert value in out, f"{surface}: {line!r} hid -- got {ascii(out)}"


def test_only_lower_case_letters_and_spaces_are_taken_after_the_first_space() -> None:
    """The allowlist, character by character: a tail of lower case letters and plain spaces is
    masked, and a tail holding any other character, or opening on a tab, prints as before."""
    assert scrub_credentials("token=a;PWD={pp ab cd  ef}") == "token=<redacted> xx xx  xx}"
    for odd in ("1", "A", ".", "-", "_", "[", "é", "ſ", "\t", " ", "}}"):
        line = f"token=a;PWD={{pp ab{odd}cd}}"
        assert scrub_credentials(line) == f"token=<redacted> ab{odd}cd}}", ascii(line)
    assert scrub_credentials("token=a;PWD={pp\tab}") == "token=<redacted>\tab}"
    # Every word is masked, a word ending in a scheme word or ``mrn`` included.
    assert scrub_credentials("MEFOR_X=a;PWD={pp hunterbasic abcmrn dog}") == (
        "MEFOR_X=<redacted> xxxxxxxxxxx xxxxxx xxx}"
    )
    # A scheme word, or a JSON literal the PHI pass keeps bare, refuses the label.
    for word in ("bearer", "basic", "digest", "true", "false", "null", "redacted"):
        line = f"token=a;PWD={{pp ab {word} cd}}"
        assert scrub_credentials(line) == f"token=<redacted> ab {word} cd}}", line
    assert scrub_credentials("token=a;PWD={pp trueish nullx}") == "token=<redacted> xxxxxxx xxxxx}"


def test_every_stopped_pattern_carries_the_braced_tail_group() -> None:
    """:func:`~messagefoundry.secretscrub._braced_tail` writes nothing back for a pattern without the
    group, which is the dropped-tail form, so a group renamed in one copy alone must go red here."""
    for module in (scrub_mod, redact_mod):
        for name in _STOPPED_PATTERNS:
            pattern: re.Pattern[str] = getattr(module, name)
            assert "braced_tail" in pattern.groupindex, f"{module.__name__}.{name} lost the group"


#: Braces whose tail holds what the bundle's PHI pass reads by its letters: an XML tag, an HL7
#: segment ID before a delimiter an ``MSH`` header declared, and the header itself. The masked tail
#: is written back before that pass runs, so it no longer saw them, and the value past the closer
#: printed in the bundle (review round 5). Each is refused now, and the line reads as before.
_BRACED_PHI_READER_LINES: tuple[tuple[str, str], ...] = (
    ("token=a;PWD={pp <name>}vq2</name> rest", "vq2"),
    ("MEFOR_X=a;PWD={pp <ns:given>}vq2</ns:given> rest", "vq2"),
    ("token=a;PWD={pp MSH*!#\\$*}PID*vq2 rest", "vq2"),
    ("MSH#^~\\$#h MEFOR_X=a;PWD={pp NK1#}vq2 vq3", "vq2"),
)


@pytest.mark.parametrize(("line", "value"), _BRACED_PHI_READER_LINES, ids=range(4))
def test_a_braced_tail_holding_what_the_phi_pass_reads_is_left_to_it(line: str, value: str) -> None:
    """The bundle hides the value past the closer, as it did before the run-on."""
    out = redact_log_line(line)
    assert value not in out, f"{value} printed -- got {ascii(out)}"


def test_the_phi_reader_lines_print_when_the_tail_takes_them(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """THE POSITIVE CONTROL. With the tail taking a "<" and capital letters again, each line prints
    its value in the bundle."""
    _restore_an_earlier_tail(monkeypatch, run=_EARLIER_TAIL_RUN, take_lt=True)
    for line, value in _BRACED_PHI_READER_LINES:
        out = redact_log_line(line)
        assert value in out, f"{line!r} hid -- got {ascii(out)}"


def _store_detail(line: str) -> str:
    """The store path: a driver error redacted by the bundle's redactor, as ``store/privilege.py``
    writes its detail, then the store's own :func:`safe_text` chokepoint over it."""
    return safe_text(redact_log_line(line), limit=100_000)


#: A segment ID or a name glued behind digits inside the braces' tail, after a value the PHI pass
#: reads. The masked tail rewrote ``PID`` to ``xxx`` and ``Jane`` to ``xxxx``, so once the SSN or
#: date in front was redacted a second PHI round on the store path no longer saw a segment or a name,
#: and the text past the closer printed, which the patterns before BACKLOG #2966 hid there. Reviews
#: found the shapes; each tail holds a capital letter, which the tail now refuses, so it reads as
#: before.
_GLUED_SEGMENT_LINES: tuple[tuple[str, str], ...] = (
    ("token=a;PWD={pp 123-45-6789PID| ..}vq rest", "rest"),
    ("MEFOR_X=a;PWD={pp q 123-45-6789PID|vq1}vq3 rest", "vq3"),
    ("token=a;PWD={pp 123-45-6789NK1| ..} vq3", "vq3"),
    ("MEFOR_X=a;PWD={pp a|123-45-6789Jane Doe}vq02|vq03", "vq02"),
    ("token=a;PWD={pp a|19800505T12Jane Doe}vq02|vq03", "vq02"),
    ("MEFOR_X=a;PWD={pp a|Jane Doe123-45-6789}vq02|vq03", "vq02"),
)


@pytest.mark.parametrize(("line", "value"), _GLUED_SEGMENT_LINES, ids=range(6))
def test_a_segment_id_glued_behind_digits_in_a_braced_tail_is_left_to_the_phi_pass(
    line: str, value: str
) -> None:
    """The store path hides the value past the closer, as it did before the run-on, and so does the
    bundle on the line with a structured PHI field after it, which makes the PHI pass run twice."""
    out = _store_detail(line)
    assert value not in out, f"store: {value} printed -- got {ascii(out)}"
    if "Jane" in line:
        out = redact_log_line(line + " PatientName=x")
        assert value not in out, f"bundle: {value} printed -- got {ascii(out)}"


def test_the_glued_segment_lines_print_when_the_tail_reads_only_a_run_start(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """THE POSITIVE CONTROL. With the tail taking capital letters again and refusing a
    segment-shaped triple only at the START of a run, and a run ending in ``MSH``, ``BHS`` or ``FHS``,
    as the earlier forms did, each line prints its value on the store path."""
    _restore_an_earlier_tail(monkeypatch, run=_EARLIER_TAIL_RUN, segment_checks=True)
    for line, value in _GLUED_SEGMENT_LINES:
        out = _store_detail(line)
        assert value in out, f"{line!r} hid -- got {ascii(out)}"


def test_the_bare_scheme_pass_writes_the_braced_tail_back_masked() -> None:
    """A bare ``Bearer`` value takes a later braced label too, on the scheme pass's own path, and
    writes the tail back masked with its closer, on both copies."""
    line = "retry Bearer abcd.PWD={pp wq} next"
    assert scrub_credentials(line) == "retry Bearer <redacted> xx} next"
    assert redact_log_line(line) == f"retry Bearer {REDACTION_PLACEHOLDER} xx}} next"


def _braced_check_run(length: int) -> str:
    """A token value holding about ``length`` characters of unclosed ``.PWD={a`` labels, then a
    space: the value walks to the space, and every label starts a braced walk. The separator is "."
    and not ";", because the braced walk stops at a ";", so a ";" would cut the control's walk short
    too and it could not show the hazard."""
    return "token=x" + ".PWD={a" * (length // 7) + ' "'


def test_the_braced_stop_grows_linearly_in_line_length() -> None:
    """The braced stop walks a "{" at every credential label inside a plain value, on text an attacker
    can influence. THE POSITIVE CONTROL lets the walk cross a "{", as :data:`_GUARDED_BRACED_VALUE`
    does: every label's walk then runs to the end of the value, which is quadratic. The shipped walk
    ends at the next "{"."""
    for module in (scrub_mod, redact_mod):
        shipped: re.Pattern[str] = module._BEARER
        head = module._SPACED_BRACED_HEAD
        assert head in shipped.pattern, f"{module.__name__}._BEARER lost its braced walk"
        control = re.compile(
            shipped.pattern.replace(head, head.replace("[^{}", "[^}")), shipped.flags
        )

        def growth(pattern: re.Pattern[str], short: int, long: int) -> float:
            return _growth_between(
                lambda text: pattern.sub("x", text),
                _braced_check_run(short),
                _braced_check_run(long),
                rounds=5,
            )

        # The control at an eighth of the length, the same 8x span: a quadratic still reads far
        # above the bound there, and at the full length it cost about 6.5 s a run.
        control_growth = growth(control, 512, 4096)
        assert control_growth > _MAX_GROWTH, (
            f"{module.__name__}: the quadratic control grew only {control_growth:.1f}x, so this "
            "input cannot show the hazard and the shipped reading proves nothing"
        )
        shipped_growth = growth(shipped, *_GROWTH_LENGTHS)
        assert shipped_growth <= _MAX_GROWTH, (
            f"{module.__name__}._BEARER grew {shipped_growth:.1f}x for 8x the line length, against "
            f"{control_growth:.1f}x for the quadratic control"
        )


# --- the change must not print anything the patterns before it hid ---------------------------------
#
# A DIFFERENTIAL AGAINST THE PATTERNS AS THEY STOOD BEFORE, at 50a4a3dccb, and not against the new
# patterns minus one part. The first version of this check cut only the stop out, so it kept the new
# quoted alternates on both sides and could not see them print a later label's value, which a review
# found they did. Values here are ATOMS, ``vq`` plus digits, so a value printed in part is caught too:
# a check on whole tokens missed ``01`` printing out of ``fv-A_1-01_password``.


#: The plain quoted value ``_CREDENTIAL_KV`` shipped with, before it ran on past a later label's
#: quote. No module pattern uses it on its own any more, so it is stated here, where the baseline
#: and the controls that put it back need it.
_PLAIN_QUOTED_VALUE = "'[^'\r\n]*+'|\"[^\"\r\n]*+\""


def _pre_change_patterns() -> dict[str, re.Pattern[str]]:
    """The five value patterns as they stood before the stop and the guarded forms, built from the
    vocabulary both copies still share. Written in ``secretscrub``'s spelling, with a global fold;
    on the ASCII corpus below that equals the bundle copy's scoped fold."""
    s = scrub_mod
    prefix = s._LABEL_PREFIX
    return {
        "_BEARER": re.compile(
            r"(?i)\b(" + prefix + r"(?:" + s._alternation(s._TOKEN_WORDS) + r"))\b"
            r"\s*[:=]\s*(?:(?:bearer|basic|digest)\s+)?['\"]?[^\s'\"]+"
        ),
        "_AUTH_SCHEME": re.compile(r"(?i)\b(bearer)\s+['\"]?[^\s'\",;]{4,}"),
        "_MEFOR_SECRET": re.compile(
            r"\b("
            + re.escape(s._ENV_PREFIX)
            + r"[A-Z0-9_]+)\b['\"]?\s*[:=]\s*['\"]?[^\s'\"]+['\"]?"
        ),
        "_CREDENTIAL_KV": re.compile(
            r"(?i)\b(" + prefix + r"(?:" + s._alternation(s._CREDENTIAL_WORDS) + r"))\b"
            r"['\"]?\s*[:=]\s*(?:"
            + s._ODBC_BRACED
            + "|"
            + _PLAIN_QUOTED_VALUE
            + "|"
            + s._ODBC_BRACED_OVERRUN
            + r"|['\"]?[^\s'\";,&]+)"
        ),
        "_KEY_MATERIAL": re.compile(
            r"(?i)\b(" + prefix + r"(?:" + s._alternation(s._KEY_MATERIAL_WORDS) + r"))\b"
            r"['\"]?\s*[:=]\s*['\"]?[^\s'\";&]+"
        ),
    }


#: Shapes a review of this change found printing a value the old patterns hid, each written with
#: ``vq`` atoms. Every one is level with the old output or redacts more now; kept so none comes back.
_REVIEW_SHAPES = (
    "token='vq1 (truncated), password='vq2 vq3'",
    "MEFOR_VALUE_PW='vq1 (truncated) password='vq2 vq3'",
    'session="vq1-vq2_vq3 password="vq4 vq5"',
    "private_key='vq1 encryption_key='vq2 vq3'",
    "password='vq1 vq2 api_key=\"vq3' vq4\"",
    'token=eyJ-aB.eyJ-cD.vq1-vq2_vq3_password="vq4 vq5"',
    'token=-vq1_password="vq2"',
    'token=+vq1_vq2-vq3_password="vq4"',
    'token=vq1;password=vq2-vq3_session="vq4 vq5"',
    'token=vq1-vq2_password="vq3',
    'token=vq1;password="private_key: vq2',
    'Authorization: Bearer vq1_password="private_key: vq2',
    "MEFOR_X_PW={vq1}vq2",
    "private_key={vq1}vq2",
    "MEFOR_X={vq1 password='vq2} vq3'",
    'token=vq1-vq2_vq3-vq4_password="vq5"',
    # Round two: an auth scheme between ":" or "=" and the later quote.
    "token='vq1 (truncated) authorization: Bearer 'vq2 vq3'",
    "MEFOR_VALUE_PW='vq1 Authorization: Basic 'vq2 vq3'",
    "session='vq1 api_key=Bearer 'vq2 vq3'",
    "token='vq1 Bearer 'vq20000 vq3'",
    # Round two: a consumed closer that a later pass needed as its own closer or as a terminator.
    "password='vq1 vq2 token='vq3'",
    "password='vq1, token='vq2', client_secret='vq3'",
    'secret="vq1 vq2 session="vq3 vq4"',
    "password='vq1 vq2 MEFOR_X='vq3 vq4'",
    'pwd=vq1|token="vq2"|secret={vq3 vq4}',
    "pwd=vq1/session='vq2'/private_key={vq3 vq4}",
    "Bearer vq1/token='vq2'/secret=vq3 vq4",
    # Round three: a stop left a later label's opening quote where ``_CREDENTIAL_KV``'s quoted value
    # closed on it, and the value after it printed.
    "pass='vq1 vq2+MEFOR_B_PW: vq3,private_key='vq4 vq5'",
    "credential = 'vq0 MEFOR_A = vq1=intake_api_key_next:'vq6 vq7'",
    # Round three: the two guards on running on past a later label's quote.
    'pass\'="vq0;token=\'vq2 vq3=\')private_key="vq4;pwd = "vq6 vq7"',
    "x_password='vq0 vq1;private_key: 'vq2 vq3:bearer_token: vq4=vq5; x_password'=vq6-vq7_x",
    # Round four: the run-on read past text a later pass used to read past the closer, and the
    # guarded quote closed inside a DSN password.
    "password='vq0 token=' pwd={vq1' vq2}",
    "password='vq0 token=' secret=\"vq1' vq2\"",
    "password='vq0 token=' credential={vq1' vq2",
    "password='vq0 token=' postgres://u:vq1'vq2@host/db",
    "token='vq0 postgres://u:vq1'vq2@h/db",
    "MEFOR_STORE_DSN='vq0 postgres://u:vq1'vq2@h/db",
    "password='vq0 pwd'='vq1",
)

#: The alphabet the seeded fuzz builds lines from: labels of every family, separators, both quotes,
#: braces and an auth scheme, with ``vq`` atoms mixed in as values.
_FUZZ_PIECES = (
    *("password", "pwd", "secret", "client_secret", "token", "api_key", "session"),
    *("authorization", "private_key", "encryption_keys_retired", "MEFOR_A", "MEFOR_B_PW"),
    *("Bearer ", "bearer_", "x_", "a.b.", "=", "=", ":", ": ", ";", "&", ",", "|", ".", "-"),
    *("_", " ", "'", "'", '"', '"', "{", "}", "}}", "@", "/", "://"),
)


def _fuzz_lines(count: int) -> list[str]:
    """``count`` lines from :data:`_FUZZ_PIECES`, seeded so every run reads the same corpus."""
    rng = random.Random(20261004)
    lines = []
    for _ in range(count):
        parts = [
            f"vq{j}" if rng.random() < 0.3 else rng.choice(_FUZZ_PIECES)
            for j in range(rng.randint(3, 14))
        ]
        lines.append("".join(parts))
    return lines


#: The units the structured corpus joins: a label, an assignment, a value. A random-piece corpus
#: almost never assembles a whole ``label=value`` unit, so a review found it blind to every leak it
#: was asked to look for; this one is built from units.
_UNIT_LABELS = (
    *("password", "pwd", "pass", "secret", "credential", "client_secret", "ad_bind_password"),
    *("token", "api_key", "session", "authorization", "Authorization", "bearer_token"),
    *("private_key", "encryption_key", "encryption_keys_retired", "intake_api_key_next"),
    *("MEFOR_A", "MEFOR_B_PW", "x_password", "Bearer"),
)
_UNIT_ASSIGNMENTS = ("=", ": ", " = ", "'=", "=Bearer ", ": Bearer ", "=Basic ")
#: "+", "(" and ")" were added after a review widened this corpus with them and found values the
#: narrower one could not see printing.
_UNIT_SEPARATORS = (
    *(";", "&", ",", "|", "/", " ", ".", "=", ":", "-", "_", ", ", "; "),
    *("+", "(", ")"),
)


def _structured_lines(count: int) -> list[str]:
    """``count`` lines of one to four ``label``, assignment, value units, seeded."""
    rng = random.Random(9)
    lines = []
    for _ in range(count):
        parts = []
        for n in range(0, 2 * rng.randint(1, 4), 2):
            a, b = f"vq{n}", f"vq{n + 1}"
            value = rng.choice(
                (a, f"{a}-{b}_x", f"'{a} {b}'", f'"{a} {b}"', "{" + f"{a} {b}" + "}")
                + (f"'{a} {b}", f'"{a}', f"{a},{b}", f"'{a}'", f"{a}={b}", "{" + a + "}" + b)
                + (f"{a}_{b}", f"{a}:{b}", f"'{a} {b}='", f"({a}")
                # Values that hold the other quote or a brace, and a DSN password holding a quote:
                # the second review round found the run-on and the guarded forms reading past them.
                + ("{" + f"{a}' {b}" + "}", f'"{a}\' {b}"', f"'{a}\" {b}'", "{" + f"{a}' {b}")
                + (f"pg://u:{a}'{b}@h",)
            )
            label = rng.choice(_UNIT_LABELS)
            assign = " " if label == "Bearer" else rng.choice(_UNIT_ASSIGNMENTS)
            parts.append(f"{label}{assign}{value}")
            parts.append(rng.choice(_UNIT_SEPARATORS))
        lines.append("".join(parts[:-1]))
    return lines


_ATOM = re.compile(r"vq\d+(?!\d)")


def _prints(atom: str, text: str) -> bool:
    """Whether ``text`` still carries the value atom ``atom`` whole."""
    return re.search(re.escape(atom) + r"(?!\d)", text) is not None


#: Every keyword a label can end in, in either copy's spelling.
_ANY_KEYWORD = (
    r"(?i:passphrase|password|passwd|pass|pwd|secret|credential|authorization|bearer|token"
    r"|session|api[_-]?key|encryption_keys_retired|encryption_key|private_key|intake_api_key_next)"
)


def _printed_as_label_prefix(atom: str, line: str, out: str) -> bool:
    """Whether ``atom`` prints only as the underscored prefix of a later label, after a hard
    separator: the one deliberate trade ``secretscrub``'s RESIDUALS names. Both halves are checked,
    the hard separator in the input and the label shape in the output, so an atom printed after "."
    or "-" is not excused."""
    run = re.escape(atom) + r"(?:_[A-Za-z0-9]+)*_" + _ANY_KEYWORD + r"\b['\"]?\s*[:=]"
    return (
        re.search(r"(?<![A-Za-z0-9._\-])" + run, line) is not None
        and re.search(run, out) is not None
    )


def _secret_passes_only(monkeypatch: pytest.MonkeyPatch) -> None:
    """Take the PHI pass and the long-base64 sweep out of ``redact_log_line``, on both sides.

    The PHI pass judges whole lines by their shape, so a change to what the secret passes hand it can
    flip its verdict on a line either way, for reasons outside these patterns. Measured: one fuzz line
    in 150,000 that the PHI pass redacted whole under the old secret passes and not under the new.

    The connection-string member pass (BACKLOG #5030) goes too. It is not one of the five patterns
    compared, it runs after all of them, and on each side it hides a different span of what they
    left, so leaving it on compares it with itself. That it only adds redaction is held by
    ``tests/test_connection_string_member_scrub.py``."""
    monkeypatch.setattr(redact_mod, "_redact_phi", lambda text: text)
    monkeypatch.setattr(redact_mod, "_LONG_B64", NEVER_MATCHES)
    for name in ("_CONNECTION_STRING_MEMBER", "_CONNECTION_STRING_FIRST_MEMBER"):
        monkeypatch.setattr(redact_mod, name, NEVER_MATCHES)
        monkeypatch.setattr(scrub_mod, name, NEVER_MATCHES)
    monkeypatch.setattr(scrub_mod, "_NARROW_MEMBER", NEVER_MATCHES)


#: The two surfaces the differential compares. ``CredentialScrubFilter`` is left out because it runs
#: ``scrub_credentials`` and reads the same module patterns.
_DIFFERENTIAL_SURFACES = (
    ("scrub_credentials", scrub_credentials),
    ("redact_log_line", redact_log_line),
)


def _surface_outputs(
    monkeypatch: pytest.MonkeyPatch,
    patterns: dict[ModuleType, dict[str, re.Pattern[str]]],
    corpus: list[str],
) -> dict[str, list[str]]:
    """Each differential surface's output over ``corpus``, with ``patterns`` patched into the real
    modules, so the real pass order and placeholders run and only the five patterns differ."""
    for module, by_name in patterns.items():
        for name, pattern in by_name.items():
            monkeypatch.setattr(module, name, pattern)
    return {surface: [apply(line) for line in corpus] for surface, apply in _DIFFERENTIAL_SURFACES}


def _pre_change() -> dict[ModuleType, dict[str, re.Pattern[str]]]:
    """:func:`_pre_change_patterns` for both copies, ready for :func:`_surface_outputs`."""
    return {scrub_mod: _pre_change_patterns(), redact_mod: _pre_change_patterns()}


def _newly_printed_atoms(
    monkeypatch: pytest.MonkeyPatch,
    shipped_patterns: dict[ModuleType, dict[str, re.Pattern[str]]],
    corpus: list[str] | None = None,
) -> tuple[list[str], int]:
    """``(atoms the shipped patterns print and the pre-change ones hid, count the reverse way)``.

    ``shipped_patterns`` lets a control swap a mutated pattern set in for the real one. ``corpus``
    defaults to the review shapes and the two seeded generators."""
    _secret_passes_only(monkeypatch)
    if corpus is None:
        corpus = [*_REVIEW_SHAPES, *_fuzz_lines(4000), *_structured_lines(4000)]
    new = _surface_outputs(monkeypatch, shipped_patterns, corpus)
    old = _surface_outputs(monkeypatch, _pre_change(), corpus)
    newly: list[str] = []
    hidden_now = 0
    for surface, _apply in _DIFFERENTIAL_SURFACES:
        for line, before, after in zip(corpus, old[surface], new[surface], strict=True):
            for atom in set(_ATOM.findall(line)):
                printed_before = _prints(atom, before)
                printed_after = _prints(atom, after)
                if (
                    printed_after
                    and not printed_before
                    and not _printed_as_label_prefix(atom, line, after)
                ):
                    newly.append(f"{surface}: {atom} in {line!r} -> {after!r}")
                hidden_now += printed_before and not printed_after
    return newly, hidden_now


def _shipped() -> dict[ModuleType, dict[str, re.Pattern[str]]]:
    return {
        module: {name: getattr(module, name) for name in _STOPPED_PATTERNS}
        for module in (scrub_mod, redact_mod)
    }


def test_the_change_prints_no_value_the_pre_change_patterns_hid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Over the review shapes, 4,000 random-piece lines and 4,000 structured lines, on both surfaces:
    no value atom the old patterns hid may print now, except as the underscored label prefix the
    RESIDUALS comment names. The reverse count must be above zero, or the two sides never differed
    and the comparison proved nothing.

    NOT A PROOF OVER ALL TEXT, and the gap is measured rather than assumed. The gap is a cascade, in
    which a stray quote or another label's value used to cut a later pass short. Measured 2026-10-05
    over 208,000 lines -- this corpus plus ten seeds of a generator built like the structured one,
    20,000 lines each -- no line printed an atom the old patterns hid; with the plain quoted value back
    in ``_CREDENTIAL_KV``, two did. A cascade can still happen, and need not trade. An earlier run of
    the same measurement, on a narrower generator, found ``password='vq2 vq3|MEFOR_B_PW = "vq4+MEFOR_A='vq6'``:
    the old MEFOR_ class ran on to the last quote, so the password's quoted value closed there; now
    ``MEFOR_A`` takes that quote as its own closer, and " vq3" prints with nothing hidden in exchange.
    Six passes over rewritten text cannot rule that class out; one scan that ends each value at the
    next label could."""
    newly, hidden_now = _newly_printed_atoms(monkeypatch, _shipped())
    assert not newly, f"{len(newly)} value atoms newly printed, first: {newly[:3]}"
    assert hidden_now > 0, "the new patterns hid nothing the old printed, so nothing was compared"


def _mutated(old: str, new: str) -> dict[ModuleType, dict[str, re.Pattern[str]]]:
    """The shipped stopped patterns with the fragment ``old`` names replaced by ``new`` in every source
    that holds it. ``new`` is a module attribute's name where the module has one, and otherwise the
    replacement text itself."""
    mutated: dict[ModuleType, dict[str, re.Pattern[str]]] = {}
    for module in (scrub_mod, redact_mod):
        by_name = {}
        for name in _STOPPED_PATTERNS:
            pattern: re.Pattern[str] = getattr(module, name)
            by_name[name] = re.compile(
                pattern.pattern.replace(getattr(module, old), getattr(module, new, new)),
                pattern.flags,
            )
        mutated[module] = by_name
    return mutated


@pytest.mark.parametrize(
    ("old", "new"),
    (("_GUARDED_QUOTED_VALUE", _PLAIN_QUOTED_VALUE), ("_HARD_SEPARATOR_BEHIND", "")),
    ids=("unguarded-quote", "prefix-after-any-separator"),
)
def test_the_differential_sees_each_guard_removed(
    old: str, new: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """THE POSITIVE CONTROLS. Each guard the review asked for, taken back out, must make the
    differential above find a newly printed value: the quoted form that ignores whose closer it is,
    and the underscored-prefix stop that fires after "." and "-" too."""
    for module in (scrub_mod, redact_mod):
        source = module._BEARER.pattern
        assert getattr(module, old) in source, f"{module.__name__}._BEARER does not hold {old}"
    newly, _hidden_now = _newly_printed_atoms(monkeypatch, _mutated(old, new))
    assert newly, f"with {old} removed the differential found nothing, so it cannot see that guard"


# --- one label nested inside another label's quoted or braced value ------------------------------
#
# A shape neither generator above assembles often: an outer label whose quoted or braced value holds a
# whole inner label and its value, then a tail. A review found ``_MEFOR_SECRET``'s braced form leaving
# behind the quote the old class ate after "}", so the outer password closed on that quote and the
# tail printed:
#
#   password='vq0 MEFOR_X={vq1}' vq2'   ->   password=<redacted> vq2'
#
# The pre-change patterns hid all of it. The arm below builds every family inside every family.

#: The line the review found, kept verbatim.
_BRACED_THEN_QUOTE_LINE = "password='vq0 MEFOR_X={vq1}' vq2'"

#: At least one label of each family, underscored labels among them.
_NESTED_LABELS = (
    *("password", "client_secret", "token", "api_key", "authorization"),
    *("private_key", "encryption_keys_retired", "MEFOR_A_PW"),
)
_NESTED_INNER_ASSIGNMENTS = ("=", ": ")
#: The empty quotes and the spaced brace are the second review round's shapes: an empty quote that a
#: pattern newly took, and a spaced brace whose trailing quote it newly ate.
_NESTED_INNER_VALUES = (
    *("vq1", "'vq1'", '"vq1"', "{vq1}", "'vq1 vq3'", '"vq1 vq3"', "{vq1 vq3}"),
    *("''", '""'),
)


def _nested_label_lines() -> list[str]:
    """Every outer label, with a single-quoted, double-quoted or braced value holding ``vq0``, a
    separator, sometimes a second value word, and a whole inner label of every family. Then the
    outer closer and a tail with or without a stray quote, or no outer closer at all, so the inner
    value's own quote is the last one. ONE inner label only: the second review round found that two
    inner labels reach shapes on ``secretscrub``'s OPEN DEFECTS list, which this arm cannot pass
    until they are fixed."""
    lines: list[str] = []
    for outer in _NESTED_LABELS:
        for opener, closer in (("'", "'"), ('"', '"'), ("{", "}")):
            ends = {
                closer: sorted(
                    {"", " vq2", f" vq2{closer}", f"vq2{closer}", " vq2'", ' vq2"', f"{closer} vq2"}
                ),
                "": ["", " vq2"],
            }
            for inner in _NESTED_LABELS:
                for inner_assign in _NESTED_INNER_ASSIGNMENTS:
                    for value in _NESTED_INNER_VALUES:
                        for sep in (" ", ";", ","):
                            for word in ("", "vq4 "):
                                head = f"{outer}={opener}vq0{sep}{word}{inner}{inner_assign}{value}"
                                lines.extend(
                                    head + end + tail
                                    for end, tails in ends.items()
                                    for tail in tails
                                )
    return lines


#: The second review round's lines, each of which printed a value on this branch that the pre-change
#: patterns hid, and the atoms that must not print. Each is fixed now; the empty-quote and line-break shapes
#: came from walks that accepted no token at all.
_ROUND_TWO_SHAPES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ('cfg password="hunter;two MEFOR_DB={x y}" mode', ("hunter", "two")),
    ('cfg password="hunter,two MEFOR_STORE_PW=""', ("hunter", "two")),
    ("cfg password='hunter;two MEFOR_ENV='' mode", ("hunter", "two")),
    ("secret='pk-A1|bearer_token=\n\"\" and private_key'='pk-B1 pk-B2'", ("pk-A1", "pk-B1")),
)


@pytest.mark.parametrize(
    "case", _ROUND_TWO_SHAPES, ids=("spaced-brace", "empty-double", "empty-single", "line-break")
)
def test_the_second_review_rounds_shapes_print_nothing_new(
    case: tuple[str, tuple[str, ...]],
) -> None:
    """No listed atom prints on any surface."""
    line, atoms = case
    assert atoms, f"no atoms to look for in {line!r}, so the scan checks nothing"
    for surface, apply in _SWALLOW_SURFACES:
        out = apply(line)
        printed = [atom for atom in atoms if atom in out]
        assert not printed, f"{surface}: {printed} printed -- got {out!r}"


#: OPEN DEFECTS, NOT TRADES. Each line prints a value on this branch that the pre-change patterns
#: hid, on both copies and every surface, and ``secretscrub``'s OPEN DEFECTS comment lists them under
#: that name. Three of the last five carry no ``MEFOR_`` label at all. Each row names every value the
#: line newly prints. Pinned as still printing, so a fix turns this red and must update both.
_OPEN_CASCADE_DEFECTS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("cfg password='pw-A1 MEFOR_A=x;private_key='pké-B1 pk-B2'", ("pké-B1", "pk-B2")),
    ("secret=pw-A0@MEFOR_B_PW=pw-A2;MEFOR_X = 'pw-A4'@x.password='pw-A6", ("pw-A6",)),
    ("connect failed encryption_key=token=password='hunter2',private_key='abc def=='", ("abc",)),
    ('cfg private_key=pass=credential="c1"|private_key\'=pk-SECRET-9', ("pk-SECRET-9",)),
    ("private_key=password='vq0 token=''|encryption_key='vq2", ("vq2",)),
    ("pass=\",pw-IN-3 MEFOR_A\"=' mv-4'", ("pw-IN-3",)),
    ("pass='MEFOR_1:pass'=\"vq4\"'", ("vq4",)),
)


@pytest.mark.parametrize(
    "case",
    _OPEN_CASCADE_DEFECTS,
    ids=(
        *("refused-run-on", "split-mefor"),
        *("key-material-run-on", "key-material-echo", "key-material-unclosed"),
        *("mefor-takes-outer-closer", "mefor-match-taken-away"),
    ),
)
def test_the_open_cascade_defects_still_print(
    case: tuple[str, tuple[str, ...]], monkeypatch: pytest.MonkeyPatch
) -> None:
    """TWO-SIDED. Each value still prints on every surface, and the pre-change patterns hid it.

    The second half uses the differential's own baseline. :func:`_pre_change_patterns` is patched
    into both real modules and run through the real pass order. The same passes are taken out as the
    differential takes out. That replaces a hand-built replay of the passes, which could drift from
    what the modules do. Values are matched as substrings here, not as ``vq`` atoms."""
    line, atoms = case
    assert atoms, f"no atoms to look for in {line!r}, so neither side checks anything"
    for surface, apply in _SWALLOW_SURFACES:
        out = apply(line)
        hidden = [atom for atom in atoms if atom not in out]
        assert not hidden, (
            f"{surface}: {hidden} no longer print in {line!r}, got {out!r}. Re-measure the line on "
            "every surface. Drop it here and from secretscrub's OPEN DEFECTS list only when it "
            "prints no value the pre-change patterns hid."
        )
    _secret_passes_only(monkeypatch)
    for surface, (before,) in _surface_outputs(monkeypatch, _pre_change(), [line]).items():
        printed = [atom for atom in atoms if atom in before]
        assert not printed, f"{surface}: the pre-change patterns print {printed} too"


@pytest.mark.parametrize("surface", _SWALLOW_SURFACES, ids=lambda surface: surface[0])
def test_a_braced_mefor_value_inside_a_quoted_password_hides_the_tail(
    surface: tuple[str, Callable[[str], str]],
) -> None:
    """The review's line, on every surface: no value atom may print."""
    name, apply = surface
    out = apply(_BRACED_THEN_QUOTE_LINE)
    printed = [atom for atom in ("vq0", "vq1", "vq2") if atom in out]
    assert not printed, f"{name}: {printed} printed -- got {out!r}"


def test_a_nested_label_prints_no_value_the_pre_change_patterns_hid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The nested corpus, on both surfaces: no value atom the old patterns hid may print now, except
    as the underscored label prefix the RESIDUALS comment names. The reverse count must be above
    zero, or the comparison proved nothing."""
    corpus = _nested_label_lines()
    assert _BRACED_THEN_QUOTE_LINE.replace("MEFOR_X", "MEFOR_A_PW") in corpus
    newly, hidden_now = _newly_printed_atoms(monkeypatch, _shipped(), corpus)
    assert not newly, f"{len(newly)} value atoms newly printed, first: {newly[:3]}"
    assert hidden_now > 0, "the new patterns hid nothing the old printed, so nothing was compared"


#: The guard and the quote after it, as ``_MEFOR_SECRET``'s braced form spells them in both copies.
_BRACED_CLOSER_GUARD = r"(?![^\s'\"])"
_BRACED_CLOSER_QUOTE = _BRACED_CLOSER_GUARD + r"['\"]?"


def test_the_nested_arm_finds_the_braced_closer_leak(monkeypatch: pytest.MonkeyPatch) -> None:
    """THE POSITIVE CONTROL. With the quote after the braced closer taken back out of
    ``_MEFOR_SECRET`` in both copies, as it stood at 55490b2869, the nested arm must find the
    review's line printing its tail."""
    mutated = _shipped()
    for module in (scrub_mod, redact_mod):
        pattern: re.Pattern[str] = module._MEFOR_SECRET
        assert _BRACED_CLOSER_QUOTE in pattern.pattern, f"{module.__name__}._MEFOR_SECRET changed"
        source = pattern.pattern.replace(_BRACED_CLOSER_QUOTE, _BRACED_CLOSER_GUARD, 1)
        mutated[module]["_MEFOR_SECRET"] = re.compile(source, pattern.flags)
    newly, _hidden_now = _newly_printed_atoms(monkeypatch, mutated, _nested_label_lines())
    line = _BRACED_THEN_QUOTE_LINE.replace("MEFOR_X", "MEFOR_A_PW")
    assert any(repr(line) in row for row in newly), (
        f"the arm missed {line!r}; it found {len(newly)} others, first {newly[:2]}"
    )


def _accepting_an_empty_quote(module: ModuleType, source: str) -> str:
    """``source`` with both empty-quote refusals undone: the guarded walk's ``++`` and
    ``_MEFOR_SECRET``'s no-space quoted branch. Each alone is masked by the other."""
    guarded = module._GUARDED_QUOTED_VALUE
    assert guarded.count("++(?=") == 2, f"{module.__name__}._GUARDED_QUOTED_VALUE changed"
    source = source.replace(guarded, guarded.replace("++(?=", "*+(?="))
    return source.replace(r"['\"][^\s'\"]++['\"]", r"['\"][^\s'\"]*+['\"]")


def _taking_a_quote_after_a_spaced_brace(module: ModuleType, source: str) -> str:
    """``source`` with ``_MEFOR_SECRET``'s spaced braced value taking a trailing quote again."""
    spaced = module._GUARDED_BRACED_VALUE + _BRACED_CLOSER_GUARD + "|"
    return source.replace(spaced, module._GUARDED_BRACED_VALUE + _BRACED_CLOSER_QUOTE + "|")


@pytest.mark.parametrize(
    "undo",
    (_accepting_an_empty_quote, _taking_a_quote_after_a_spaced_brace),
    ids=("empty-quote", "spaced-brace-quote"),
)
def test_the_nested_arm_finds_each_second_round_fix_undone(
    undo: Callable[[ModuleType, str], str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """THE POSITIVE CONTROLS for the second review round's fixes: each, undone in both copies, must
    make the nested arm find a newly printed value. Each undo must change ``_MEFOR_SECRET``, or it
    proves nothing."""
    mutated = _shipped()
    for module in (scrub_mod, redact_mod):
        for name, pattern in mutated[module].items():
            mutated[module][name] = re.compile(undo(module, pattern.pattern), pattern.flags)
        before = module._MEFOR_SECRET.pattern
        assert mutated[module]["_MEFOR_SECRET"].pattern != before, f"{module.__name__}: no change"
    newly, _hidden_now = _newly_printed_atoms(monkeypatch, mutated, _nested_label_lines())
    assert newly, "with the fix undone the nested arm found nothing, so it cannot see that fix"


#: Lines where ``_CREDENTIAL_KV``'s quoted value must run on past a later label's opening quote, and
#: the value pieces that must not print. The first three printed on both copies before this change;
#: the fourth printed only after the stop, which is the regression a review found.
_RUN_ON_SHAPES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("password='rn-A1 rn-A2, private_key='rn-B1 rn-B2'", ("rn-A1", "rn-A2", "rn-B1", "rn-B2")),
    ('password="rn-C1, encryption_key="rn-D1 rn-D2"', ("rn-C1", "rn-D1", "rn-D2")),
    ("password='rn-E1 (truncated), secret='rn-F1 rn-F2'", ("rn-E1", "rn-F1", "rn-F2")),
    (
        "pass='rn-G1 rn-G2+MEFOR_B_PW: rn-G3,private_key='rn-H1 rn-H2'",
        ("rn-G1", "rn-G2", "rn-G3", "rn-H1", "rn-H2"),
    ),
)


@pytest.mark.parametrize(
    "case", _RUN_ON_SHAPES, ids=("then-key", "double-quoted", "same-family", "after-a-mefor-stop")
)
def test_a_quoted_credential_runs_on_past_a_later_labels_opening_quote(
    case: tuple[str, tuple[str, ...]],
) -> None:
    """No value piece prints on any surface."""
    line, values = case
    assert values, f"no value pieces to look for in {line!r}, so the scan checks nothing"
    for surface, apply in _SWALLOW_SURFACES:
        out = apply(line)
        printed = [value for value in values if value in out]
        assert not printed, f"{surface}: {printed} printed -- got {out!r}"


def test_the_run_on_shapes_print_under_the_plain_quoted_value(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """THE POSITIVE CONTROL. With :data:`_PLAIN_QUOTED_VALUE` put back into ``_CREDENTIAL_KV`` in both
    copies, every run-on shape must print a value, or the test above cannot fail."""
    _secret_passes_only(monkeypatch)
    for module in (scrub_mod, redact_mod):
        kv: re.Pattern[str] = module._CREDENTIAL_KV
        assert module._KV_QUOTED_VALUE in kv.pattern, f"{module.__name__}._CREDENTIAL_KV lost it"
        plain = kv.pattern.replace(module._KV_QUOTED_VALUE, _PLAIN_QUOTED_VALUE)
        monkeypatch.setattr(module, "_CREDENTIAL_KV", re.compile(plain, kv.flags))
    for line, values in _RUN_ON_SHAPES:
        for surface, apply in (
            ("scrub_credentials", scrub_credentials),
            ("redact", redact_log_line),
        ):
            assert any(value in apply(line) for value in values), f"{surface}: {line!r} hid all"


@pytest.mark.parametrize("fold", ("ſ", "ı"), ids=("long-s", "dotless-i"))
def test_a_fold_character_label_stops_the_run_on_in_both_copies(fold: str) -> None:
    """A later label spelled with a fold character must keep its value on both surfaces.

    The bundle copy's walks do not fold case, so before the inner walk stopped at every character
    outside ASCII, its run-on swallowed such a label and printed the value the write-time copy hid."""
    label = "ſecret" if fold == "ſ" else "ıntake_api_key_next"
    line = f"password='fc-A1 token=' {label}='fc-B1 fc-B2' tail"
    for surface, apply in (("scrub_credentials", scrub_credentials), ("redact", redact_log_line)):
        out = apply(line)
        printed = [value for value in ("fc-A1", "fc-B1", "fc-B2") if value in out]
        assert not printed, f"{surface}: {printed} printed -- got {ascii(out)}"


def test_both_copies_of_each_stopped_pattern_agree() -> None:
    """The two modules restate these patterns by hand, and a one-sided edit must red HERE.

    They differ on purpose in spelling -- a scoped fold here, a derived alternation there -- so the
    check is on what they MATCH, over an ASCII corpus where those spellings are equivalent. The quoted
    values, the review shapes and the structured lines are in it because they are what reach the
    braced and quoted alternates; the swallow family alone never does.

    Since BACKLOG #5545 this module's patterns also read camelCase and compound key labels, which
    the copy does not, so the copy is compared with ``secretscrub._pre_camel`` of each: the reading
    without them, which ``scrub_credentials`` keeps beside the shipped one. The camelCase lines
    below are there so that comparison meets the shapes the two readings differ on (found by code
    review)."""
    corpus = [
        *_swallow_family(),
        *(line for line, _values, _labels in SWALLOW_EXAMPLES),
        *(fam.line for fam in FAMILIES),
        *ORDINARY_DIAGNOSTICS,
        *(case.line for case in QUOTED_VALUES),
        *_REVIEW_SHAPES,
        *_structured_lines(2000),
        # Every fifth nested line: the braced MEFOR_ value's trailing quote is spelled in both copies.
        *_nested_label_lines()[::5],
        "accessToken=zq1",
        'token=zq1;accessToken="zq2 zq3"',
        "AccountKey=zq1;x=1",
        "storageAccountKey=zq1,region=x",
        "clientSecret:\npassword: zq1",
    ]
    compared = 0
    for name in _STOPPED_PATTERNS:
        ours, theirs = getattr(redact_mod, name), scrub_mod._pre_camel(getattr(scrub_mod, name))
        for line in corpus:
            spans = [m.span() for m in ours.finditer(line)]
            assert spans == [m.span() for m in theirs.finditer(line)], f"{name} differs on {line!r}"
            compared += len(spans)
    assert compared > 1000, f"only {compared} matches were compared"


def test_every_keyword_passes_the_stops_first_letter_gate() -> None:
    """The stop gates its keyword alternation on the keyword's first letter. A keyword whose first
    letter the gate lacks would never stop a value, silently. Driven by the vocabulary tuples, so a
    word added to them reaches this check in both copies. The value is a closed quote, because the
    stop only fires before one."""
    words = scrub_mod._CREDENTIAL_WORDS + scrub_mod._KEY_MATERIAL_WORDS + scrub_mod._TOKEN_WORDS
    for module in (scrub_mod, redact_mod):
        label = re.compile(module._QUOTED_LABEL)
        for word in words:
            for spelling in (word, word.upper()):
                assert label.match(f'{spelling}="v w"'), (
                    f"{module.__name__}: {spelling} misses the gate"
                )


def test_every_keyword_is_a_run_on_label_in_both_copies() -> None:
    """``_RUN_ON_LABEL`` restates the keyword alternation and its first-letter gate by hand in the
    bundle copy. A word added to the vocabulary tuples but not there would silently stop the run-on
    for that label in the support bundle. Driven by the tuples, so the drift reds here."""
    words = scrub_mod._CREDENTIAL_WORDS + scrub_mod._KEY_MATERIAL_WORDS + scrub_mod._TOKEN_WORDS
    for module in (scrub_mod, redact_mod):
        label = re.compile(module._RUN_ON_LABEL)
        for word in (*words, "MEFOR_A_PW"):
            for spelling in {word, word.upper()}:
                assert label.match(f"{spelling}= "), f"{module.__name__}: {spelling} is no label"


#: The input the growth arm runs: a long MEFOR_MEFOR_... name inside a token value, ending on a quote
#: so the fast path cannot take it and every run is checked.
def _mefor_run(length: int) -> str:
    return "token=x;" + "MEFOR_" * (length // 6) + '"'


def test_the_value_walk_grows_linearly_in_line_length() -> None:
    """The stop is checked inside every plain value, on log text an attacker can influence, so it must
    stay linear. THE POSITIVE CONTROL is the same pattern with the MEFOR_ branch's ``\\b`` swapped for
    the lookbehind ``(?<![A-Za-z0-9])``, which fires after every "_" where ``\\b`` cannot: then every
    "_" starts a walk to the end of the run, which is the quadratic the ``\\b`` is there to stop.
    Measured 2026-10-04: 7.7x for the shipped pattern against 48x to 50x for the control, across the
    same 8x span."""
    head = r"\b(?-i:MEFOR_"
    for module in (scrub_mod, redact_mod):
        shipped: re.Pattern[str] = module._BEARER
        assert head in shipped.pattern, f"{module.__name__}._BEARER lost its MEFOR_ branch head"
        control = re.compile(
            shipped.pattern.replace(head, r"(?<![A-Za-z0-9])(?-i:MEFOR_"), shipped.flags
        )
        control_growth = _walk_growth(control)
        assert control_growth > _MAX_GROWTH, (
            f"{module.__name__}: the quadratic control grew only {control_growth:.1f}x, so this "
            "box or this input cannot show the hazard and the shipped reading proves nothing"
        )
        growth = _walk_growth(shipped)
        assert growth <= _MAX_GROWTH, (
            f"{module.__name__}._BEARER grew {growth:.1f}x for 8x the line length, against "
            f"{control_growth:.1f}x for the quadratic control in this same run"
        )


def _walk_growth(pattern: re.Pattern[str]) -> float:
    """Time at the long length over time at the short one, on :func:`_mefor_run`, through
    :func:`_growth_between`, whose docstring records why two separate minima are not enough."""
    return _growth_between(
        lambda text: pattern.sub("x", text),
        _mefor_run(_GROWTH_LENGTHS[0]),
        _mefor_run(_GROWTH_LENGTHS[1]),
        rounds=5,
    )


#: Inputs for the run-on walks, each about ``length`` long: the outer walk checking for a label before
#: every run, the inner walk doing the same, the slow path forced by a closer after "=", and a MEFOR_
#: run.
_RUN_ON_GROWTH_SHAPES: tuple[Callable[[int], str], ...] = (
    lambda length: "password='" + "pass " * (length // 5),
    lambda length: "password='x, token='" + "pwd " * (length // 4) + "'",
    lambda length: "password='" + "a=" * (length // 2) + "'",
    lambda length: "password='" + "MEFOR_" * (length // 6),
)


def test_the_run_on_walks_grow_linearly_in_line_length() -> None:
    """``_KV_QUOTED_VALUE`` checks for a label in front of every run inside a quoted value, on text
    an attacker can influence, so it must stay linear. A bound with no quadratic control beside it,
    unlike the stop's growth test above: it pins that nothing here grows faster than about linear,
    on shapes the second review round timed at 7.6x to 8.3x for 8x the length."""
    for module in (scrub_mod, redact_mod):
        pattern: re.Pattern[str] = module._CREDENTIAL_KV

        def sub(text: str, pattern: re.Pattern[str] = pattern) -> str:
            return pattern.sub("x", text)

        for shape in _RUN_ON_GROWTH_SHAPES:
            growth = _growth_between(
                sub, shape(_GROWTH_LENGTHS[0]), shape(_GROWTH_LENGTHS[1]), rounds=5
            )
            assert growth <= _MAX_GROWTH, (
                f"{module.__name__}._CREDENTIAL_KV grew {growth:.1f}x for 8x the length on "
                f"{shape(16)!r}"
            )


# --- BACKLOG #2694: the bundle's second credential layer is the write-time vocabulary ------------

#: A credential word no vocabulary knows, and a value for it. Synthetic.
_NEW_WORD = "zqvault"
_NEW_WORD_VALUE = "zq-Vocab_Val-41"
_NEW_WORD_LINE = f"unseal failed {_NEW_WORD}={_NEW_WORD_VALUE} for svc"


def test_a_word_added_to_the_shared_vocabulary_reaches_both_surfaces(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A word added to ``secretscrub`` is scrubbed by the write-time pass, the handler filter and the
    bundle redactor, with no edit to ``support/redact.py``: closing step 2 of BACKLOG #2694, in the
    direction #2694 closes. The other direction stays open. A word added only to the bundle's own
    copy does not reach the write-time filters, which is why that copy is still kept in step by hand.

    The word goes in the way a real edit would: into ``_CREDENTIAL_WORDS``' alternation in the
    pattern, and into the admission gates, so the gate cannot refuse the line before the pattern
    runs. The control first shows every surface prints the value while no vocabulary knows it."""
    printed = [
        name for name, apply in _SWALLOW_SURFACES if _NEW_WORD_VALUE in apply(_NEW_WORD_LINE)
    ]
    assert len(printed) == len(_SWALLOW_SURFACES), f"control: only {printed} printed the value"

    words = (*scrub_mod._CREDENTIAL_WORDS, _NEW_WORD)
    # The label group only. The same words also sit inside the value classes' stop, as part of a
    # longer alternation, and this test is about the label.
    label_group = "(?:" + scrub_mod._alternation(scrub_mod._CREDENTIAL_WORDS) + "))"
    source = scrub_mod._CREDENTIAL_KV.pattern
    assert source.count(label_group) == 1, "the vocabulary's label group moved; rebuild this"
    monkeypatch.setattr(
        scrub_mod,
        "_CREDENTIAL_KV",
        re.compile(source.replace(label_group, "(?:" + scrub_mod._alternation(words) + "))")),
    )
    monkeypatch.setattr(scrub_mod, "_CREDENTIAL_HINT", scrub_mod._folded(words))
    monkeypatch.setattr(scrub_mod, "_ANY_HINT", (*scrub_mod._ANY_HINT, _NEW_WORD))

    for surface, apply in _SWALLOW_SURFACES:
        out = apply(_NEW_WORD_LINE)
        assert _NEW_WORD_VALUE not in out, f"{surface}: the new word's value printed -- {out!r}"
        assert f"{_NEW_WORD}=" in out, f"{surface}: the new word's label was lost -- {out!r}"


def _fold_head_two_label_lines() -> list[str]:
    """Two-label lines whose FIRST label has a fold-character head: the shape on which the shared
    pass alone printed values the bundle's own copy hid (BACKLOG #2694). The heads are every
    character :func:`_measured_letter_folds` finds. The labels and separators are a subset of the
    swallow family's, picked from the shapes that printed, so each line carries ``vq`` atoms."""
    return [
        f"connect failed {head}_{first}=vq1-a_b{sep}{second}={value} for svc"
        for head in sorted(_measured_letter_folds())
        for first in ("password", "authorization", "private_key", "token")
        for sep in ("_", ".", "-", ":", "|")
        for second in ("password", "ad_password", "token", "private_key")
        for value in ("'vq2 vq3'", '"vq4 vq5"', "{vq6;vq7}")
    ]


def _newly_printed(corpus: list[str], before: list[str], after: list[str]) -> list[str]:
    """Lines where ``after`` prints a value atom that ``before`` hid. Unlike
    :func:`_newly_printed_atoms` it excuses no atom printed as a label prefix: both sides here run
    the same first layer, so that trade, where it happens, happens on both."""
    return [
        line
        for line, old, new in zip(corpus, before, after, strict=True)
        if any(_prints(atom, new) and not _prints(atom, old) for atom in set(_ATOM.findall(line)))
    ]


def test_the_bundle_prints_nothing_its_own_passes_hid(monkeypatch: pytest.MonkeyPatch) -> None:
    """The second layer may only hide more. Whole ``redact_log_line``, PHI pass included, with and
    without ``scrub_credentials``: no value atom the bundle's own passes hid may print.

    The full probe behind ``redact_log_line``'s comment ran 822,616 lines; this is the slice that
    found the defect, plus a seeded structured corpus. Two other arms keep it honest. The layer must
    hide something, or it is dead weight. And the shared pass ALONE (the own patterns disabled) must
    still print something the own copy hid ON THE FOLD-HEAD LINES: that is the measured reason the
    copy stays, and it is the control showing this comparison can fail. That arm reads the fold-head
    slice only, because the shared pass alone also prints on some ASCII structured lines, and those
    would keep it green after the fold-head residual closed."""
    fold_head = _fold_head_two_label_lines()
    corpus = [*fold_head, *_structured_lines(3000), *_REVIEW_SHAPES]
    shipped = [redact_log_line(line) for line in corpus]
    with monkeypatch.context() as patch:
        patch.setattr(redact_mod, "scrub_credentials", lambda text, *, placeholder: text)
        own_only = [redact_log_line(line) for line in corpus]
    with monkeypatch.context() as patch:
        for name in _applied_pattern_names(scrub_mod, "_run"):
            patch.setattr(redact_mod, name, NEVER_MATCHES)
        shared_only = [redact_log_line(line) for line in corpus]

    weaker = _newly_printed(corpus, own_only, shipped)
    assert not weaker, f"{len(weaker)} lines print a value the own passes hid, first {weaker[:3]}"
    assert _newly_printed(corpus, shipped, own_only), "the second layer hid nothing on this corpus"
    n = len(fold_head)
    assert _newly_printed(fold_head, own_only[:n], shared_only[:n]), (
        "the shared pass alone no longer prints anything the bundle's own copy hid. If secretscrub "
        "closed the fold-head residual, BACKLOG #2694's remainder may be ready: try deleting the "
        "copy in support/redact.py and re-run the probe described above redact_log_line."
    )


def test_a_line_that_arrives_holding_the_placeholder_is_not_split_at_it() -> None:
    """The second layer splits at this module's placeholder, so a value written with the placeholder
    text in front of it must not cut a fold-head label off from its value. The first layer cannot
    read a fold-head label, so only the second layer stands between this value and the archive."""
    line = f"connect failed {chr(0x212A)}_password=[REDACTED]zq-Lit_Val-52 for svc"
    out = redact_log_line(line)
    assert "zq-Lit_Val-52" not in out, out


# --- BACKLOG #2999: a label right after a percent-encoded character -------------------------------

#: A synthetic credential: shorter than ``_LONG_B64``'s 24 and holding "-" and "_", so the bundle's
#: long-base64 sweep cannot be what hides it.
_PCT_VALUE = "zq-Pct_Val-29"

#: Every encoded glue character the verifier measured, and the lower-case spelling of each escape
#: that has a letter in it.
_PCT_GLUE = tuple(
    sorted(
        {
            f"%{spelling}"
            for code in ("2C", "22", "3B", "20", "3D", "3A", "7C", "26")
            + ("7B", "7D", "27", "2F", "3F", "23", "2B", "40")
            for spelling in (code, code.lower())
        }
    )
)

#: One label of each family, with the separator each pattern reads, plus the bare auth scheme.
_PCT_CREDENTIALS = (
    f"password={_PCT_VALUE}",
    f"pwd: {_PCT_VALUE}",
    f"secret={_PCT_VALUE}",
    f"token={_PCT_VALUE}",
    f"session: {_PCT_VALUE}",
    f"api_key={_PCT_VALUE}",
    f"private_key={_PCT_VALUE}",
    f"encryption_key: {_PCT_VALUE}",
    f"bearer {_PCT_VALUE}",
)

#: The four patterns whose start #2999 widened, named the same in both copies. ``_MEFOR_SECRET`` keeps
#: ``\b``; ``secretscrub._LABEL_START``'s comment says why.
PCT_STARTED = ("_BEARER", "_AUTH_SCHEME", "_CREDENTIAL_KV", "_KEY_MATERIAL")


def _through_the_installed_chain(line: str) -> str:
    """``line`` through every filter ``_install_phi_filters`` puts on a handler, in its order."""
    handler = logging.NullHandler()
    _install_phi_filters(handler)
    record = logging.LogRecord("mefor.test", logging.ERROR, __file__, 1, "%s", (line,), None)
    assert handler.filter(record)
    return record.getMessage()


_PCT_SURFACES: tuple[tuple[str, Callable[[str], str]], ...] = (
    ("scrub_credentials", scrub_credentials),
    ("CredentialScrubFilter", _write_time_filtered),
    ("installed chain", _through_the_installed_chain),
    ("redact_log_line", redact_log_line),
)


def _pct_lines(glue: str) -> list[str]:
    """Each credential glued by ``glue``, in a URL query and in free text."""
    return [
        line
        for credential in _PCT_CREDENTIALS
        for line in (
            f"GET /fhir/Patient?identifier=a1{glue}{credential} HTTP/1.1",
            f"lookup failed x{glue}{credential}",
        )
    ]


@pytest.mark.parametrize("glue", _PCT_GLUE)
def test_a_label_right_after_a_percent_escape_is_read_on_every_surface(glue: str) -> None:
    """The escape's last hex digit is a word character, so ``\\b`` did not fire before a glued
    label, and its value printed on every surface. The label must survive too, so a reader still
    sees which credential it was."""
    for line in _pct_lines(glue):
        for surface, apply in _PCT_SURFACES:
            out = apply(line)
            assert _PCT_VALUE not in out, f"{surface}: {out!r}"
        label = re.split(r"[:= ]", line.split(glue, 1)[1], maxsplit=1)[0]
        assert label in scrub_credentials(line), line


def test_the_percent_escape_arm_fails_with_the_old_label_start(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """THE CONTROL for the arm above: with ``\\b`` back as the start of the four patterns, in both
    copies, every credential it plants prints on every surface but the installed chain, where the
    URL query filter catches the ``token=`` lines. So the start is what does the work."""
    for module in (scrub_mod, redact_mod):
        for name in PCT_STARTED:
            pattern: re.Pattern[str] = getattr(module, name)
            assert pattern.pattern.count(module._LABEL_START) == 1, f"{module.__name__}.{name}"
            old = pattern.pattern.replace(module._LABEL_START, r"\b")
            monkeypatch.setattr(module, name, re.compile(old, pattern.flags))
    for line in _pct_lines("%2C"):
        printed = [name for name, apply in _PCT_SURFACES if _PCT_VALUE in apply(line)]
        assert {"scrub_credentials", "CredentialScrubFilter", "redact_log_line"} <= set(printed), (
            line,
            printed,
        )


@pytest.mark.parametrize(
    "line",
    [
        "ab12cdpassword reset for svc",
        "%41BCtoken expired",
        "x%2Ctokens: 3 left",
        "page%3Dtoken_count=4",
        "x%2Cpasswords=3",
        "x%2Ckey=abc",
    ],
)
def test_a_word_that_only_holds_a_label_word_after_an_escape_is_left_alone(line: str) -> None:
    """THE OVER-REDACTION CONTROL (closing step 3): a hex-looking word that ends in a label word, a
    plural or longer word, and the bare ``key`` this vocabulary leaves out are not labels."""
    assert scrub_credentials(line) == line
    assert _write_time_filtered(line) == line


@pytest.mark.parametrize("glue", ["%20", "%2C", "%3B"])
@pytest.mark.parametrize("outer", ["password", "token", "secret", "api_key"])
def test_a_mefor_label_after_an_escape_inside_a_quoted_value_keeps_it_closed(
    glue: str, outer: str
) -> None:
    """Why ``_MEFOR_SECRET`` keeps ``\\b`` (code review of BACKLOG #2999). With the escape start it
    read the inner label, took the outer value's closing quote with its own value, and "pq2"
    printed. The whole outer value must stay hidden."""
    line = f"connect failed {outer}='pq1 pq2{glue}MEFOR_X=v' rest"
    for surface, apply in _PCT_SURFACES:
        out = apply(line)
        assert "pq2" not in out and "pq1" not in out, f"{surface}: {out!r}"


#: Inputs for the growth arm below. Each is about ``length`` long: an escape before every run, one
#: segment after each escape, and one long segment right after an escape, which a start that could
#: fire inside a word would re-walk from every character.
_PCT_GROWTH_SHAPES: tuple[Callable[[int], str], ...] = (
    lambda length: "%2C" * (length // 3),
    lambda length: "%2Ca_" * (length // 5),
    lambda length: "%2C" + "a" * length + "_b",
)


def test_the_percent_escape_start_grows_linearly_in_line_length() -> None:
    """The start runs on every record, on text an attacker can influence, so it must stay linear.
    THE POSITIVE CONTROL is ``_BEARER`` with a start that fires inside a word run: every character
    of the long segment then starts a walk to its end, which is the quadratic. The control runs at
    512 and 4,096 characters, the same 8x span: at 16 KB one quadratic call takes about 2 s."""
    for module in (scrub_mod, redact_mod):
        shipped: re.Pattern[str] = module._BEARER
        control = re.compile(
            shipped.pattern.replace(module._LABEL_START, r"(?:\b|(?<=[%0-9A-Za-z]))"),
            shipped.flags,
        )
        long_segment = _PCT_GROWTH_SHAPES[-1]
        control_growth = _growth_between(
            partial(control.sub, "x"), long_segment(512), long_segment(4096), rounds=5
        )
        assert control_growth > _MAX_GROWTH, (
            f"{module.__name__}: the quadratic control grew only {control_growth:.1f}x, so this box "
            "or this input cannot show the hazard and the shipped reading proves nothing"
        )
        for name in PCT_STARTED:
            pattern: re.Pattern[str] = getattr(module, name)
            for shape in _PCT_GROWTH_SHAPES:
                growth = _growth_between(
                    partial(pattern.sub, "x"),
                    shape(_GROWTH_LENGTHS[0]),
                    shape(_GROWTH_LENGTHS[1]),
                    rounds=5,
                )
                assert growth <= _MAX_GROWTH, (
                    f"{module.__name__}.{name} grew {growth:.1f}x for 8x the length on "
                    f"{shape(16)!r}, against {control_growth:.1f}x for the quadratic control"
                )


# --- BACKLOG #3038: a token-family label written as a quoted key ---------------------------------

#: A synthetic credential, under ``_LONG_B64``'s length and holding "-" and "_".
_QK_VALUE = "zq-Qkey_Val-38"

#: The token-family keys: every ``_TOKEN_WORDS`` member, and one reached through the prefix.
_QK_KEYS = (*scrub_mod._TOKEN_WORDS, "access_token")


def _quoted_key_lines(key: str) -> list[str]:
    """``key`` as a double-quoted JSON key with and without a space, and as a single-quoted dict key,
    plus a basic-scheme value under it."""
    return [
        '{"' + key + '": "' + _QK_VALUE + '", "n": 1}',
        '{"' + key + '":"' + _QK_VALUE + '"}',
        "{'" + key + "': '" + _QK_VALUE + "'}",
        '{"' + key + '": "Basic ' + _QK_VALUE + '"}',
    ]


@pytest.mark.parametrize("key", _QK_KEYS)
def test_a_token_family_quoted_key_is_read_as_a_label(key: str) -> None:
    """The closing quote of a JSON or dict key sat between the token label and its colon, and
    ``_BEARER`` took no quote there, so the value printed on both scrub surfaces. The label is kept,
    so a reader still sees which credential it was."""
    for line in _quoted_key_lines(key):
        for surface, apply in _SWALLOW_SURFACES:
            out = apply(line)
            assert _QK_VALUE not in out, f"{surface}: {out!r}"
            assert key in out, f"{surface}: the label was lost -- {out!r}"


def _without_the_quoted_token_head(module: ModuleType) -> dict[str, re.Pattern[str]]:
    """``module``'s five stopped patterns with the quote taken back out of ``_LABEL_HEAD``'s token
    alternate, and ``_BEARER`` left as shipped."""
    head = module._LABEL_HEAD
    if module is scrub_mod:
        token = scrub_mod._alternation(scrub_mod._TOKEN_WORDS) + ")"
    else:
        token = "bearer|authorization|token|session|api[_-]?key)"
    quoted = token + r"\b(?:['\"]\s*+:|\s*+[:=])"
    assert head.count(quoted) == 1, f"{module.__name__}: the token alternate moved"
    old_head = head.replace(quoted, token + r"\b\s*+[:=]")
    patterns: dict[str, re.Pattern[str]] = {}
    for name in _STOPPED_PATTERNS:
        pattern: re.Pattern[str] = getattr(module, name)
        patterns[name] = re.compile(pattern.pattern.replace(head, old_head), pattern.flags)
    return patterns


def test_a_later_quoted_token_key_still_stops_a_plain_value(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``_LABEL_HEAD`` takes the same quote, so a plain value before a quoted token key stops there
    and the key's own pattern reads it. THE CONTROL: with the quote taken back out of that head
    alone, the plain value runs over the key and its value prints."""
    line = 'api_token=x;session":"vq1 vq2"'
    for surface, apply in _SWALLOW_SURFACES:
        assert "vq1" not in apply(line), surface
    for module in (scrub_mod, redact_mod):
        for name, pattern in _without_the_quoted_token_head(module).items():
            monkeypatch.setattr(module, name, pattern)
    assert all("vq1" in apply(line) for _surface, apply in _SWALLOW_SURFACES), "control"


def test_a_token_quoted_key_takes_no_braced_value() -> None:
    """``_BEARER`` still takes no braced value (BACKLOG #2966): a dict under a quoted ``session`` key
    loses only its "{", exactly as the bare ``session={...}`` shape does."""
    for key_shape in ('{"session": ', "session="):
        line = key_shape + '{"u": "x"} tail'
        out = scrub_credentials(line)
        assert out.endswith(f'session={CREDENTIAL_PLACEHOLDER}"u": "x"}} tail'), out


# --- BACKLOG #5546, #5547, #5548, #5550: the masked tails are mask-only ---------------------------
#
# Each tail is written back masked, one character for one, after a match the tail leaves as it was.
# So against the patterns without the tails, which ``_strip_tails``' swaps rebuild here, every
# surface must print a line of the same length that differs only where it now reads "x". Three
# earlier designs for these rows failed exactly that: a widened value took a later label's head, a
# later stage shortened the line, and written spaces split an HL7 field run. The refusal criterion
# is the design's: one corpus line of another length, or differing at a character that is not "x",
# and the design is refuted.

#: Shapes each tail takes, then shapes each refuses, with ``vq`` atoms. The last three are the guard
#: lines the controls below need: a bytes literal holding a label, padding after a label word, and a
#: token run glued to a camelCase label.
_TAKEN_TAIL_SHAPES = (
    '{"Authorization": "Basic vq1vq2=="}',
    "{'Authorization': 'Bearer vq1.vq2-vq3=='}",
    '{"authorization": "basic vq1+vq2/vq3=", "x": 1}',
    "password=b'vq1 vq2'",
    'token=b"vq1 vq2" rest',
    "MEFOR_STORE_PW=b'vq1 vq2'",
    "private_key=b'vq1|vq2'",
    'Authorization: Digest username="vq1", realm="r@h", nonce="vq2", nc=00000001, response="vq3"',
    'authorization: digest username="vq1", uri="/a:b", qop=auth',
    # Batch 20023: a padded or hex-escaped bytes literal (BACKLOG #5547), and a Digest header in a
    # dict repr, with an unquoted first parameter, an absolute uri or a trailing "." (#5548).
    "password=b'vq1vq2=='",
    "token=b'vq1\\x8fvq2\\\\'",
    '{\'Authorization\': \'Digest username="vq1", nonce="vq2", response="vq3"\'}',
    'Authorization: Digest username=vq1, nonce="vq2", response="vq3"',
    'Authorization: Digest username="vq1", uri="https://h.example.invalid/a", response="vq3"',
    'Authorization: Digest username="vq1", nonce="vq2", response="vq3".',
    pem_block("RSA PRIVATE KEY", "\n", "vq1vq2vq3+/==", "vq4vq5"),
    pem_block("OPENSSH PRIVATE KEY", "\\n", "vq1vq2", "vq3=="),
    pem_block(
        "ENCRYPTED PRIVATE KEY",
        "\n",
        "Proc-Type: 4,ENCRYPTED",
        "DEK-Info: AES-128-CBC,0A1B",
        "",
        "vq1",
        end=False,
    ),
    pem_block("EC PRIVATE KEY", "\n", "vq1vq2", "trailing words vq3", end=False),
)
#: A query key only the installed chain's query filter reads, so only that surface masks it.
_QUERY_TAIL_SHAPE = "code=b'vq1 vq2'&state=b\"vq3\""
_REFUSED_TAIL_SHAPES = (
    pem_block("PRIVATE KEY", "\n", "vq1vq2password==", "vq3"),
    pem_block("CERTIFICATE", "\n", "vq1vq2"),
    "password=b'vq1:vq2'",
    '{"Authorization": "Basic vq1==;vq2"}',
    'Authorization: Digest username="vq1"; vq2',
    'MEFOR_X=vq0;authorization:"Basic vq1vq2=="',
    "password=b'vq1 private_key=vq2 vq3'",
    '{"Authorization": "Basic vq1.password=="}',
    '{"Authorization": "Basic vq1Password:vq2"}',
)


_TAIL_SURFACES: tuple[tuple[str, Callable[[str], str]], ...] = (
    ("scrub_credentials", scrub_credentials),
    ("redact_log_line", redact_log_line),
    ("installed chain", _through_the_installed_chain),
    ("scrub_log_text", logging_mod.scrub_log_text),
    ("tray chain", tray_logscrub._scrub_text),
    ("verify detail", safe_detail_text),
)


def _tail_swaps() -> tuple[tuple[str, str], ...]:
    """Every swap that takes the tails out: ``secretscrub``'s own list, and the bundle copy's marker
    on ``digest`` put back as the copy shipped it."""
    return (
        *scrub_mod._TAIL_FRAGMENTS,
        (redact_mod._MARKED_SCHEME_WORDS, redact_mod._SCHEME_WORDS),
    )


def _swapped(source: str, swaps: tuple[tuple[str, str], ...]) -> str:
    """``source`` with each of ``swaps`` applied in order, by exact replace."""
    for old, new in swaps:
        source = source.replace(old, new)
    return source


def _mutated_many(
    swaps: tuple[tuple[str, str], ...],
) -> dict[ModuleType, dict[str, re.Pattern[str]]]:
    """:func:`_mutated` for several swaps, each given as its text, over both copies."""
    mutated: dict[ModuleType, dict[str, re.Pattern[str]]] = {}
    for module in (scrub_mod, redact_mod):
        by_name = {}
        for name in _STOPPED_PATTERNS:
            pattern: re.Pattern[str] = getattr(module, name)
            by_name[name] = re.compile(_swapped(pattern.pattern, swaps), pattern.flags)
        mutated[module] = by_name
    return mutated


def _patch_patterns(
    monkeypatch: pytest.MonkeyPatch,
    swaps: tuple[tuple[str, str], ...],
    *,
    key_block: re.Pattern[str],
) -> None:
    """``swaps`` applied to every stopped pattern of both copies and to the query filter, and
    ``key_block`` patched in for the key-block pass."""
    for module, by_name in _mutated_many(swaps).items():
        for name, pattern in by_name.items():
            monkeypatch.setattr(module, name, pattern)
    query = logging_mod._CREDENTIAL_QUERY_RE
    monkeypatch.setattr(
        logging_mod, "_CREDENTIAL_QUERY_RE", re.compile(_swapped(query.pattern, swaps), query.flags)
    )
    monkeypatch.setattr(scrub_mod, "_PRIVATE_KEY_BLOCK", key_block)
    monkeypatch.setattr(redact_mod, "_PRIVATE_KEY_BLOCK", key_block)


def _tail_outputs(corpus: list[str]) -> dict[str, list[str]]:
    return {surface: [apply(line) for line in corpus] for surface, apply in _TAIL_SURFACES}


def _before_the_tails(monkeypatch: pytest.MonkeyPatch, corpus: list[str]) -> dict[str, list[str]]:
    """Each surface's output over ``corpus`` with every tail and the key-block pass taken out."""
    with monkeypatch.context() as patch:
        _patch_patterns(patch, _tail_swaps(), key_block=NEVER_MATCHES)
        return _tail_outputs(corpus)


#: Shapes a review of the first tail build found breaking the invariant on some surface, kept so
#: none comes back. Each is a later label's quote taken as a closer, a spaced label after a token,
#: a PHI run a masked token cut short, a PEM marker after a scheme word, or a Digest label.
_TAIL_REVIEW_SHAPES = (
    "token=b'x+pwd'='vq1 vq2'",
    "code=b'pwd'=vq3PID|vq4",
    "state=b'secret'=vq5",
    '{"Authorization": "Basic abc.password = \'vq1 vq2\'"}',
    "Authorization: Bearer b'x(secret'={vq1 vq2}",
    " MEFOR_X=b'pwd'=DOE JANE vq1",
    '{"Authorization": "Basic SMITH JOHN Q',
    "password=b'PID|x': vq1",
    'api_key: "Basic ' + pem_block("RSA PRIVATE KEY", "\\n", "AAAA"),
    'Authorization: Digest username="u", password="vq1 vq2" tail',
    'Authorization: "Basic u="vq0"; password="vq1 vq2"',
    pem_marker("BEGIN", "RSA PRIVATE KEY")
    + " \nvq1vq2 \nvq3\n"
    + pem_marker("END", "RSA PRIVATE KEY"),
    # Round two: a body line ending in a label word, its value on the next line; control
    # characters and a carriage marker inside a tail; a sweep joining masked runs.
    pem_marker("BEGIN", "PRIVATE KEY") + "\ntoken\n: vq1 more",
    pem_marker("BEGIN", "PRIVATE KEY") + "\nAAAA/Bearer\nvq2-tok rest",
    pem_marker("BEGIN", "PRIVATE KEY") + "\r\nAAAA/password\r\n= vq3",
    "vq0:pwd: b'a/b vq2'",
    "token=b'a\x1bb'",
    "code=b'+\x00\x00'}",
    'Authorization: Digest username="u", nonce="mfb64:v1:QUJDREVGR0hJSktMTU5PUFFSU1RVVldY"',
    'api_key = b"mfb64%3Av1%3AQUJD"',
    "password=b'hunter2.abcdefghijklmnopqrstuvwxyz0123'",
    pem_block("RSA PRIVATE KEY", "\\n", b64_run(11, 64), b64_run(12, 30) + "=="),
    # Batch 20023 (BACKLOG #5547, #5548): the widened bytes body and Digest grammar beside a label
    # word, a later label, a carriage marker and a URL holding a password.
    "password=b'vq1pwd=='",
    "password=b'vq1\\x41'='vq2 vq3'",
    "token=b'\\x6d\\x66mfb64\\x3av1'",
    "{'Authorization': 'Digest username=\"u\", password=\"vq1 vq2\"'}",
    "{'Authorization': 'Digest realm=\"r\"', 'password': 'vq1 vq2'}",
    'Authorization: Digest uri="postgres://u:vq1@h/db", nonce="vq2"',
    'Authorization: Digest username=u, pwd=vq1, nonce="vq2"',
    'Authorization: Digest username="u", nonce="vq1"., password=vq2',
    'Authorization: Digest username="u", nonce="mfb64:v1:QUJD"].',
)

#: The pieces the tail-aware corpus joins: every tail's trigger and closers, label heads, PHI
#: shapes and the separators between them. The two seeded corpora above hold none of the triggers,
#: so over them alone a tail never fires (found by code review).
_TAIL_FUZZ_PIECES = (
    *('"Basic ', "'Bearer ", '"bearer ', "b'", 'b"', "Digest ", 'username="', ', nonce="'),
    *(pem_marker("BEGIN", "RSA PRIVATE KEY"), pem_marker("END", "RSA PRIVATE KEY")),
    *("\n", "\\n", "==", "=", ":", " = ", "'", '"', "'", '"', " ", " ", ",", ";", "{", "}"),
    *("password", "pwd", "token", "private_key", "MEFOR_X", "Authorization: ", "code"),
    *("SMITH JOHN ", "DOE JANE", "PID|", "|", "^", "2024-01-01", ".", "+", "/", "-", "AAAA"),
    *("\n: ", "\n= ", "/Bearer", "Password", "\x1b", "mfb64:v1:", "[REDACTED]", "<redacted>"),
    *("'Digest ", "\\x41", "\\\\", ', uri="https://', "username=", ").", "]"),
)


def _tail_fuzz_lines(count: int) -> list[str]:
    """``count`` lines from :data:`_TAIL_FUZZ_PIECES` and ``vq`` atoms, seeded."""
    rng = random.Random(5546)
    return [
        "".join(
            f"vq{j}" if rng.random() < 0.25 else rng.choice(_TAIL_FUZZ_PIECES)
            for j in range(rng.randint(3, 16))
        )
        for _ in range(count)
    ]


def _tail_corpus() -> list[str]:
    return [
        *_REVIEW_SHAPES,
        *_TAKEN_TAIL_SHAPES,
        _QUERY_TAIL_SHAPE,
        *_REFUSED_TAIL_SHAPES,
        *_TAIL_REVIEW_SHAPES,
        *_tail_fuzz_lines(3000),
        *_fuzz_lines(2000),
        *_structured_lines(2000),
    ]


def _without_the_comparison(monkeypatch: pytest.MonkeyPatch) -> None:
    """Take out the comparison that keeps the output without the tails wherever the tailed one is
    not mask-only, on every surface, so a control sees what the tail grammar alone does."""
    for module in (scrub_mod, redact_mod, logging_mod):
        monkeypatch.setattr(module, "_mask_only", lambda _before, _after: True)


def _mask_only_breaches(
    monkeypatch: pytest.MonkeyPatch,
    shipped_swaps: tuple[tuple[str, str], ...] = (),
    *,
    compare: bool = True,
) -> list[str]:
    """Every corpus line and surface where the shipped output, with ``shipped_swaps`` applied and the
    comparison taken out unless ``compare``, is not the output without the tails with some of its
    characters written as "x"."""
    corpus = _tail_corpus()
    key_block = _swapped(scrub_mod._PRIVATE_KEY_BLOCK.pattern, shipped_swaps)
    fragments = tuple((_swapped(f, shipped_swaps), b) for f, b in scrub_mod._TAIL_FRAGMENTS)
    with monkeypatch.context() as patch:
        _patch_patterns(
            patch,
            shipped_swaps,
            key_block=re.compile(key_block, scrub_mod._PRIVATE_KEY_BLOCK.flags),
        )
        # So ``_pre_camel`` and ``_without_tails`` strip the loosened tails, as the shipped ones.
        patch.setattr(scrub_mod, "_TAIL_FRAGMENTS", fragments)
        if not compare:
            _without_the_comparison(patch)
        new = _tail_outputs(corpus)
    old = _before_the_tails(monkeypatch, corpus)
    breaches = []
    for surface, _apply in _TAIL_SURFACES:
        for line, before, after in zip(corpus, old[surface], new[surface], strict=True):
            if len(before) != len(after) or any(
                b != a and a != "x" for b, a in zip(before, after, strict=True)
            ):
                breaches.append(f"{surface}: {line!r}\n  before {before!r}\n  after  {after!r}")
    return breaches


def test_every_tail_is_mask_only_on_every_surface(monkeypatch: pytest.MonkeyPatch) -> None:
    """THE INVARIANT. Over the review shapes, the tail shapes and both seeded corpora, on
    ``scrub_credentials``, ``redact_log_line`` and the installed chain: each output has the length
    of the output without the tails, and differs from it only at an "x"."""
    breaches = _mask_only_breaches(monkeypatch)
    assert not breaches, f"{len(breaches)} breaches, first: {breaches[:3]}"


def test_each_taken_tail_shape_is_masked_on_every_surface(monkeypatch: pytest.MonkeyPatch) -> None:
    """The invariant is vacuous if no tail fires: each taken shape must differ from its output
    without the tails, on every surface."""
    corpus = list(_TAKEN_TAIL_SHAPES)
    assert len(corpus) >= 1
    old = _before_the_tails(monkeypatch, corpus)
    new = _tail_outputs(corpus)
    for surface, _apply in _TAIL_SURFACES:
        if surface in ("verify detail", "scrub_log_text"):
            # Each reads without the tails on purpose; verify_leaf and scrub_log_text say why. So
            # each must print what it printed before them.
            assert new[surface] == old[surface], surface
            continue
        same = [
            line for line, a, b in zip(corpus, old[surface], new[surface], strict=True) if a == b
        ]
        assert not same, f"{surface} masked nothing on {same}"
    chain = _through_the_installed_chain(_QUERY_TAIL_SHAPE)
    assert "vq1" not in chain and "vq3" not in chain, chain


@pytest.mark.parametrize("line", _REFUSED_TAIL_SHAPES)
def test_a_refused_tail_shape_prints_byte_for_byte_as_before(
    line: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    new = _tail_outputs([line])
    assert new == _before_the_tails(monkeypatch, [line])


@pytest.mark.parametrize(
    ("guard", "loosened"),
    (
        ("_BYTES_CHARS", "[^'\"{\\r\\n]"),
        ("_NO_LABEL_BEFORE", ""),
        ("_TAIL_END", ""),
    ),
    ids=("bytes-holds-a-colon", "padding-after-a-label-word", "no-end-rule"),
)
def test_the_invariant_sees_each_tail_guard_removed(
    guard: str, loosened: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """THE POSITIVE CONTROLS FOR THE GRAMMAR. The comparison would hide a loosened guard, so it is
    taken out on both sides here: each guard of the tail grammar, loosened in every stopped pattern
    of both copies and in the query filter, must then make the invariant find more breaches than
    the grammar alone leaves. The bytes literal that may hold ":" or "=", the padding refused after
    a label word, and the end rule."""
    fragment: str = getattr(scrub_mod, guard)
    assert any(fragment in getattr(scrub_mod, name).pattern for name in _STOPPED_PATTERNS)
    grammar_alone = len(_mask_only_breaches(monkeypatch, compare=False))
    loosened_count = len(_mask_only_breaches(monkeypatch, ((fragment, loosened),), compare=False))
    assert loosened_count > grammar_alone, (
        f"with {guard} loosened the invariant found {loosened_count} breaches, against "
        f"{grammar_alone} with it in place, so it cannot see that guard"
    )


def test_the_comparison_is_what_keeps_the_tails_mask_only(monkeypatch: pytest.MonkeyPatch) -> None:
    """THE POSITIVE CONTROL FOR THE COMPARISON. Over the same corpus, with the comparison taken out,
    the tail grammar alone breaks the invariant somewhere, so the green invariant above is the
    comparison's work, and the invariant can see the comparison removed."""
    assert _mask_only_breaches(monkeypatch, compare=False), "the grammar alone breaks nothing"


def test_a_scheme_token_after_an_earlier_plain_value_still_prints() -> None:
    """A RESIDUAL. The earlier value runs on over ``authorization:"`` and no tail follows it, so the
    token prints as it did before. Stopping that value before the label, as a quoted scheme-token
    branch of ``_QUOTED_LABEL`` would, shortens the earlier match and breaks the invariant above."""
    line = 'MEFOR_X=a;authorization:"Basic vq1vq2=="'
    for _surface, apply in _TAIL_SURFACES:
        assert "vq1vq2" in apply(line)
