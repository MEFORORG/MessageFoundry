# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5386's remainder (batch 20010): the DSN password shapes, read through public entry
points only.

Synthetic values only. This file imports no private name, so it collects and runs on the code
before each pull request that built part of the row, and each group below names the first-parent
commit it fails on. A test file a pull request added could not show that: each reads a private
name the same pull request adds, so on its parent it fails to collect rather than failing on the
shape. The groups:

* ``_ROW_SHAPES``, the row's own two claims, an empty user and a password holding an unencoded
  "@", fail on ``0198c09b6cb``, the parent of engine PR 3019.
* ``_PERCENT_SHAPES``, added item 3's "%", fail on ``c4a75b6d489``, the parent of engine PR 3127.
* ``_WAVE3_SHAPES``, added item 3's "[" and "]", a user holding one "@" and a password's leading
  "@", fail on ``175a588a137``, the parent of engine PR 3134.
* ``_ITEM4_SHAPES``, added item 4's ";" tail after a user's placeholder, fail on ``95845c9d306``,
  the parent of engine PR 3142.
* ``_THIS_CHANGE_SHAPES`` fail on ``4ad697da713``, the ``origin/main`` this change was built on: a
  user holding two "@" and a password after ``user@host:`` that opens with "@". The comment on
  ``secretscrub._WIDE_DSN_PASSWORD`` says how each is read, and what each leaves. The JDBC no-user
  member tail, which earlier heads of this change hid, prints as on ``origin/main``;
  ``_MEMBER_TAIL_RESIDUALS`` pins it.

Each later group's shapes are hidden on every later commit, so a group fails on its own parent and
every commit before it that the shape printed on, and passes from its merge on.
"""

from __future__ import annotations

from collections.abc import Callable

import pytest

from messagefoundry.logging_setup import scrub_log_text
from messagefoundry.secretscrub import scrub_credentials
from messagefoundry.support.redact import redact_log_line


def _chain_then_bundle(line: str) -> str:
    return redact_log_line(scrub_log_text(line))


_ENTRY_POINTS: tuple[Callable[[str], str], ...] = (
    scrub_credentials,
    scrub_log_text,
    redact_log_line,
    _chain_then_bundle,
)
_IDS = ("scrub_credentials", "write-time chain", "redact_log_line", "chain then bundle")

#: Each line, the pieces of its secret that must not print, and text that must survive so an
#: operator can still tell which store it was.
_Shape = tuple[str, tuple[str, ...], str]

_ROW_SHAPES: tuple[_Shape, ...] = (
    ("connect postgres://:Kv9Sec@db.example.invalid/x failed", ("Kv9Sec",), "postgres://:"),
    ("connect redis://:Kv9xZq7w@cache.invalid failed", ("Kv9xZq7w",), "@cache.invalid failed"),
    (
        "connect postgres://svc:p@ss_Kv9@db.example.invalid/x failed",
        ("ss_Kv9",),
        "postgres://svc:",
    ),
    ("connect redis://:p@ss_Kv9@db.example.invalid failed", ("ss_Kv9",), "redis://:"),
)
_PERCENT_SHAPES: tuple[_Shape, ...] = (
    ("connect redis://:p%40Kv9x@db.invalid failed", ("Kv9x",), "redis://:"),
    ("connect redis://:Kv9x%25Zq7@db.invalid failed", ("Kv9x", "Zq7"), "redis://:"),
)
_WAVE3_SHAPES: tuple[_Shape, ...] = (
    ("connect redis://:p[Kv9x]@db.invalid failed", ("Kv9x",), "redis://:"),
    ("connect redis://:Kv9x]Zq7@db.invalid failed", ("Kv9x", "Zq7"), "redis://:"),
    (
        "connect postgres://ops@srv:Kv9_Az@srv.example.invalid/x failed",
        ("Kv9_Az",),
        "://ops@srv:",
    ),
    ("store dsn postgres://svc:@Lead_At-74@db.invalid/m", ("Lead_At-74",), "://svc:@"),
)
_ITEM4_SHAPES: tuple[_Shape, ...] = (
    (
        "connect postgres://svc:Kv9x@Zq7;w@db.example.invalid/x failed",
        ("Kv9x", "Zq7"),
        "@db.example.invalid/x failed",
    ),
    ("connect postgres://svc:Kv9x@Zq7;w;Mx4@db failed", ("Kv9x", "Zq7", "Mx4"), "@db failed"),
)
_THIS_CHANGE_SHAPES: tuple[_Shape, ...] = (
    # A user holding two "@": an e-mail login on a hosted database's user@server form.
    (
        "connect postgres://ops@corp.example@srv:Kv9Sec@srv.example.invalid/x failed",
        ("Kv9Sec",),
        "://ops@corp.example@srv:",
    ),
    ("postgres://a@b@srv:Kv9_Az@srv.example.invalid/x", ("Kv9_Az",), "://a@b@srv:"),
    # A password after user@host that opens with "@"; the "@" signs are kept, as after a plain user.
    ("x postgres://ops@srv:@Kv9x@db.invalid", ("Kv9x",), "://ops@srv:@"),
    ("x postgres://ops@srv:@@Kv9x_Lead@db.invalid", ("Kv9x_Lead",), "://ops@srv:@@"),
)

_GROUPS = (
    ("row", _ROW_SHAPES),
    ("percent", _PERCENT_SHAPES),
    ("wave3", _WAVE3_SHAPES),
    ("item4", _ITEM4_SHAPES),
    ("this", _THIS_CHANGE_SHAPES),
)
_ALL = [
    pytest.param(*shape, id=f"{prefix}-{i}")
    for prefix, group in _GROUPS
    for i, shape in enumerate(group)
]


@pytest.mark.parametrize("call", _ENTRY_POINTS, ids=_IDS)
@pytest.mark.parametrize(("line", "secrets", "kept"), _ALL)
def test_the_dsn_password_is_hidden_on_every_entry_point(
    line: str, secrets: tuple[str, ...], kept: str, call: Callable[[str], str]
) -> None:
    out = call(line)
    for secret in secrets:
        assert secret not in out, out
    assert kept in out, out


#: Lines whose JDBC member tail is the first word of a name, each with what the PHI surfaces must
#: not print: the PHI pass must still read it as one with the next word. A draft of a member-tail
#: pass that deleted the tail printed ``Doe`` and ``JANE`` here (code review).
_NAME_AFTER_TAIL = (
    ("jdbc:sqlserver://db.invalid:1433;sslpassword=P@Jane Doe;", ("Jane", "Doe")),
    ("jdbc:sqlserver://db.invalid:1433;sslpassword=P@DOE JANE 19800102;", ("DOE", "JANE")),
)


@pytest.mark.parametrize("call", _ENTRY_POINTS[1:], ids=_IDS[1:])
@pytest.mark.parametrize(("line", "names"), _NAME_AFTER_TAIL)
def test_a_name_after_a_member_tail_stays_hidden_on_the_phi_surfaces(
    line: str, names: tuple[str, ...], call: Callable[[str], str]
) -> None:
    out = call(line)
    for name in names:
        assert name not in out, out


#: Controls, not fail-befores: each value is hidden on ``origin/main`` by the member pass, which
#: reads a qualified key (``Pwd2=``, ``Password_old=``). A widened match that ran across the key
#: left that pass nothing to read, and the value printed (code review).
_QUALIFIED_KEY_AFTER_A_NEW_READING = (
    ("x postgres://ops@srv:@x@Password_old=Kv9@Sec_77;UID=u", ("Kv9", "Sec_77")),
    ("x postgres://a@b@srv:x@Pwd2=Kv9@Sec_77;UID=u", ("Kv9", "Sec_77")),
    ("x postgres://a@b@srv:x@token_next=Kv9@Sec_77;UID=u", ("Kv9", "Sec_77")),
)


@pytest.mark.parametrize("call", _ENTRY_POINTS, ids=_IDS)
@pytest.mark.parametrize(("line", "secrets"), _QUALIFIED_KEY_AFTER_A_NEW_READING)
def test_a_qualified_member_key_after_a_new_reading_keeps_its_value_hidden(
    line: str, secrets: tuple[str, ...], call: Callable[[str], str]
) -> None:
    out = call(line)
    for secret in secrets:
        assert secret not in out, out


#: A member whose key does not END in a credential word is no key the member pass reads, and the
#: host after the "@" stays as the narrow pass leaves it.
_NOT_A_KEY = (
    "jdbc:sqlserver://db.invalid:1433;passive=true;user=ops@corp.example;",
    "jdbc:sqlserver://db.invalid:1433;passport=x;user=ops@corp.example;",
)


@pytest.mark.parametrize("call", _ENTRY_POINTS, ids=_IDS)
@pytest.mark.parametrize("line", _NOT_A_KEY)
def test_a_member_whose_key_names_no_credential_keeps_the_host(
    line: str, call: Callable[[str], str]
) -> None:
    out = call(line)
    assert out.endswith("@corp.example;") and "ops" not in out, out


#: Lines with no password the new readings may take, each printing whole on every entry point: a
#: port after user@host, a user holding two "@" with a port and no password, and a JDBC string
#: with no "@". A JDBC member that names no credential is `_NOT_A_KEY`'s.
_PRINTS_WHOLE = (
    "connect http://user@host:8080,admin@corp.example failed",
    "connect postgres://ops@corp.example@srv:5432/x failed",
    "jdbc:sqlserver://db.invalid:1433;user=svc;database=d",
)


@pytest.mark.parametrize("call", _ENTRY_POINTS, ids=_IDS)
@pytest.mark.parametrize("line", _PRINTS_WHOLE)
def test_a_line_with_no_password_prints_whole(line: str, call: Callable[[str], str]) -> None:
    assert call(line) == line


#: KNOWN RESIDUALS, pinned as printed: a JDBC no-user member tail prints, as on ``origin/main``.
#: The narrow pass takes the member's key, so no pass after it finds a key to hide the tail
#: under; ``secretscrub._dsn_password_repl`` says why neither writing the key back nor masking the
#: tail was kept. A red means the reading changed, and that docstring and the changelog fragment
#: for BACKLOG #5386 must change with it.
_MEMBER_TAIL_RESIDUALS = (
    ("jdbc:sqlserver://db.invalid:1433;user=svc;sslpassword=P@ss_Sec9;", "ss_Sec9"),
    ("jdbc:sqlserver://db.invalid:1433;dbpwd=Kv9@Zq7_Sec failed", "Zq7_Sec"),
    ("jdbc:sqlserver://db.invalid:1433;sslpassword=P@ss\\Sec9;", "ss\\Sec9"),
    ("url='jdbc:sqlserver://db.invalid:1433;sslpassword=P@ss_Sec9' refused", "ss_Sec9"),
    ("jdbc:sqlserver://db.invalid:1433;sslpassword=P@ss_Sec9|x", "ss_Sec9"),
    ("jdbc:sqlserver://db.invalid:1433;sslpassword=P@ss_Sec9/x", "ss_Sec9"),
    ("jdbc:sqlserver://db.invalid:1433;sslpassword=P@ss_Sec9 = x", "ss_Sec9"),
)


@pytest.mark.parametrize("call", _ENTRY_POINTS, ids=_IDS)
@pytest.mark.parametrize(("line", "printed"), _MEMBER_TAIL_RESIDUALS)
def test_known_residual_a_jdbc_member_tail_prints(
    line: str, printed: str, call: Callable[[str], str]
) -> None:
    assert printed in call(line)


def test_known_residual_a_key_material_member_tail_prints_on_the_bundle_reading() -> None:
    """Pinned as printed: the bundle's own reading prints the tail, as ``origin/main`` does. The
    write-time reading hides it through the camelCase key-material label."""
    line = "jdbc:sqlserver://db.invalid:1433;encryptionKey=P@ss_Sec9;"
    assert "ss_Sec9" in redact_log_line(line)
    assert "ss_Sec9" not in scrub_credentials(line)


def test_known_residual_a_camelcase_key_member_tail_prints_on_the_bundle_reading() -> None:
    """Pinned as printed, as on ``origin/main``: the bundle's own reading prints the tail after a
    camelCase key's "@", and the write-time reading hides it through the camelCase label."""
    line = "jdbc:sqlserver://db.invalid:1433;AccessToken=T@Zq7_Sec"
    assert "Zq7_Sec" in redact_log_line(line)
    for call in (scrub_credentials, scrub_log_text, _chain_then_bundle):
        assert "Zq7_Sec" not in call(line)
