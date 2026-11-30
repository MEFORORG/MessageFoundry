# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #2610 limbs 1 and 4, and review point (c): the AD group maps key on full DNs only.

``_resolve_groups`` used to add each direct group's first CN, and each nested group's
``sAMAccountName``, beside its DN. So a map key written as a short name matched a same-named group in
any organisational unit, and anyone able to create one could take the roles mapped to it. The fix
has two halves, and each is pinned here: the resolver yields DNs only, and both map writes refuse a
key that is not a full DN. Every directory value below is synthetic.
"""

from __future__ import annotations

import gc
import re
from collections.abc import AsyncIterator, Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import httpx
import pytest
import spnego
from fastapi import HTTPException

from messagefoundry.api import create_app
from messagefoundry.api.auth_routes import _canonical_group_dns
from messagefoundry.auth import ldap as ldap_mod
from messagefoundry.auth.ldap import (
    LdapAuthenticator,
    canonical_group_dn,
    is_group_dn,
    kerberos_principal,
)
from messagefoundry.auth.permissions import Role
from messagefoundry.auth.service import AuthService
from messagefoundry.config.settings import AuthSettings, EgressSettings
from messagefoundry.pipeline import Engine
from messagefoundry.store.store import MessageStore
from tests._ad_group_map_store_contract import (
    AT_WIDTH,
    CHANNEL_AT_WIDTH,
    assert_group_map_keys_at_width_store,
)
from tests._admin_account import create_local_user_chosen
from tests._cpu_clock import interleaved_thread_cpu
from tests._growth import _growth_between

PW = "Sup3rSecret!!"

#: The group an administrator meant to map, and a same-named one somebody made in another unit.
LEGIT = "CN=MF-Admins,OU=Groups,DC=example,DC=invalid"
ROGUE = "CN=MF-Admins,OU=Contractors,DC=example,DC=invalid"

#: A group whose name holds a ``#`` after its first character. RFC 4514 escapes ``#`` only at the
#: start of a value, and Active Directory writes it unescaped in ``memberOf``.
SHARP = "CN=C# Developers,OU=Groups,DC=example,DC=invalid"
SHARP_CANON = "cn=c# developers,ou=groups,dc=example,dc=invalid"

#: A character outside the Basic Multilingual Plane: one code point, two UTF-16 units.
ASTRAL = "\U0001d51e"

#: A ``name NVARCHAR(n) NOT NULL`` column in SQL Server DDL.
_NVARCHAR_NOT_NULL = re.compile(r"(\w+) NVARCHAR\((\d+)\) NOT NULL")


class _Entry:
    """The ldap3 entry surface the nested-group search reads: a DN and a ``sAMAccountName``."""

    def __init__(self, dn: str, sam: str) -> None:
        self.entry_dn = dn
        self._sam = sam

    def __contains__(self, name: str) -> bool:
        return name == "sAMAccountName"

    def __getitem__(self, name: str) -> Any:
        return type("_Attr", (), {"value": self._sam, "values": [self._sam]})()


class _Conn:
    """Answers the nested-group search with ``nested``. No referral."""

    def __init__(self, nested: list[_Entry]) -> None:
        self.entries: list[_Entry] = []
        self._nested = nested
        self.result: dict[str, object] | None = None

    def search(self, **_kw: object) -> None:
        self.result = {"result": 0}
        self.entries = self._nested


def _authenticator(*, nested: bool = True) -> LdapAuthenticator:
    return LdapAuthenticator(
        AuthSettings(
            ad_enabled=True,
            ad_server="ldaps://dc.example.invalid",
            ad_user_search_base="DC=example,DC=invalid",
            ad_group_search_base="DC=example,DC=invalid" if nested else None,
            ad_bind_dn="CN=svc,DC=example,DC=invalid",
            ad_bind_password="synthetic",
        )
    )


def _groups_of(member_of: list[str], nested: list[_Entry] | None = None) -> frozenset[str]:
    auth = _authenticator(nested=nested is not None)
    return auth._resolve_groups(
        _Conn(nested or []), "CN=pat,OU=Users,DC=example,DC=invalid", member_of
    )


# --- the resolver yields DNs only -----------------------------------------------------------------


def test_resolve_groups_yields_each_groups_dn_and_no_short_name() -> None:
    """Fails on the unfixed tree: it also yielded ``mf-admins`` (the direct group's CN) and
    ``mf-nested-sam`` (the nested group's ``sAMAccountName``)."""
    nested = [_Entry("CN=MF-Nested,OU=Groups,DC=example,DC=invalid", "MF-Nested-Sam")]
    assert _groups_of([ROGUE], nested) == {
        ROGUE.lower(),
        "cn=mf-nested,ou=groups,dc=example,dc=invalid",
    }


@pytest.fixture
async def store(tmp_path: Path) -> AsyncIterator[MessageStore]:
    s = await MessageStore.open(tmp_path / "s.db")
    # initialize() seeds the built-in roles the map's foreign key names.
    await AuthService(s, AuthSettings(require_mfa=False)).initialize()
    yield s
    await s.close()


async def test_a_same_named_group_in_another_unit_gets_no_role(store: MessageStore) -> None:
    """The map holds the legitimate group's DN. Its member gets the role (the control); a member of
    the same-named group in another unit gets nothing."""
    await store.set_ad_group_role_map([(LEGIT, Role.ADMINISTRATOR.value)])
    assert await store.roles_for_ad_groups(_groups_of([LEGIT])) == {Role.ADMINISTRATOR.value}
    assert await store.roles_for_ad_groups(_groups_of([ROGUE])) == set()


async def test_a_stored_short_name_key_matches_no_group(store: MessageStore) -> None:
    """A short-name key written before this item stays in the store, and now matches nothing.
    Fails on the unfixed tree: the rogue group's CN matched it and granted Administrator. The
    store is written directly because the routes now refuse such a key; zero deployments, so no
    migration rewrites one."""
    await store.set_ad_group_role_map([("MF-Admins", Role.ADMINISTRATOR.value)])
    await store.set_ad_group_scope_map([("MF-Admins", "*")])
    rogue = _groups_of([ROGUE])
    assert await store.roles_for_ad_groups(rogue) == set()
    assert await store.channels_for_ad_groups(rogue) == set()


# --- the shape check ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    [
        LEGIT,
        LEGIT.lower(),
        "CN=Smith\\, Pat,OU=Groups,DC=example,DC=invalid",
        "CN=A+OU=B,DC=example",  # a multi-valued first RDN is still followed by a second RDN
        f"  {LEGIT}  ",  # the store strips; so does the check
        "CN=MF-Admins, OU=Groups,DC=example",  # a space after a separator is padding
        "CN=C# Developers,DC=example",  # a "#" after a value's first character is literal
        "CN=MF-Admins,\r\nOU=Groups,\tDC=example",  # a tab or line break pads a type (#3222)
    ],
)
def test_a_full_dn_is_a_group_dn(value: str) -> None:
    assert is_group_dn(value)


@pytest.mark.parametrize(
    "value",
    [
        "MF-Admins",  # a short name
        "CN=MF-Admins",  # one RDN names no unit
        "CN=A+OU=B",  # one multi-valued RDN is still one RDN
        "CN=MF-Admins,,DC=example",
        "CN=,DC=example",
        "CN=   ,DC=example",  # padding only: an empty value
        "CN=MF-Admins,DC=example,",  # a trailing separator
        "CN=#4142,DC=example",  # an unescaped leading "#" is a BER hex string
        'CN="MF-Admins",DC=example',  # a quoted value
        "CN=MF-Admins;DC=example",  # the old ";" separator
        "CN=MF-Admins,DC=example\\",  # a trailing lone backslash
        "CN=\\ff,DC=example",  # not UTF-8 once unescaped
        "C N=MF-Admins,DC=example",  # not an attribute type
        # A dotted OID with an empty arc (BACKLOG #3222): the ``part and`` guard refuses each.
        "1..2=MF-Admins,DC=example",
        ".1=MF-Admins,DC=example",
        "1.=MF-Admins,DC=example",
        # Only a space, a tab or a line break pads a type (BACKLOG #3222). ``str.strip()`` also took
        # a no-break space and an em space, so these passed.
        "\u00a0CN=MF-Admins,OU=Groups,DC=example,DC=com",
        "CN=MF-Admins,\u2003OU=Groups,DC=example,DC=com",
        "CN\u00a0=MF-Admins,OU=Groups,DC=example,DC=com",
        "CN=\ud800,DC=example",  # a lone surrogate cannot be encoded
        "example\\MF-Admins",
        "",
    ],
)
def test_anything_else_is_not_a_group_dn(value: str) -> None:
    assert not is_group_dn(value)
    assert canonical_group_dn(value) is None


# --- every spelling of one DN has one canonical form ---------------------------------------------


@pytest.mark.parametrize(
    ("spelling", "canonical"),
    [
        # The directory's own spelling, the RFC 4514 escape, and the hex escape of one "#".
        (SHARP, SHARP_CANON),
        ("cn=C\\# developers,ou=Groups,dc=example,dc=invalid", SHARP_CANON),
        ("CN=C\\23 Developers,OU=Groups,DC=example,DC=invalid", SHARP_CANON),
        # A comma escaped two ways, and a space after a separator.
        ("CN=Smith\\, Pat,OU=Groups,DC=example", "cn=smith\\, pat,ou=groups,dc=example"),
        ("CN=Smith\\2C Pat, OU=Groups, DC=example", "cn=smith\\, pat,ou=groups,dc=example"),
        # A multi-valued RDN in either order, with the attribute types in any case.
        ("CN=Ops+OU=Lab,DC=example", "cn=ops+ou=lab,dc=example"),
        ("ou=Lab+cn=Ops,DC=example", "cn=ops+ou=lab,dc=example"),
        # Escapes a canonical value must keep, and a multi-byte UTF-8 hex escape.
        # An escaped space at either end is hex-escaped, so the store's strip() cannot eat it.
        ("CN=\\#lead\\ ,DC=example", "cn=\\#lead\\20,dc=example"),
        ("CN=\\ lead,DC=example", "cn=\\20lead,dc=example"),
        # A tab, a line break and a no-break space are part of the value, hex-escaped.
        ("CN=a\tb\\0A,DC=example", "cn=a\\09b\\0a,dc=example"),
        ("CN=a\u00a0,DC=example", "cn=a\\c2\\a0,dc=example"),
        ("CN=a\\+b\\<c\\>,DC=example", "cn=a\\+b\\<c\\>,dc=example"),
        ("CN=Caf\\C3\\A9,DC=example", "cn=caf\\c3\\a9,dc=example"),
        # Non-ASCII is hex-escaped however it arrives, and only ASCII letters fold case.
        ("CN=Caf\u00e9,DC=example", "cn=caf\\c3\\a9,dc=example"),
        ("CN=\u00c4RZTE,DC=example", "cn=\\c3\\84rzte,dc=example"),
        ("CN=a\\00b,DC=example", "cn=a\\00b,dc=example"),
        # A dotted-OID attribute type. Three arcs, so it is not mistaken for an IP address.
        ("2.5.77=Ops,DC=example", "2.5.77=ops,dc=example"),
    ],
)
def test_each_spelling_has_one_canonical_form(spelling: str, canonical: str) -> None:
    assert canonical_group_dn(spelling) == canonical
    # Stable: canonicalising again changes nothing, and neither does the store's own fold.
    assert canonical_group_dn(canonical) == canonical
    assert canonical.strip().lower() == canonical


@pytest.mark.parametrize(
    ("one", "other"),
    [
        # An escaped "+" is part of a value; an unescaped one starts a second attribute.
        ("CN=a\\+OU=b,DC=example", "CN=a+OU=b,DC=example"),
        # An escaped space at either end is part of the value; an unescaped one is padding.
        ("CN=\\ a,DC=example", "CN=a,DC=example"),
        ("CN=a\\ ,DC=example", "CN=a,DC=example"),
        # A tab, a line break or a no-break space at either end is never padding.
        ("CN=MF-Admins\t,OU=Groups,DC=example", "CN=MF-Admins,OU=Groups,DC=example"),
        ("CN=MF-Admins\\0A,OU=Groups,DC=example", "CN=MF-Admins,OU=Groups,DC=example"),
        ("CN=MF-Admins,OU=Groups,DC=example\\c2\\a0", "CN=MF-Admins,OU=Groups,DC=example"),
        # An escaped backslash followed by "00" is not a NUL.
        ("CN=a\\5c00,DC=example", "CN=a\\00,DC=example"),
        # Only ASCII letters fold case. The Kelvin sign is not k, Georgian Mtavruli is not
        # Mkhedruli, and a non-ASCII capital is not its small letter.
        ("CN=\u212aiosk,DC=example", "CN=Kiosk,DC=example"),
        ("CN=\u1c90\u1c93,DC=example", "CN=\u10d0\u10d3,DC=example"),
        ("CN=\u00c4rzte,DC=example", "CN=\u00e4rzte,DC=example"),
        # Fullwidth letters, which a width-insensitive SQL collation would fold onto ASCII.
        ("CN=\uff2d\uff26-Admins,DC=example", "CN=MF-Admins,DC=example"),
        # A different unit is a different group, which is the point of #2610.
        (LEGIT, ROGUE),
    ],
)
def test_distinct_groups_keep_distinct_canonical_forms(one: str, other: str) -> None:
    """Review of the canonical form: a merge of two spellings is only safe while two different
    groups never merge. Each pair here names two groups, and each must canonicalise apart."""
    a, b = canonical_group_dn(one), canonical_group_dn(other)
    assert a is not None and b is not None
    assert a != b
    # The store strips and folds case on both sides; that must not merge them either. Nor can
    # a collation: the key is printable ASCII with no capital letter.
    assert a.strip().lower() != b.strip().lower()
    for key in (a, b):
        assert key.isascii() and key.isprintable() and key == key.lower(), key


#: Inputs shaped to make a backtracking parser slow, each built at a chosen size of about ``k``
#: characters. The first three target the attribute type, which a nested-quantifier regex checked
#: before this item's ReDoS fix. Each case is ``id: (make, valid)``; the id keeps a long string out
#: of the test name.
_PATHOLOGICAL_DNS: dict[str, tuple[Callable[[int], str], bool]] = {
    "oid-failing-at-its-end": (lambda k: "1" + ".1" * (k // 2) + "x=v,DC=example", False),
    "oid-valid": (lambda k: "1" + ".1" * (k // 2) + "=v,DC=example", True),
    "descr-failing-at-its-end": (lambda k: "a" * k + "!=v,DC=example", False),
    "padding-only": (lambda k: "CN=" + " " * k + ",DC=example", False),
    "escaped-spaces": (lambda k: "CN=" + "\\ " * (k // 2) + "a,DC=example", True),
    "half-hex-escapes": (lambda k: "CN=" + "\\2" * (k // 2) + ",DC=example", True),
    "many-rdns": (lambda k: "CN=a" + ",DC=x" * (k // 5), True),
    "huge-multi-valued-rdn": (lambda k: "CN=a" + "+OU=b" * (k // 5) + ",DC=x", True),
}

#: The time ratio between an input four times as long and the base one. A linear pass gives about
#: 4 and a quadratic one about 16, so 8 splits them with room for runner noise either way.
_MAX_LINEAR_RATIO = 8.0


@contextmanager
def _collector_off() -> Iterator[None]:
    """The cyclic collector off for a timing, and back to how it was after."""
    was_enabled = gc.isenabled()
    gc.disable()
    try:
        yield
    finally:
        if was_enabled:
            gc.enable()


def _attempt_ratio(judge: Callable[[str], object], small: str, large: str) -> float:
    """One attempt: a reading of :func:`_growth_between`, which says how it samples, taken with
    the collector off."""
    with _collector_off():
        return _growth_between(judge, small, large, rounds=3)


def _scaling_ratios(
    judge: Callable[[str], object], make: Callable[[int], str], k: int
) -> list[float]:
    """How much longer ``judge`` takes on an input of size ``4 * k`` than on one of size ``k``,
    one reading per attempt. The lowest is the verdict; the rest go in a failure message.

    A ratio rather than an absolute bound, because CI runners took 1.2 to 1.6 s on one
    50,000-character linear pass that takes milliseconds locally (BACKLOG #2610). A slow runner
    slows both sizes alike, so the ratio still tells linear from quadratic.

    A ratio at or over the line is measured again, up to three attempts, so one preemption cannot
    fake a curve. The linear tests and their quadratic control run this one rule. A parser fails
    the linear check only if every attempt reads at or over the line, so that is what the control
    must show for a quadratic one.

    CI read the control at 6.2 to 8.0 under this rule (BACKLOG #3452). Each attempt then timed
    3 large runs and then 7 small ones of about 1.6 ms at ``k`` = 1,000, a window of about 11 ms
    that one stretch of contention could cover whole. That cause is inferred from the code and
    local timings, not measured on a hosted runner. The interleaved instrument in
    :func:`_attempt_ratio` and the control's larger ``k`` answer it; the rule is unchanged. The
    control records :func:`_cpu_ratio` beside its wall readings on every run, which is how a hosted
    run measures that cause; its docstring says where the readings land."""
    small, large = make(k), make(4 * k)
    readings: list[float] = []
    for _ in range(3):
        readings.append(_attempt_ratio(judge, small, large))
        if readings[-1] < _MAX_LINEAR_RATIO:
            break
    return readings


def _attempts(readings: list[float]) -> str:
    return "attempts: " + ", ".join(f"{reading:.2f}x" for reading in readings)


def _cpu_ratio(judge: Callable[[str], object], make: Callable[[int], str], k: int) -> float:
    """The inputs :func:`_scaling_ratios` builds from ``make`` and ``k``, timed again on the calling
    thread's CPU clock, for the record only (BACKLOG #3452, step 1). The control asserts nothing
    on it, and records a failure inside it instead of failing.

    It tells the two causes of a low wall reading apart, on the runner where the reading was taken.
    A host that takes the core away charges this clock nothing, so a wall reading under the line
    beside a CPU reading well over it says the runner took the time. Both under it says the work
    itself scaled less than its square, so a larger ``k`` or another subject is the answer, not a
    better clock. The calls interleave, as :func:`interleaved_thread_cpu` says why."""
    small, large = make(k), make(4 * k)
    with _collector_off():
        per_call = interleaved_thread_cpu(
            {"small": lambda: judge(small), "large": lambda: judge(large)}
        )
    return per_call["large"] / per_call["small"]


def _quadratic(text: str) -> None:
    """The control's subject: re-parses a prefix every 100 characters, the shape of a parser that
    rescans from the start at each separator. Its work grows with the square of the length."""
    for end in range(100, len(text) + 1, 100):
        canonical_group_dn(text[:end])


@pytest.mark.parametrize(
    ("make", "valid"), list(_PATHOLOGICAL_DNS.values()), ids=list(_PATHOLOGICAL_DNS)
)
def test_a_pathological_dn_is_judged_in_linear_time(
    make: Callable[[int], str], valid: bool
) -> None:
    """Group DNs come from operator config and from the directory, so the parser must not
    backtrack on either. Time grows with input length by about the same factor, not its square."""
    assert (canonical_group_dn(make(16_000)) is not None) is valid
    readings = _scaling_ratios(canonical_group_dn, make, 4_000)
    ratio = min(readings)
    assert ratio < _MAX_LINEAR_RATIO, (
        f"4x the input took {ratio:.2f}x the time ({_attempts(readings)})"
    )


# record_property warns that <properties> inside a <testcase> is outside the xunit2 schema, the
# default family. pytest writes them there all the same, which is where the readings are wanted.
@pytest.mark.filterwarnings("ignore:record_property is incompatible:pytest.PytestWarning")
def test_the_linear_time_check_fails_a_quadratic_parser(
    record_property: Callable[[str, object], None],
) -> None:
    """Control: the ratio check must catch a quadratic parser, or its pass above proves nothing.
    It asserts exactly the negation of the linear test's pass condition.

    Its subject is :func:`_quadratic`. It runs at ``k`` = 2,000; :func:`_scaling_ratios` says why
    the size went up (BACKLOG #3452).

    THE CAUSE OF A LOW READING IS MEASURED HERE, ON EVERY RUN THAT REACHES IT, PASS OR FAIL
    (BACKLOG #3452, step 1). The wall readings and :func:`_cpu_ratio`'s reading go into the
    failure message and, as ``wall_ratios`` and ``cpu_ratio``, into this test's junit properties.
    ci.yml's engine ``test`` job writes and uploads that file; its ``Upload engine suite junit``
    steps say when and for how long. A passing run is recorded too, because a sample taken only on
    a red is selected on the outcome and cannot say how often the control reads low."""
    make, k = _PATHOLOGICAL_DNS["many-rdns"][0], 2_000
    readings = _scaling_ratios(_quadratic, make, k)
    record_property("wall_ratios", ",".join(f"{reading:.3f}" for reading in readings))
    try:
        cpu = f"{_cpu_ratio(_quadratic, make, k):.3f}"
    except RuntimeError as broken:  # interleaved_thread_cpu's spin guard; a reading, not a verdict
        cpu = f"error: {broken}"
    record_property("cpu_ratio", cpu)
    ratio = min(readings)
    assert ratio >= _MAX_LINEAR_RATIO, (
        f"a quadratic parser scaled by only {ratio:.2f}x ({_attempts(readings)}; "
        f"thread CPU clock {cpu})"
    )


def test_the_cpu_reading_reads_large_over_small() -> None:
    """The CPU reading unstubbed, on the control's own subject: large over small, not inverted.
    An inverted ratio would read near 0.06 and send #3452's cause the wrong way. The bound is far
    below the 16 a quadratic gives, so it checks direction, not speed."""
    assert _cpu_ratio(_quadratic, _PATHOLOGICAL_DNS["many-rdns"][0], 2_000) > 2.0


def _stub_attempts(monkeypatch: pytest.MonkeyPatch, readings: tuple[float, ...]) -> list[float]:
    """Make each attempt of :func:`_scaling_ratios` read the next of ``readings``; the returned
    list records the readings the attempts took."""
    pending = iter(readings)
    taken: list[float] = []

    def read(judge: Callable[[str], object], small: str, large: str) -> float:
        assert len(taken) < len(readings), f"more than {len(readings)} attempts"
        taken.append(next(pending))
        return taken[-1]

    monkeypatch.setitem(globals(), "_attempt_ratio", read)
    monkeypatch.setitem(globals(), "_cpu_ratio", lambda judge, make, k: 15.0)
    return taken


@pytest.mark.parametrize(
    ("attempts", "spent", "failure"),
    [
        ((4.0, 4.0, 4.0), 1, "only 4.00x (attempts: 4.00x; thread CPU clock 15.000)"),
        ((15.0, 15.0, 4.0), 3, "only 4.00x (attempts: 15.00x, 15.00x, 4.00x; thread"),
        ((8.0, 8.0, 8.0), 3, None),
        ((15.0, 9.0, 12.0), 3, None),
    ],
    ids=["reads-linear", "one-attempt-linear", "at-the-line", "every-attempt-over"],
)
def test_the_quadratic_control_passes_only_when_every_attempt_reads_over_the_line(
    monkeypatch: pytest.MonkeyPatch, attempts: tuple[float, ...], spent: int, failure: str | None
) -> None:
    """Control of the control (BACKLOG #3452). The linear check passes a parser on any attempt
    under the line. So one attempt under it must fail the control, even after two over it, and
    a check that cannot tell quadratic from linear fails it on the first attempt. A reading of
    exactly 8.0 fails the linear check, so it passes the control. Both readings are recorded on
    a pass and on a failure alike (BACKLOG #3452, step 1)."""
    taken = _stub_attempts(monkeypatch, attempts)
    recorded: list[tuple[str, object]] = []

    def record(name: str, value: object) -> None:
        recorded.append((name, value))

    if failure is None:
        test_the_linear_time_check_fails_a_quadratic_parser(record)
    else:
        with pytest.raises(AssertionError, match=re.escape(failure)):
            test_the_linear_time_check_fails_a_quadratic_parser(record)
    assert taken == list(attempts[:spent])
    wall = ",".join(f"{reading:.3f}" for reading in attempts[:spent])
    assert recorded == [("wall_ratios", wall), ("cpu_ratio", "15.000")]


@pytest.mark.parametrize(
    ("attempts", "spent", "failure"),
    [
        ((9.0, 3.9, 20.0), 2, None),
        ((9.0, 12.0, 10.0), 3, "took 9.00x the time (attempts: 9.00x, 12.00x, 10.00x)"),
        ((8.0, 8.0, 8.0), 3, "took 8.00x the time (attempts: 8.00x, 8.00x, 8.00x)"),
    ],
    ids=["clears", "never-clears", "at-the-line"],
)
def test_the_linear_check_keeps_its_lowest_attempt(
    monkeypatch: pytest.MonkeyPatch, attempts: tuple[float, ...], spent: int, failure: str | None
) -> None:
    """The same rule, driven through the linear test itself (BACKLOG #3452): it keeps the lowest
    attempt and stops at the first under the line, and it fails a parser whose every attempt
    reads at or over the line."""
    taken = _stub_attempts(monkeypatch, attempts)
    if failure is None:
        test_a_pathological_dn_is_judged_in_linear_time(*_PATHOLOGICAL_DNS["many-rdns"])
    else:
        with pytest.raises(AssertionError, match=re.escape(failure)):
            test_a_pathological_dn_is_judged_in_linear_time(*_PATHOLOGICAL_DNS["many-rdns"])
    assert taken == list(attempts[:spent])


def test_resolve_groups_counts_a_dropped_dn_at_debug(caplog: pytest.LogCaptureFixture) -> None:
    """A member DN with no canonical form is dropped, and the log says how many, never which."""
    with caplog.at_level("DEBUG", logger=ldap_mod.logger.name):
        got = _groups_of([LEGIT, 'CN="quoted",DC=example'])
    assert got == {LEGIT.lower()}
    dropped = [r for r in caplog.records if "dropped" in r.getMessage()]
    assert len(dropped) == 1 and dropped[0].levelname == "DEBUG"
    assert "1 group DN" in dropped[0].getMessage() and "quoted" not in dropped[0].getMessage()


async def test_a_key_too_long_once_canonical_is_refused(engine: Engine) -> None:
    """A key within the request model's 512 characters whose canonical form passes the 512 the
    SQL Server column holds is refused with a 400, not stored partway. Each non-ASCII letter takes
    six or more characters once escaped."""
    transport = await _admin_transport(engine)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _admin_headers(c)
        key = "CN=" + "\u00e4" * 90 + ",OU=Groups,DC=example,DC=invalid"
        assert len(key) < 512 < len(canonical_group_dn(key) or "")
        body = {"entries": [{"ad_group": key, "role": Role.OPERATOR.value}]}
        r = await c.put("/ad-group-map", json=body, headers=h)
        assert r.status_code == 400, r.text
        assert "canonical form" in r.json()["detail"]
        assert (await c.get("/ad-group-map", headers=h)).json()["entries"] == []


async def test_a_pasted_key_with_a_line_break_still_maps(engine: Engine) -> None:
    """A route trims the key's outer white space before canonicalising it, so a key pasted with
    a trailing line break stores the same key as the bare one."""
    transport = await _admin_transport(engine)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _admin_headers(c)
        body = {"entries": [{"ad_group": f"{LEGIT}\r\n", "role": Role.OPERATOR.value}]}
        assert (await c.put("/ad-group-map", json=body, headers=h)).status_code == 200
        got = (await c.get("/ad-group-map", headers=h)).json()["entries"]
        assert got == [{"ad_group": LEGIT.lower(), "role": Role.OPERATOR.value}]


#: Keys whose edge holds a character that does not print. ``str.strip()`` trimmed the white-space
#: ones to the bare DN; the zero-width space and byte-order mark were kept and stored a dead key.
_INVISIBLE_EDGE_KEYS = {
    "nbsp-lead": f"\u00a0{LEGIT}",
    "nbsp-trail": f"{LEGIT}\u00a0",
    "em-space-lead": f"\u2003{LEGIT}\r\n",
    "em-space-trail": f"{LEGIT}\u2003",
    "zero-width-space-trail": f"{LEGIT}\u200b",
    "bom-lead": f"\ufeff{LEGIT}",
    "nbsp-only": "\u00a0",
}


@pytest.mark.parametrize("key", list(_INVISIBLE_EDGE_KEYS.values()), ids=list(_INVISIBLE_EDGE_KEYS))
def test_a_key_with_an_invisible_edge_is_refused(key: str) -> None:
    """BACKLOG #3222: the routes trim only a space, a tab and a line break, and refuse a key that
    still starts or ends with a character that does not print. The 400 names the key in its
    ``ascii()`` form, so the character can be seen. CONTROL: the line-break test above."""
    with pytest.raises(HTTPException) as caught:
        _canonical_group_dns([LEGIT, key])
    assert caught.value.status_code == 400
    assert "does not print" in caught.value.detail
    assert caught.value.detail.endswith(f"refused: {ascii(key.strip(' \t\r\n'))}")


@pytest.mark.parametrize(
    ("path", "field", "value"),
    [("/ad-group-map", "role", Role.OPERATOR.value), ("/ad-group-scope-map", "channel", "*")],
    ids=["role-map", "scope-map"],
)
async def test_both_map_routes_refuse_an_invisible_edge(
    engine: Engine, path: str, field: str, value: str
) -> None:
    """Both PUT routes reach the refusal above, and store nothing from the body."""
    transport = await _admin_transport(engine)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _admin_headers(c)
        body = {"entries": [{"ad_group": f"{LEGIT} ", field: value}]}
        r = await c.put(path, json=body, headers=h)
        assert r.status_code == 400, r.text
        assert "does not print" in r.json()["detail"]
        assert (await c.get(path, headers=h)).json()["entries"] == []


async def test_a_dn_refusal_names_an_invisible_character(engine: Engine) -> None:
    """BACKLOG #3222: a no-break space inside the key, before an attribute type, is refused as no
    DN, and the 400 names the key in ``ascii()`` form rather than as a lookalike of a valid DN."""
    transport = await _admin_transport(engine)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _admin_headers(c)
        key = "CN=MF-Admins,\u00a0OU=Groups,DC=example,DC=com"
        body = {"entries": [{"ad_group": key, "role": Role.OPERATOR.value}]}
        r = await c.put("/ad-group-map", json=body, headers=h)
        assert r.status_code == 400, r.text
        assert r.json()["detail"].endswith(f"refused: {ascii(key)}")


def test_resolve_groups_canonicalises_direct_and_nested_dns() -> None:
    """``memberOf`` and the nested search both come back canonical, so a key written with an
    escape the directory does not use still names the group. A DN with no canonical form is
    dropped: no stored key can name it."""
    nested = [_Entry("CN=Ops+OU=Lab,OU=Groups,DC=example,DC=invalid", "unused")]
    got = _groups_of([SHARP, 'CN="quoted",DC=example'], nested)
    assert got == {SHARP_CANON, "cn=ops+ou=lab,ou=groups,dc=example,dc=invalid"}


async def test_a_multi_valued_rdn_in_either_order_matches(store: MessageStore) -> None:
    """A key that lists a multi-valued RDN's parts in the other order from the directory still
    maps the member. The key is canonicalised the way the routes do before the store write."""
    canonical = canonical_group_dn("OU=Lab+CN=Ops,OU=Groups,DC=example,DC=invalid")
    assert canonical is not None
    await store.set_ad_group_role_map([(canonical, Role.OPERATOR.value)])
    member = _groups_of(["CN=Ops+OU=Lab,OU=Groups,DC=example,DC=invalid"])
    assert await store.roles_for_ad_groups(member) == {Role.OPERATOR.value}


# --- both PUT routes refuse a short-name key ------------------------------------------------------


@pytest.fixture
async def engine(tmp_path: Path) -> AsyncIterator[Engine]:
    eng = await Engine.create(
        tmp_path / "api.db",
        poll_interval=0.02,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    yield eng
    await eng.stop()


async def _admin_transport(engine: Engine) -> httpx.ASGITransport:
    service = AuthService(
        engine.store, AuthSettings(admin_write_min_interval_seconds=0, require_mfa=False)
    )
    await service.initialize()
    boss_id = await create_local_user_chosen(
        service,
        username="boss",
        password=PW,
        display_name=None,
        email=None,
        roles=[Role.ADMINISTRATOR.value],
        actor="test",
    )
    user = await engine.store.get_user(boss_id)
    assert user is not None and user.password_hash is not None
    # Admin-created accounts force first-login rotation (WP-L3-12); clear it, keeping the hash.
    await engine.store.set_password(
        boss_id,
        password_hash=user.password_hash,
        must_change_password=False,
        password_generated=False,
        audits=(),  # a test's direct store write, not an audited flow: no row, as on main
    )
    return httpx.ASGITransport(app=create_app(engine, auth=service))


async def _admin_headers(c: httpx.AsyncClient) -> dict[str, str]:
    login = {"username": "boss", "password": PW, "provider": "local"}
    return {"Authorization": f"Bearer {(await c.post('/auth/login', json=login)).json()['token']}"}


@pytest.mark.parametrize(
    ("path", "field", "value"),
    [
        ("/ad-group-map", "role", Role.ADMINISTRATOR.value),
        ("/ad-group-scope-map", "channel", "*"),
    ],
)
async def test_a_map_write_refuses_a_short_name_and_takes_a_dn(
    engine: Engine, path: str, field: str, value: str
) -> None:
    """Fails on the unfixed tree: both routes stored ``MF-Admins`` and answered 200."""
    transport = await _admin_transport(engine)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _admin_headers(c)
        short = {"entries": [{"ad_group": "MF-Admins", field: value}]}
        r = await c.put(path, json=short, headers=h)
        assert r.status_code == 400, r.text
        assert "full distinguished name" in r.json()["detail"]
        assert (await c.get(path, headers=h)).json()["entries"] == []

        # One bad key refuses the whole write: nothing from the same body is stored.
        mixed = {"entries": [{"ad_group": LEGIT, field: value}, {"ad_group": "CN=X", field: value}]}
        assert (await c.put(path, json=mixed, headers=h)).status_code == 400
        assert (await c.get(path, headers=h)).json()["entries"] == []

        full = {"entries": [{"ad_group": LEGIT, field: value}]}
        assert (await c.put(path, json=full, headers=h)).status_code == 200
        got = (await c.get(path, headers=h)).json()["entries"]
        assert got == [{"ad_group": LEGIT.lower(), field: value}]


@pytest.mark.parametrize(
    "key",
    [
        SHARP,  # the spelling the directory itself writes
        "cn=C\\# developers,ou=Groups,dc=example,dc=invalid",  # escaped
        "CN=C\\23 Developers,OU=Groups,DC=example,DC=invalid",  # hex-escaped
    ],
)
async def test_a_group_with_a_sharp_in_its_name_can_be_mapped(engine: Engine, key: str) -> None:
    """The Lander's finding on PR 2107. Fails on ``ba38a0d850`` for the unescaped arm: ldap3's
    parser refused the ``#`` and the route answered 400. The two escaped arms were accepted there
    but stored a key the directory's unescaped DN never equalled, so the member got nothing. Every
    spelling now stores one canonical key, and a member whose ``memberOf`` carries the directory's
    own spelling gets the role and the channel."""
    transport = await _admin_transport(engine)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _admin_headers(c)
        role = {"entries": [{"ad_group": key, "role": Role.OPERATOR.value}]}
        r = await c.put("/ad-group-map", json=role, headers=h)
        assert r.status_code == 200, r.text
        scope = {"entries": [{"ad_group": key, "channel": "IB_DEV"}]}
        r = await c.put("/ad-group-scope-map", json=scope, headers=h)
        assert r.status_code == 200, r.text
    member = _groups_of([SHARP])
    assert await engine.store.roles_for_ad_groups(member) == {Role.OPERATOR.value}
    assert await engine.store.channels_for_ad_groups(member) == {"IB_DEV"}


# --- BACKLOG #3187: the API's key widths and every store's columns agree --------------------------


def test_the_sql_server_group_map_keys_fit_the_api_widths() -> None:
    """SQL Server's two group-map tables hold every key the API accepts. The DN column is as wide
    as the route's canonical cap, the request model's cap; the channel column is the connection
    name's 256; and each composite primary key is NONCLUSTERED and inside that index's 1700-byte
    limit. Fails on the unfixed tree: the DN column was ``NVARCHAR(256)`` against a 512-character
    request, and the scope map's clustered key, 2 x (256 + 256) = 1024 bytes, was past the 900 a
    clustered key may hold."""
    from messagefoundry.api import auth_routes
    from messagefoundry.connection_names import CONNECTION_NAME_MAX_LENGTH
    from messagefoundry.store import sqlserver

    assert auth_routes._STORED_GROUP_MAX == len(AT_WIDTH) == 512
    assert canonical_group_dn(AT_WIDTH) == AT_WIDTH
    for table, other, width in (
        ("ad_group_role_map", "role_id", 64),
        ("ad_group_scope_map", "channel", CONNECTION_NAME_MAX_LENGTH),
    ):
        (ddl,) = [s for s in sqlserver._SCHEMA if f"CREATE TABLE {table} (" in s]
        cols = {m[1]: int(m[2]) for m in _NVARCHAR_NOT_NULL.finditer(ddl)}
        assert cols == {"ad_group": auth_routes._STORED_GROUP_MAX, other: width}, table
        assert f"CONSTRAINT pk_{table} PRIMARY KEY NONCLUSTERED (ad_group, {other})" in ddl
        assert 2 * sum(cols.values()) <= 1700, table


async def test_group_map_keys_at_the_api_widths_store(store: MessageStore) -> None:
    """The SQLite run of the store contract the server backends also run."""
    await assert_group_map_keys_at_width_store(store)


@pytest.mark.parametrize(
    ("path", "field", "value"),
    [
        ("/ad-group-map", "role", Role.OPERATOR.value),
        ("/ad-group-scope-map", "channel", CHANNEL_AT_WIDTH),
    ],
    ids=["role-map", "scope-map"],
)
async def test_a_dn_at_the_width_maps_and_one_past_it_is_a_4xx(
    engine: Engine, path: str, field: str, value: str
) -> None:
    """A 512-character DN stores and reads back on both routes, beside a 256-character channel on
    the scope map. One character more is refused by the request model with a 422, and nothing is
    stored. Fails on the unfixed tree: the route refused the 512-character DN with a 400."""
    transport = await _admin_transport(engine)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _admin_headers(c)
        over = {"entries": [{"ad_group": AT_WIDTH + "a", field: value}]}
        assert (await c.put(path, json=over, headers=h)).status_code == 422
        assert (await c.get(path, headers=h)).json()["entries"] == []
        at = {"entries": [{"ad_group": AT_WIDTH, field: value}]}
        r = await c.put(path, json=at, headers=h)
        assert r.status_code == 200, r.text
        got = (await c.get(path, headers=h)).json()["entries"]
        assert got == [{"ad_group": AT_WIDTH, field: value}]


@pytest.mark.parametrize(
    "channel",
    [CHANNEL_AT_WIDTH + "C", ASTRAL * 129, "IB ACME"],
    ids=["past-256", "astral", "not-a-name"],
)
async def test_a_scope_map_channel_must_be_a_connection_name(engine: Engine, channel: str) -> None:
    """The scope map's channel takes the connection-name rule, as a user's channel scope does. So
    a channel is ASCII and at most 256 characters, which is 256 of the UTF-16 units SQL Server's
    ``channel NVARCHAR(256)`` counts. Fails on the unfixed tree for the astral case: 129 characters
    outside the Basic Multilingual Plane, 258 units, passed the model's code-point count. CONTROL:
    ``*`` and a 256-character name store."""
    transport = await _admin_transport(engine)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _admin_headers(c)
        bad = {"entries": [{"ad_group": LEGIT, "channel": channel}]}
        assert (await c.put("/ad-group-scope-map", json=bad, headers=h)).status_code == 422
        assert (await c.get("/ad-group-scope-map", headers=h)).json()["entries"] == []
        good = [{"ad_group": LEGIT, "channel": ch} for ch in ("*", CHANNEL_AT_WIDTH)]
        r = await c.put("/ad-group-scope-map", json={"entries": good}, headers=h)
        assert r.status_code == 200, r.text
        got = (await c.get("/ad-group-scope-map", headers=h)).json()["entries"]
        assert got == [{"ad_group": LEGIT.lower(), "channel": ch} for ch in ("*", CHANNEL_AT_WIDTH)]


# --- review point (c): an incomplete SPNEGO context names no client ------------------------------


@pytest.mark.parametrize(("complete", "expected"), [(False, None), (True, "alice")])
def test_kerberos_principal_needs_a_complete_context(
    monkeypatch: pytest.MonkeyPatch, complete: bool, expected: str | None
) -> None:
    """Fails on the unfixed tree for ``complete=False``: it read ``client_principal`` regardless and
    answered ``alice``. The ``True`` arm is the control."""

    class _Server:
        client_principal = "alice@EXAMPLE.INVALID"

        def __init__(self) -> None:
            self.complete = complete

        def step(self, _token: bytes) -> None:
            return None

    monkeypatch.setattr(spnego, "server", lambda **_kw: _Server())
    monkeypatch.setattr(ldap_mod, "_kerberos_capable", lambda: True)
    assert kerberos_principal(b"token", AuthSettings(kerberos_realm="EXAMPLE.INVALID")) == expected


class _Inner:
    def __init__(self, complete: bool, protocol: str) -> None:
        self.complete = complete
        self.negotiated_protocol = protocol


def _negotiate_server(*, outer: bool, inner: bool | None, protocol: str = "kerberos") -> Any:
    """A pyspnego Negotiate wrapper (the Linux acceptor) with its two completion flags set by hand.
    ``inner=None`` stands for a wrapper that chose no mechanism. ``__init__`` is skipped: it would
    look for real credentials."""
    from spnego._negotiate import NegotiateProxy

    class _Negotiate(NegotiateProxy):
        client_principal = "alice@EXAMPLE.INVALID"

        @property
        def complete(self) -> bool:
            return outer

        @property
        def _context(self) -> Any:
            if inner is None:
                raise KeyError("no mechanism chosen")
            return _Inner(inner, protocol)

        def step(self, *_a: Any, **_kw: Any) -> None:
            return None

    return object.__new__(_Negotiate)


@pytest.mark.parametrize(
    ("outer", "inner", "protocol", "expected"),
    [
        # The Windows-client case: the wrapper waits on a mechListMIC, the Kerberos context finished.
        (False, True, "kerberos", "alice"),
        (False, False, "kerberos", None),
        (False, None, "kerberos", None),
        (True, True, "kerberos", "alice"),
        # Only a finished Kerberos context counts; no other inner mechanism signs in this way.
        (False, True, "ntlm", None),
    ],
)
def test_the_negotiate_wrapper_is_judged_by_its_inner_context(
    monkeypatch: pytest.MonkeyPatch,
    outer: bool,
    inner: bool | None,
    protocol: str,
    expected: str | None,
) -> None:
    """Review of this item: reading only the wrapper's own ``complete`` refused every Windows client
    where pyspnego's own wrapper runs, because it stays incomplete waiting on a leg this acceptor
    never takes. The first arm pins that such a client still signs in; the others that an unfinished
    or non-Kerberos inner context does not. The stub states pyspnego 0.12's shape rather than
    driving a real token through it."""
    server = _negotiate_server(outer=outer, inner=inner, protocol=protocol)
    monkeypatch.setattr(spnego, "server", lambda **_kw: server)
    monkeypatch.setattr(ldap_mod, "_kerberos_capable", lambda: True)
    assert kerberos_principal(b"token", AuthSettings(kerberos_realm="EXAMPLE.INVALID")) == expected
