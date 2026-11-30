# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""ADR 0079 mechanism 2 — directory session reconciliation.

Disabling an account in AD does not terminate its live engine session; this reconciler re-resolves
directory-backed principals holding live sessions and revokes those the directory no longer has.
The tests that matter are the FAILURE modes, not the happy path:

* a directory outage revokes **nothing** (fail-open) and does not even accrue a strike;
* one ambiguous "not found" never revokes — it takes ``ad_session_recheck_strikes`` in a row;
* a pass that would revoke the whole estate ABORTS, writes nothing, and alerts (the bad-search-base
  case, which is indistinguishable from "everyone was disabled");
* at the default ``ad_session_recheck_seconds = 0`` the feature is inert.

All directory data here is synthetic.
"""

from __future__ import annotations

import asyncio
import errno
import json
import logging
import sqlite3
import time
import uuid
from collections.abc import Callable, Iterable, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any, Literal, cast, get_args

import aiosqlite
import pytest
from pydantic import ValidationError

from messagefoundry.api.app import (
    _OUTAGE_ALERT_SOURCE,
    _UNREACHED_ROLLUP_SOURCE,
    _alert_reconcile_plan,
)
from messagefoundry.auth import channel_scope, reconcile
from messagefoundry.auth import service as service_module
from messagefoundry.auth.identity import SessionMechanism
from messagefoundry.auth.ldap import (
    AdPrincipal,
    DirectoryAnswer,
    DirectoryBind,
    DirectoryProbe,
    LdapError,
    LdapReferralError,
    LdapUnansweredError,
)
from messagefoundry.auth.notifications import (
    ACCOUNT_DISABLED,
    DIRECTORY_SESSIONS_ENDED,
    ROLES_CHANGED,
    USERNAME_CHANGED,
)
from messagefoundry.auth.permissions import Role
from messagefoundry.auth.service import (
    _UNANSWERED_OUTCOMES,
    AUTHORITY_SEAL_FAILED_ACTION,
    AUTHORITY_SEAL_UNVERIFIABLE_ACTION,
    DIRECTORY_OBJECT_ID_MISSING,
    SESSIONS_REVOKE_FAILED_ACTION,
    AuthService,
    DirectoryObjectIdMissing,
    _AuditWatermark,
    _RevocationApplied,
    _UserLookup,
)
from messagefoundry.auth.tokens import hash_token
from messagefoundry.config.settings import AuthSettings
from messagefoundry.pipeline.alert_sinks import NotifierAlertSink
from messagefoundry.pipeline.alerts import AlertSink, LoggingAlertSink
from messagefoundry.store.base import StoreAcquireTimeout
from messagefoundry.store.crypto import CipherError, generate_key, make_cipher
from messagefoundry.store.row_seal import (
    RowSealError,
    RowSealUnverifiableError,
    TransitSealUnavailableError,
    TransitSealUnverifiableError,
)
from messagefoundry.store.store import (
    _REVOKE_CARRY,
    SCOPE_SOURCE_AD,
    SCOPE_SOURCE_MANUAL,
    AuditAppend,
    MessageStore,
    RevokeResult,
    UnknownRoleError,
    UserRecord,
    VerifiedUser,
    _RevokeCarry,
    audit_row_hash,
    no_audit_row,
)
from tests import test_ad_user_account_control as uac
from tests._admin_account import create_local_user_chosen
from tests._log_absence import assert_capture_sees
from tests._refusal_log_capture import record_texts
from tests.test_ad_user_account_control import _InverseSink
from tests.test_alert_sinks import _drain, _RecordingTransport
from tests.test_approval_requester_recheck import _Sink
from tests.test_user_seal import _raw_for

PW = "Sup3rSecret!!"


def _ad_settings(**over: object) -> AuthSettings:
    base: dict[str, object] = {
        "ad_enabled": True,
        "ad_server": "ldaps://dc.test.invalid",
        "ad_user_search_base": "OU=Staff,DC=test,DC=invalid",
        "ad_bind_dn": "CN=svc-mefor,OU=Service,DC=test,DC=invalid",
        "ad_bind_password": "synthetic",
        "ad_session_recheck_seconds": 60,
    }
    base.update(over)
    return AuthSettings(**base)  # type: ignore[arg-type]


def _object_id_for(username: str) -> str:
    """A stable synthetic ``objectGUID`` per account name, so a fixture need not carry one by hand.

    Derived from the name only for the fixture's convenience. **The engine must never do this** --
    the whole point of the id is that it does NOT move with the name (BACKLOG #1471). Where a test
    renames an account it passes the ORIGINAL account's id explicitly, which is what makes the rename
    a rename rather than a new account.
    """
    return str(uuid.uuid5(uuid.NAMESPACE_DNS, f"{username}.test.invalid"))


def _principal(username: str, *groups: str, object_id: str | None = None) -> AdPrincipal:
    """A directory principal, bound by default to this name's synthetic id.

    Pass ``object_id`` to model a RENAME -- the ORIGINAL account's id under a new name. For the
    directory that returns no readable ``objectGUID`` at all, use
    ``replace(_principal(...), directory_object_id=None)``: an explicit ``None`` here would be
    indistinguishable from the caller saying nothing, and that case has its own test.
    """
    return AdPrincipal(
        username=username,
        display_name=username.title(),
        email=f"{username}@test.invalid",
        dn=f"CN={username},OU=Staff,DC=test,DC=invalid",
        groups=frozenset(groups),
        directory_object_id=object_id or _object_id_for(username),
    )


class _FakeLdap:
    """A directory whose answers the test drives. ``present`` maps username -> principal; a username
    in ``unreachable`` raises :class:`LdapError` (the connectivity signal); anything else resolves to
    ``None`` — the real ``resolve_principal``'s ambiguous disabled/deleted/wrong-search-base answer.

    **``present`` is keyed on the directory's CURRENT name**, which is what makes a rename expressible:
    re-key the entry and keep the principal's ``directory_object_id``, and the name-keyed lookup misses
    exactly as a real directory's would while the id-keyed one still resolves.

    ``probes`` records the account each probe was ABOUT (the stored username), not the key it was
    issued on, so assertions about *which* accounts a pass reached read the same whichever key the
    reconciler used. ``probe_keys`` records the key, for the tests whose subject is the key itself
    (BACKLOG #1532).
    """

    def __init__(
        self, present: dict[str, AdPrincipal] | None = None, unreachable: set[str] | None = None
    ) -> None:
        self.present = present or {}
        self.unreachable = unreachable or set()
        #: Usernames whose lookup the directory answers with a referral (BACKLOG #2538).
        self.referring: set[str] = set()
        #: Usernames whose lookup raises this exception: one that is not an LdapError (BACKLOG
        #: #2241), or an LdapError the probe reads by its fields (vault BACKLOG #3696).
        self.broken: dict[str, Exception] = {}
        self.probes: list[str] = []
        self.probe_keys: list[tuple[str, str]] = []

    def authenticate(self, username: str, password: str, **_: object) -> DirectoryBind:
        # Login/step-up binds are deliberately NOT counted in ``probes``; that list measures the
        # reconciler's directory load only.
        principal = self._lookup(username)
        if principal is None:
            return DirectoryBind(DirectoryAnswer.NOT_FOUND)
        return DirectoryBind(DirectoryAnswer.FOUND, principal)

    def resolve_principal(
        self, username: str, *, object_id: str | None = None
    ) -> AdPrincipal | None:
        self.probes.append(username)
        self.probe_keys.append(("object_id", object_id) if object_id else ("username", username))
        if username in self.unreachable:
            raise LdapError("synthetic: LDAP socket closed")
        if username in self.referring:
            raise LdapReferralError("synthetic: AD answered the user search with a referral")
        if username in self.broken:
            raise self.broken[username]
        if object_id is None:
            return self.present.get(username)
        return next((p for p in self.present.values() if p.directory_object_id == object_id), None)

    def probe_principal(self, username: str, *, object_id: str | None = None) -> DirectoryProbe:
        # The reconciler's lookup (ADR 0195). This double models no disabled or unreadable entry, so
        # every refusal is a search that matched nothing; tests/test_ad_user_account_control.py drives
        # the other answers through the REAL authenticator.
        principal = self.resolve_principal(username, object_id=object_id)
        if principal is None:
            return DirectoryProbe(DirectoryAnswer.NOT_FOUND)
        return DirectoryProbe(DirectoryAnswer.FOUND, principal)

    def _lookup(self, username: str) -> AdPrincipal | None:
        if username in self.unreachable:
            raise LdapError("synthetic: LDAP socket closed")
        return self.present.get(username)


async def _clear_directory_object_id(store: MessageStore, username: str) -> None:
    """Plant the legacy state: a directory row whose ``directory_object_id`` is NULL.

    No engine path writes one any more (BACKLOG #2027), so the store is edited directly."""
    await store._db.execute(
        "UPDATE users SET directory_object_id = NULL WHERE username = ?", (username,)
    )
    await store._db.commit()


async def _signed_in_ad_user(
    service: AuthService, store: MessageStore, username: str
) -> str | None:
    """Mint an AD-stamped session for ``username`` and return the token.

    These tests need an AD SESSION, never the simple-bind pathway that used to produce one -- that
    pathway is retired (BACKLOG #1137) and ``login(provider=AD)`` now refuses. They go through
    ``_complete_ad_login``, which is the shared tail of the surviving paths: Kerberos and OIDC both
    end here, and it is what stamps the session ``AuthProvider.AD``. Calling it directly avoids
    faking a SPNEGO token for a test whose subject is the reconciler, not the login mechanism.
    """
    ldap = service._ldap
    principal = ldap.resolve_principal(username)  # type: ignore[union-attr]
    assert principal is not None, f"the fake directory holds no principal for {username!r}"
    # A row that holds a federated binding signs in the federated way: Windows SSO refuses it,
    # and a bind ends the sessions it held (vault BACKLOG #2609). Same shared tail, minted as the
    # federated caller mints it.
    row = await store.get_user_by_username(username)
    how: dict[str, Any] = {}
    if row is not None and row.oidc_issuer is not None and row.oidc_subject is not None:
        how = {
            "session_mechanism": SessionMechanism.OIDC,
            "mech": "oidc",
            "federated_subject": (row.oidc_issuer, row.oidc_subject),
            # A federated mint must carry the IdP auth_time it verified (BACKLOG #2143).
            "idp_auth_time": time.time(),
        }
    if principal.directory_object_id is None:
        # BACKLOG #2027: a sign-in no longer mints a row with no id, so a principal with none is
        # refused. The id-less row these tests need is one made before that refusal, or planted in
        # the store. So sign in with the name's synthetic id and then clear the column, which leaves
        # exactly that row behind a live session. A row already planted id-less is keyed for the
        # sign-in first, or the sign-in would refuse it: the fixture wants a session, not a login.
        object_id = _object_id_for(username)
        await store._db.execute(
            "UPDATE users SET directory_object_id = ? WHERE username = ?", (object_id, username)
        )
        await store._db.commit()
        keyed = replace(principal, directory_object_id=object_id)
        token = (await service._complete_ad_login(keyed, None, mfa_verified=True, **how)).token
        await _clear_directory_object_id(store, username)
        ldap.probes.clear()  # type: ignore[union-attr]
        return token
    token = (await service._complete_ad_login(principal, None, mfa_verified=True, **how)).token
    # Forget the SETUP probe. Several tests assert on `probes` to prove the reconciler did or did
    # not reach the directory, and a fixture that leaves its own round trip in that list makes the
    # instrument read the fixture instead of the subject.
    ldap.probes.clear()  # type: ignore[union-attr]
    return token


# --- the pure decision layer -------------------------------------------------
#
# These carry the circuit-breaker arithmetic, so they are asserted without a store or a directory.


@pytest.mark.parametrize(
    ("revoke_count", "probed", "tripped", "why"),
    [
        (3, 3, False, "a 3-person estate fully offboarded: absolute floor not exceeded"),
        (5, 5, False, "exactly at the absolute floor — the AND form keeps a tiny estate working"),
        (6, 6, True, "one past the floor AND 100% of the estate: a bad search base"),
        (4, 300, False, "a handful of genuine offboardings in a large estate"),
        (50, 300, False, "a real batch offboarding (17%) is large but not broad — must apply"),
        (300, 300, True, "the whole estate at once: the case the breaker exists for"),
        (0, 300, False, "nothing to revoke never trips"),
        (7, 0, False, "no probes means no denominator — never trip on a vacuous pass"),
    ],
)
def test_breaker_requires_both_thresholds(
    revoke_count: int, probed: int, tripped: bool, why: str
) -> None:
    assert (
        reconcile.breaker_tripped(
            revoke_count=revoke_count, probed=probed, max_absolute=5, max_fraction=0.34
        )
        is tripped
    ), why


def test_plan_strikes_before_it_revokes() -> None:
    probes = [reconcile.Probe("u1", "alice", reconcile.ProbeOutcome.ABSENT)]
    first = reconcile.plan_pass(
        probes,
        prior_strikes={},
        current_roles={},
        target_roles={},
        strike_threshold=2,
        max_absolute=5,
        max_fraction=0.34,
    )
    assert first.revocations == ()  # one ambiguous answer must never revoke
    assert first.strikes == {"u1": 1}

    second = reconcile.plan_pass(
        probes,
        prior_strikes=first.strikes,
        current_roles={},
        target_roles={},
        strike_threshold=2,
        max_absolute=5,
        max_fraction=0.34,
    )
    assert [r.user_id for r in second.revocations] == ["u1"]
    assert second.revocations[0].reason == "directory_absent"


def test_plan_aborts_when_every_probe_failed() -> None:
    probes = [
        reconcile.Probe(f"u{i}", f"user{i}", reconcile.ProbeOutcome.UNAVAILABLE) for i in range(4)
    ]
    plan = reconcile.plan_pass(
        probes,
        prior_strikes={"u0": 1},
        current_roles={},
        target_roles={},
        strike_threshold=2,
        max_absolute=5,
        max_fraction=0.34,
    )
    assert plan.aborted == "directory_unavailable"
    assert plan.revocations == () and plan.strikes == {}


def test_plan_abort_drops_every_revocation_but_keeps_the_strikes() -> None:
    """A tripped breaker performs NO store write. The strikes are process-local bookkeeping, not
    store state, and are kept so a standing misconfiguration trips on every subsequent pass instead
    of oscillating (accrue, trip, reset, accrue...) and flickering the operator alert."""
    probes = [
        reconcile.Probe(f"u{i}", f"user{i}", reconcile.ProbeOutcome.ABSENT) for i in range(20)
    ]
    prior = {f"u{i}": 1 for i in range(20)}
    plan = reconcile.plan_pass(
        probes,
        prior_strikes=prior,
        current_roles={},
        target_roles={},
        strike_threshold=2,
        max_absolute=5,
        max_fraction=0.34,
    )
    assert plan.aborted == "mass_revoke_breaker"
    assert plan.revocations == ()
    assert plan.strikes == {f"u{i}": 2 for i in range(20)}
    assert plan.probed == 20


def test_plan_resets_a_strike_when_the_principal_comes_back() -> None:
    plan = reconcile.plan_pass(
        [reconcile.Probe("u1", "alice", reconcile.ProbeOutcome.PRESENT, groups=frozenset())],
        prior_strikes={"u1": 1},
        current_roles={"u1": frozenset()},
        target_roles={"u1": frozenset()},
        strike_threshold=2,
        max_absolute=5,
        max_fraction=0.34,
    )
    assert plan.strikes == {"u1": 0} and plan.revocations == ()


def test_candidate_selection_bounds_the_pass_and_rotates() -> None:
    candidates = [(f"u{i}", f"user{i}") for i in range(5)]
    # u0/u1 were probed recently; the rest never have been and must go first.
    picked = reconcile.select_candidates(
        candidates, last_probed={"u0": 100.0, "u1": 50.0}, budget=2
    )
    assert [c[0] for c in picked] == ["u2", "u3"]
    # A budget wider than the estate simply takes everyone.
    assert len(reconcile.select_candidates(candidates, last_probed={}, budget=99)) == 5


def test_prune_ledger_drops_departed_users() -> None:
    ledger = {"u1": 2, "u2": 1}
    reconcile.prune_ledger(ledger, ["u1"], rank=float)
    assert ledger == {"u1": 2}


# --- ADR 0195: the undetermined-wave hold, in the pure layer -----------------------------------

U = reconcile.ProbeOutcome.UNDETERMINED
P = reconcile.ProbeOutcome.PRESENT


def _plan(
    probes: list[reconcile.Probe],
    *,
    prior_strikes: dict[str, int] | None = None,
    prior_outcomes: dict[str, reconcile.ProbeOutcome] | None = None,
    latched: bool = False,
) -> reconcile.ReconcilePlan:
    return reconcile.plan_pass(
        probes,
        prior_strikes=prior_strikes or {},
        current_roles={},
        target_roles={},
        strike_threshold=2,
        max_absolute=5,
        max_fraction=0.34,
        prior_outcomes=prior_outcomes,
        latched=latched,
    )


@pytest.mark.parametrize(
    ("u", "r", "latched", "held", "latches"),
    [
        (0, 5, False, False, False),
        (1, 5, False, False, False),  # the one case a single undetermined answer may revoke
        (1, 0, False, True, False),  # a lone one with nothing readable beside it: held, not latched
        (2, 5, False, True, True),  # the count of one is exceeded: a wave, which latches
        (1, 5, True, True, True),  # hysteresis: once a wave latched, one is still held
        (0, 0, True, False, False),  # released only at zero
    ],
)
def test_the_hold_rule(u: int, r: int, latched: bool, held: bool, latches: bool) -> None:
    assert reconcile.hold_engaged(undetermined=u, readable=r, latched=latched) is held
    assert reconcile.hold_latches(undetermined=u, latched=latched) is latches


def test_a_lone_account_held_for_want_of_a_readable_answer_strikes_once_one_appears() -> None:
    """ADR 0195: a lone undetermined account "starts striking once a pass also reads a readable
    account". Here one pass reads nothing else (the directory answered for that account alone), and
    the next reads the others again. The lone hold must not latch, or the genuine single would be
    held to the absolute session cap."""
    others = [reconcile.Probe(f"ok{i}", f"ok{i}", P) for i in range(4)]
    flapped = [replace(p, outcome=reconcile.ProbeOutcome.UNAVAILABLE) for p in others]
    x = reconcile.Probe("x", "x", U)
    held = _plan([x, *flapped], prior_strikes={"x": 1})
    assert held.hold and not held.latched and held.strikes["x"] == 0
    struck = _plan([x, *others], prior_strikes=dict(held.strikes), latched=held.latched)
    assert not struck.hold and struck.strikes["x"] == 1
    revoked = _plan([x, *others], prior_strikes=dict(struck.strikes), latched=struck.latched)
    assert [(r.user_id, r.reason) for r in revoked.revocations] == [("x", "directory_undetermined")]


def test_while_held_an_undetermined_accounts_strike_count_does_not_accrue() -> None:
    """AC-6, with rule item 7's reset. A held account's strike never climbs toward revocation: a
    count it carried in from before the hold goes back to 0, and one at 0 stays at 0."""
    probes = [
        reconcile.Probe("u1", "a", U),
        reconcile.Probe("u2", "b", U),
        reconcile.Probe("ok", "c", P),
    ]
    strikes = {"u1": 1}
    for _ in range(5):
        plan = _plan(probes, prior_strikes=strikes, latched=True)
        assert plan.hold and sorted(plan.held) == ["u1", "u2"] and plan.revocations == ()
        assert plan.strikes == {"u1": 0, "u2": 0, "ok": 0}
        strikes = dict(plan.strikes)


def test_an_unavailable_probe_leaves_the_prior_outcome_in_place() -> None:
    """Rule item 4: a directory blip on one held account must not make the other look single."""
    probes = [
        reconcile.Probe("u1", "a", U),
        reconcile.Probe("u2", "b", reconcile.ProbeOutcome.UNAVAILABLE),
        reconcile.Probe("ok", "c", P),
    ]
    plan = _plan(probes, prior_outcomes={"u1": U, "u2": U})
    assert plan.hold and plan.undetermined == 2 and plan.held == ("u1",)
    assert "u2" not in plan.outcomes and plan.outcomes["u1"] is U


def test_held_probes_stay_in_the_breakers_count() -> None:
    """ADR 0195 amendment 2026-10-11 (BACKLOG #2138). Six genuine revocations beside 94 held
    accounts are judged over all 100 probes, so they pass. RED when: held probes leave the count,
    so the breaker judges six of six and trips on every pass while the wave is held. The control:
    the same six with nothing beside them do trip."""
    held = [reconcile.Probe(f"h{i}", f"h{i}", U) for i in range(94)]
    gone = [reconcile.Probe(f"g{i}", f"g{i}", reconcile.ProbeOutcome.ABSENT) for i in range(6)]
    strikes = {p.user_id: 1 for p in gone}
    plan = _plan(held + gone, prior_strikes=strikes)
    assert plan.aborted is None and plan.hold and len(plan.held) == 94
    assert plan.judged == 100 and len(plan.revocations) == 6
    assert _plan(gone, prior_strikes=strikes).aborted == "mass_revoke_breaker"


def test_a_mass_revocation_wave_beside_a_held_one_still_trips_the_breaker() -> None:
    """Counting held probes dilutes the fraction, but a broad wave of absences, false ones
    included, still exceeds it: 30 absent accounts beside 40 held ones are more than 0.34 of 70.
    The hold survives the abort."""
    held = [reconcile.Probe(f"h{i}", f"h{i}", U) for i in range(40)]
    gone = [reconcile.Probe(f"g{i}", f"g{i}", reconcile.ProbeOutcome.ABSENT) for i in range(30)]
    plan = _plan(held + gone, prior_strikes={p.user_id: 1 for p in gone})
    assert plan.aborted == "mass_revoke_breaker" and plan.revocations == ()
    assert plan.judged == 70 and plan.hold and len(plan.held) == 40
    assert plan.outcomes and plan.undetermined == 40


def test_a_hold_now_lets_a_false_absence_wave_under_the_breaker() -> None:
    """The cost the ADR 0195 amendment of 2026-10-11 accepts, pinned so it cannot widen unseen. 30
    absences beside 60 held and 10 present are not more than 0.34 of 100, so they revoke. With held
    probes left out they were more than 0.34 of 40, and the pass aborted. RED when: the
    denominator grows or shrinks again without a test and an amendment saying so."""
    held = [reconcile.Probe(f"h{i}", f"h{i}", U) for i in range(60)]
    gone = [reconcile.Probe(f"g{i}", f"g{i}", reconcile.ProbeOutcome.ABSENT) for i in range(30)]
    present = [reconcile.Probe(f"p{i}", f"p{i}", P) for i in range(10)]
    plan = _plan(held + gone + present, prior_strikes={p.user_id: 1 for p in gone})
    assert plan.aborted is None and plan.hold and len(plan.revocations) == 30
    assert plan.judged == 100


def test_an_outage_carries_the_hold_state_and_judges_nothing() -> None:
    down = [reconcile.Probe("u1", "a", reconcile.ProbeOutcome.UNAVAILABLE)]
    for latched in (True, False):
        plan = _plan(down, prior_outcomes={"u1": U, "u2": U}, latched=latched)
        assert plan.directory_outage and not plan.hold and plan.latched is latched


R = reconcile.ProbeOutcome.REFERRED


def test_a_referred_probe_is_left_unjudged_and_the_rest_of_the_pass_is_judged() -> None:
    """BACKLOG #2538. One referral beside answers that revoke: the referred account is neither
    struck, reset nor recorded, exactly as an unreachable one, and the absent and disabled accounts
    beside it are revoked on this pass. RED when: any referral aborts the whole pass, so a referring
    group search base, which refers only the accounts the user search found, stops offboarding."""
    probes = [
        reconcile.Probe("r", "referred", R),
        reconcile.Probe("g", "gone", reconcile.ProbeOutcome.ABSENT),
        reconcile.Probe("x", "disabled", reconcile.ProbeOutcome.DISABLED),
        reconcile.Probe("d", "down", reconcile.ProbeOutcome.UNAVAILABLE),
        reconcile.Probe("ok", "fine", P),
    ]
    plan = _plan(probes, prior_strikes={"g": 1, "x": 1, "r": 1})
    assert plan.aborted is None and not plan.directory_referral and not plan.judged_nothing
    assert sorted((r.user_id, r.reason) for r in plan.revocations) == [
        ("g", "directory_absent"),
        ("x", "directory_disabled"),
    ]
    # The referred account's prior strike is left where it was: absent from the plan, not reset.
    assert plan.strikes == {"g": 2, "x": 2, "ok": 0}
    assert set(plan.outcomes) == {"g", "x", "ok"}
    assert (plan.probed, len(plan.referred), plan.unavailable) == (5, 1, 1)


def test_a_referred_probe_leaves_the_prior_outcome_in_place() -> None:
    """Rule item 4, as for an unavailable probe: a referral on one held account must not make the
    other look single, so the hold still counts two."""
    probes = [
        reconcile.Probe("u1", "a", U),
        reconcile.Probe("u2", "b", R),
        reconcile.Probe("ok", "c", P),
    ]
    plan = _plan(probes, prior_outcomes={"u1": U, "u2": U})
    assert plan.aborted is None and plan.hold and plan.undetermined == 2
    assert plan.held == ("u1",) and "u2" not in plan.outcomes and "u2" not in plan.strikes


def test_referred_probes_stay_in_the_breakers_count() -> None:
    """Like unavailable ones. A referring group search base refers every enabled account, so six
    genuine disables beside 294 referrals are the whole of what the pass can judge. Counted over
    those six alone, the breaker would trip on every pass and offboarding would stop; counted over
    all 300, they revoke. The control: the same six with nothing beside them do trip."""
    off = [reconcile.Probe(f"x{i}", f"x{i}", reconcile.ProbeOutcome.DISABLED) for i in range(6)]
    referred = [reconcile.Probe(f"r{i}", f"r{i}", R) for i in range(294)]
    strikes = {p.user_id: 1 for p in off}
    plan = _plan(referred + off, prior_strikes=strikes)
    assert plan.aborted is None and plan.judged == 300 and len(plan.revocations) == 6
    assert _plan(off, prior_strikes=strikes).aborted == "mass_revoke_breaker"


def test_a_pass_of_referrals_only_judges_nothing() -> None:
    """A user search base in another domain refers every probe. Nothing was answered, so the pass
    judges nothing, as on an outage, and carries the hold's latch; unlike an outage it is a
    referral, which pages."""
    probes = [reconcile.Probe(f"r{i}", f"r{i}", R) for i in range(3)]
    for latched in (True, False):
        plan = _plan(probes, prior_strikes={"r0": 1}, latched=latched)
        assert plan.aborted == reconcile.REFERRAL_ABORT == "directory_referral"
        assert plan.directory_referral and plan.judged_nothing and not plan.directory_outage
        assert plan.revocations == () and plan.renames == ()
        assert plan.strikes == {} and plan.outcomes == {}
        assert not plan.hold and plan.latched is latched
        assert (plan.probed, len(plan.referred), plan.unavailable) == (3, 3, 0)


def test_a_pass_of_referrals_and_failures_is_a_referral_not_an_outage() -> None:
    """An outage pages nobody, so a pass whose only answers are referrals and failures must not be
    read as one. Every probe failing is still an outage, the control. One answer beside them makes
    it an ordinary pass that judges that answer."""
    down = reconcile.Probe("d", "down", reconcile.ProbeOutcome.UNAVAILABLE)
    referred = reconcile.Probe("r", "referred", R)
    mixed = _plan([down, referred])
    assert mixed.directory_referral and mixed.judged_nothing and not mixed.directory_outage
    assert (len(mixed.referred), mixed.unavailable) == (1, 1)
    gone = reconcile.Probe("g", "gone", reconcile.ProbeOutcome.ABSENT)
    answered = _plan([down, referred, gone], prior_strikes={"g": 1})
    assert answered.aborted is None and answered.referred == ("r",)
    assert [r.user_id for r in answered.revocations] == ["g"]
    outage = _plan([down])
    assert outage.directory_outage and outage.judged_nothing and not outage.directory_referral
    tripped = _plan(
        [reconcile.Probe(f"g{i}", f"g{i}", reconcile.ProbeOutcome.ABSENT) for i in range(20)],
        prior_strikes={f"g{i}": 1 for i in range(20)},
    )
    assert tripped.aborted == "mass_revoke_breaker" and not tripped.judged_nothing


def test_a_referred_probe_is_not_a_readable_answer_for_the_hold() -> None:
    """BACKLOG #3100 item 6. Today's rule, pinned so it cannot move unseen: a REFERRED probe is not
    counted readable, so a lone undetermined account beside only referrals is held, not struck.
    The control: a PRESENT answer beside it is readable, so the lone account strikes. A referral on
    the group search came after the user search read ``userAccountControl``, so whether such a
    referral should count is open under item 9; changing it changes this test on purpose.

    RED when: REFERRED counts toward the hold's ``r``."""
    lone = reconcile.Probe("u", "u", U)
    beside_referral = _plan([lone, reconcile.Probe("r", "r", R)], prior_strikes={"u": 1})
    assert beside_referral.readable == 0 and beside_referral.hold
    assert beside_referral.held == ("u",) and beside_referral.revocations == ()
    beside_answer = _plan([lone, reconcile.Probe("ok", "ok", P)], prior_strikes={"u": 1})
    assert beside_answer.readable == 1 and not beside_answer.hold
    assert [r.user_id for r in beside_answer.revocations] == ["u"]


F = reconcile.ProbeOutcome.FAULT


def test_a_faulted_probe_is_left_unjudged_and_the_rest_of_the_pass_is_judged() -> None:
    """BACKLOG #3100 item 1. A probe fault is unjudged like an unreachable probe: no strike, no
    reset, no recorded outcome, and it never moves the hold. It is counted apart from the
    unreachable ones, and the account beside it that left the directory is still revoked.

    RED when: a fault is counted as unavailable, or strikes, or is recorded."""
    probes = [
        reconcile.Probe("f", "faulted", F, detail="KeyError"),
        reconcile.Probe("g", "gone", reconcile.ProbeOutcome.ABSENT),
        reconcile.Probe("ok", "fine", P),
    ]
    plan = _plan(probes, prior_strikes={"g": 1, "f": 1}, prior_outcomes={"f": U})
    assert plan.aborted is None and not plan.judged_nothing and not plan.probe_fault
    assert [(r.user_id, r.reason) for r in plan.revocations] == [("g", "directory_absent")]
    assert plan.strikes == {"g": 2, "ok": 0}
    assert set(plan.outcomes) == {"g", "ok"}
    assert (plan.faulted, plan.unavailable, plan.judged) == (("f",), 0, 3)


def test_a_pass_of_faults_and_failures_is_a_probe_fault_not_an_outage() -> None:
    """BACKLOG #3100 item 1. When every probe raises, the pass used to read as a directory outage,
    which is audited as skipped and pages nobody. It aborts as ``probe_fault`` instead: it judges
    nothing, like an outage, carries the hold's latch, and is not an outage. A referral beside the
    faults makes it a referral pass, which carries the faults too. Every probe failing is still an
    outage, the control.

    RED when: an all-fault pass reads as ``directory_unavailable``."""
    faults = [reconcile.Probe(f"f{i}", f"f{i}", F) for i in range(3)]
    down = reconcile.Probe("d", "down", reconcile.ProbeOutcome.UNAVAILABLE)
    for latched in (True, False):
        plan = _plan(faults, prior_strikes={"f0": 1}, prior_outcomes={"f0": U}, latched=latched)
        assert plan.aborted == reconcile.PROBE_FAULT_ABORT == "probe_fault"
        assert plan.probe_fault and plan.judged_nothing and not plan.directory_outage
        assert plan.revocations == () and plan.strikes == {} and plan.outcomes == {}
        assert not plan.hold and plan.latched is latched
        assert (len(plan.faulted), plan.unavailable, plan.asked) == (3, 0, 3)
    mixed = _plan([down, faults[0]])
    assert mixed.probe_fault and (mixed.faulted, mixed.unavailable) == (("f0",), 1)
    referred = _plan([faults[0], reconcile.Probe("r", "referred", R)])
    assert referred.directory_referral and not referred.probe_fault
    assert (referred.faulted, referred.referred) == (("f0",), ("r",))
    assert _plan([down]).directory_outage


def test_the_outcome_record_caps_undetermined_entries_last() -> None:
    assert reconcile.outcome_rank(U) > reconcile.outcome_rank(P)
    ledger = {"u1": U, "u2": P}
    reconcile.prune_ledger(ledger, ["u1"], rank=reconcile.outcome_rank)
    assert ledger == {"u1": U}


def test_an_unkeyed_probe_strikes_like_an_absent_one_and_never_moves_the_hold() -> None:
    """BACKLOG #2434, the pure layer. UNKEYED strikes and revokes at the threshold as
    ``directory_object_id_missing``. Two of them are not a wave: no hold, nothing held, no latch."""
    k = reconcile.ProbeOutcome.UNKEYED
    probes = [reconcile.Probe("k1", "k1", k), reconcile.Probe("k2", "k2", k)]
    first = _plan(probes)
    assert first.revocations == () and first.strikes == {"k1": 1, "k2": 1}
    second = _plan(probes, prior_strikes=dict(first.strikes), prior_outcomes=dict(first.outcomes))
    assert sorted((r.user_id, r.reason) for r in second.revocations) == [
        ("k1", "directory_object_id_missing"),
        ("k2", "directory_object_id_missing"),
    ]
    assert not (first.hold or second.hold or first.latched or second.latched)
    assert first.undetermined == 0 and first.readable == 0


def test_an_unkeyed_probe_does_not_hide_an_outage_or_a_referral_only_pass() -> None:
    """BACKLOG #2434. An UNKEYED row was never asked, so it says nothing about the directory: a
    pass whose every ASKED probe failed is still an outage, and one of referrals is still that."""
    unkeyed = reconcile.Probe("k", "k", reconcile.ProbeOutcome.UNKEYED)
    down = reconcile.Probe("a", "a", reconcile.ProbeOutcome.UNAVAILABLE)
    referred = reconcile.Probe("r", "r", reconcile.ProbeOutcome.REFERRED)
    outage = _plan([down, unkeyed])
    assert outage.aborted == "directory_unavailable"
    assert (outage.probed, outage.asked) == (2, 1)
    referral = _plan([referred, unkeyed])
    assert referral.aborted == reconcile.REFERRAL_ABORT
    assert (referral.probed, referral.asked) == (2, 1)
    # CONTROL: a pass of UNKEYED rows alone is judged, not read as an outage.
    alone = _plan([unkeyed])
    assert alone.aborted is None and (alone.probed, alone.asked) == (1, 0)


@pytest.mark.parametrize(
    ("asked", "aborted"),
    [
        ([reconcile.Probe("a", "a", reconcile.ProbeOutcome.UNAVAILABLE)], "directory_unavailable"),
        ([reconcile.Probe("r", "r", reconcile.ProbeOutcome.REFERRED)], reconcile.REFERRAL_ABORT),
        (
            [
                reconcile.Probe("a", "a", reconcile.ProbeOutcome.UNAVAILABLE),
                reconcile.Probe("r", "r", reconcile.ProbeOutcome.REFERRED),
            ],
            reconcile.REFERRAL_ABORT,
        ),
        # BACKLOG #3100 shares the referral's early return, so a pass of faults only is one too.
        ([reconcile.Probe("f", "f", reconcile.ProbeOutcome.FAULT)], reconcile.PROBE_FAULT_ABORT),
        (
            [
                reconcile.Probe("a", "a", reconcile.ProbeOutcome.UNAVAILABLE),
                reconcile.Probe("f", "f", reconcile.ProbeOutcome.FAULT),
            ],
            reconcile.PROBE_FAULT_ABORT,
        ),
        # BACKLOG #3010 shares it too: a pass of configuration refusals only.
        (
            [reconcile.Probe("m", "m", reconcile.ProbeOutcome.MISCONFIGURED)],
            reconcile.MISCONFIGURED_ABORT,
        ),
    ],
    ids=[
        "outage",
        "referrals-only",
        "referrals-and-failures",
        "faults-only",
        "faults-and-failures",
        "refusals-only",
    ],
)
def test_an_unkeyed_row_is_struck_on_a_pass_that_judged_nothing(
    asked: list[reconcile.Probe], aborted: str
) -> None:
    """BACKLOG #3170 item 3. An UNKEYED row is judged without the directory, so a pass that learned
    nothing from it still strikes the row. Only the strike: the asked probes' strikes, the outcome
    record the hold reads, and the hold's latch all stay as they were. The abort slug is pinned
    too, so an id-less row cannot hide which kind of pass this was (BACKLOG #2434, #3100).

    RED before #3170: both early returns carried no strikes, so such a row went unstruck."""
    unkeyed = reconcile.Probe("k", "k", reconcile.ProbeOutcome.UNKEYED)
    plan = _plan([*asked, unkeyed], prior_strikes={"k": 1, "a": 1, "r": 1, "f": 1}, latched=True)
    assert plan.aborted == aborted
    assert plan.judged_nothing
    assert plan.strikes == {"k": 2}
    assert plan.outcomes == {} and plan.latched and not plan.hold
    assert plan.revocations == ()
    # The control: the same row on an ordinary pass strikes the same way, and revokes there.
    ordinary = _plan([unkeyed], prior_strikes={"k": 1})
    assert ordinary.strikes == {"k": 2}
    assert [r.reason for r in ordinary.revocations] == ["directory_object_id_missing"]


def _probes(*pairs: tuple[str, reconcile.ProbeOutcome]) -> list[reconcile.Probe]:
    return [reconcile.Probe(uid, uid, outcome) for uid, outcome in pairs]


_M, _R, _F, _U, _A = (
    reconcile.ProbeOutcome.MISCONFIGURED,
    reconcile.ProbeOutcome.REFERRED,
    reconcile.ProbeOutcome.FAULT,
    reconcile.ProbeOutcome.UNAVAILABLE,
    reconcile.ProbeOutcome.ABSENT,
)


@pytest.mark.parametrize(
    ("pairs", "aborted"),
    [
        ((("m", _M),), reconcile.MISCONFIGURED_ABORT),
        ((("m", _M), ("u", _U)), reconcile.MISCONFIGURED_ABORT),
        # A referral names the fix most closely, then the refusal; a fault names none.
        ((("m", _M), ("f", _F)), reconcile.MISCONFIGURED_ABORT),
        ((("m", _M), ("r", _R)), reconcile.REFERRAL_ABORT),
        # THE CONTROL: failures alone are an outage, which pages nobody.
        ((("u", _U), ("v", _U)), "directory_unavailable"),
    ],
    ids=["refusals", "refusals-and-failures", "beside-a-fault", "beside-a-referral", "outage"],
)
def test_a_pass_of_configuration_refusals_aborts_on_its_own_slug(
    pairs: tuple[tuple[str, reconcile.ProbeOutcome], ...], aborted: str
) -> None:
    """BACKLOG #3010. A deleted or moved search base refuses every probe with noSuchObject. Read as
    an outage, that pass paged nobody; before #3010 it read as "not found" and struck everyone. It
    aborts as ``directory_misconfigured``, which judges nothing and alerts, and never revokes.

    RED before D3b: there is no such outcome, and the refusal read as an outage."""
    plan = _plan(_probes(*pairs), prior_strikes={"m": 1, "u": 1})
    assert plan.aborted == aborted
    assert plan.judged_nothing and plan.revocations == () and plan.strikes == {}
    assert plan.directory_misconfigured is (aborted == reconcile.MISCONFIGURED_ABORT)
    assert plan.misconfigured == tuple(uid for uid, o in pairs if o is _M)


def test_a_configuration_refusal_beside_answers_leaves_only_that_account_unjudged() -> None:
    """Like a referral or a fault: the refused account keeps its strike and its recorded outcome,
    and the rest of the pass is judged, revocations included."""
    plan = _plan(
        _probes(("m", _M), ("gone", _A)),
        prior_strikes={"m": 1, "gone": 1},
        prior_outcomes={"m": reconcile.ProbeOutcome.PRESENT},
    )
    assert plan.aborted is None and not plan.judged_nothing
    assert plan.misconfigured == ("m",)
    assert "m" not in plan.strikes and "m" not in plan.outcomes
    assert [r.user_id for r in plan.revocations] == ["gone"]


def test_breaker_ceiling_reports_the_larger_of_the_two_thresholds() -> None:
    assert reconcile.breaker_ceiling(probed=10, max_absolute=5, max_fraction=0.34) == 5
    assert reconcile.breaker_ceiling(probed=300, max_absolute=5, max_fraction=0.34) == 102


# --- settings --------------------------------------------------------------------


def test_reconciler_is_on_by_default() -> None:
    """The shipped default runs the reconciler (ADR 0148 GIVEN 1), and every safety knob has a default.

    300 s, not 0: the hardened path is the shipped path. It stays INERT without AD — `should_reconcile`
    also requires an LDAP client — so a non-AD deployment creates no task and issues no bind."""
    defaults = AuthSettings()
    assert defaults.ad_session_recheck_seconds == 300
    assert defaults.ad_session_recheck_strikes == 2
    assert defaults.ad_session_revoke_max == 5
    assert defaults.ad_session_revoke_max_fraction == pytest.approx(0.34)


@pytest.mark.parametrize(
    "override",
    [
        {"ad_session_recheck_seconds": 5},  # below the 60s DC-protection floor
        {"ad_session_recheck_seconds": -1},
        {"ad_session_recheck_strikes": 0},  # would revoke on the first ambiguous probe
        {"ad_session_recheck_max_users": 0},
        {"ad_session_revoke_max": -1},
        {"ad_session_revoke_max_fraction": 0.0},  # silently disables the proportional half
        {"ad_session_revoke_max_fraction": 1.5},
    ],
)
def test_unsafe_reconciler_settings_are_refused(override: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        _ad_settings(**override)


def test_recheck_without_ad_is_refused_rather_than_silently_dead() -> None:
    with pytest.raises(ValidationError, match="requires ad_enabled"):
        AuthSettings(ad_session_recheck_seconds=300)


# --- service integration ---------------------------------------------------------


async def test_disabled_account_is_revoked_after_the_configured_strikes() -> None:
    store = await MessageStore.open(":memory:")
    try:
        ldap = _FakeLdap({"jdoe": _principal("jdoe")})
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        token = await _signed_in_ad_user(service, store, "jdoe")
        assert token is not None and await service.identity_for_token(token) is not None

        ldap.present.clear()  # the account is disabled in AD

        plan = await service.reconcile_directory_sessions()
        assert plan.revocations == ()  # strike 1: never revoke on one ambiguous answer
        assert await service.identity_for_token(token) is not None

        plan = await service.reconcile_directory_sessions()
        assert [r.username for r in plan.revocations] == ["jdoe"]
        assert await service.identity_for_token(token) is None  # strike 2: session is gone
        audit = await store.list_audit()
        assert any(a["action"] == "auth.ad_session_revoked" for a in audit)
    finally:
        await store.close()


async def test_directory_outage_revokes_nothing() -> None:
    """THE fail-open property: an unreachable DC must never sign the estate out. A fail-closed
    re-check would turn a directory blip into a console outage during exactly the incident when
    operators need the console."""
    store = await MessageStore.open(":memory:")
    try:
        ldap = _FakeLdap({"jdoe": _principal("jdoe"), "asmith": _principal("asmith")})
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        tokens = [await _signed_in_ad_user(service, store, u) for u in ("jdoe", "asmith")]

        ldap.unreachable = {"jdoe", "asmith"}  # the DC goes away
        for _ in range(5):  # far more passes than the strike threshold
            plan = await service.reconcile_directory_sessions()
            assert plan.aborted == "directory_unavailable"
            assert plan.revocations == ()

        for token in tokens:
            assert token is not None and await service.identity_for_token(token) is not None
        assert not any(a["action"] == "auth.ad_session_revoked" for a in await store.list_audit())
    finally:
        await store.close()


async def test_an_outage_does_not_erase_an_accrued_strike() -> None:
    """An UNAVAILABLE probe contributes nothing — it must neither add a strike nor clear one, or a
    flapping DC would indefinitely reset the counter for a genuinely disabled account."""
    store = await MessageStore.open(":memory:")
    try:
        ldap = _FakeLdap({"jdoe": _principal("jdoe")})
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        token = await _signed_in_ad_user(service, store, "jdoe")

        ldap.present.clear()
        await service.reconcile_directory_sessions()  # strike 1
        ldap.unreachable = {"jdoe"}
        await service.reconcile_directory_sessions()  # outage: no strike, no reset
        assert token is not None and await service.identity_for_token(token) is not None

        ldap.unreachable.clear()
        plan = await service.reconcile_directory_sessions()  # strike 2 -> revoke
        assert [r.username for r in plan.revocations] == ["jdoe"]
        assert await service.identity_for_token(token) is None
    finally:
        await store.close()


async def test_mass_revoke_breaker_aborts_the_pass_and_alerts() -> None:
    """The bad-search-base case: the directory answers "not found" for EVERY user, which is
    indistinguishable from "everyone was disabled". The pass must revoke nothing and shout."""
    store = await MessageStore.open(":memory:")
    try:
        names = [f"user{i:02d}" for i in range(12)]
        ldap = _FakeLdap({n: _principal(n) for n in names})
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        tokens = [await _signed_in_ad_user(service, store, n) for n in names]

        ldap.present.clear()  # e.g. ad_user_search_base now points at the wrong OU
        first = await service.reconcile_directory_sessions()
        assert first.aborted is None and first.revocations == ()  # strike 1: nothing to abort yet
        for _ in range(4):  # from strike 2 on, the breaker must hold pass after pass
            plan = await service.reconcile_directory_sessions()
            assert plan.aborted == "mass_revoke_breaker"
            assert plan.revocations == ()

        for token in tokens:
            assert token is not None and await service.identity_for_token(token) is not None
        assert service.directory_reconcile_alert is not None
        assert "circuit breaker TRIPPED" in service.directory_reconcile_alert
        assert "of them held" not in service.directory_reconcile_alert  # no hold, no held clause
        assert any(a["action"] == "auth.ad_reconcile_aborted" for a in await store.list_audit())
    finally:
        await store.close()


async def test_a_small_genuine_offboarding_still_revokes() -> None:
    """The breaker must not become a blanket "never revoke": below the absolute floor a real
    offboarding still takes effect, which is the whole point of the AND-form threshold."""
    store = await MessageStore.open(":memory:")
    try:
        names = [f"user{i:02d}" for i in range(12)]
        ldap = _FakeLdap({n: _principal(n) for n in names})
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        tokens = {n: await _signed_in_ad_user(service, store, n) for n in names}

        del ldap.present["user00"], ldap.present["user01"]  # 2 of 12 — under the floor
        await service.reconcile_directory_sessions()
        plan = await service.reconcile_directory_sessions()
        assert sorted(r.username for r in plan.revocations) == ["user00", "user01"]
        assert service.directory_reconcile_alert is None

        for name, token in tokens.items():
            assert token is not None
            gone = name in ("user00", "user01")
            assert (await service.identity_for_token(token) is None) is gone
    finally:
        await store.close()


async def test_the_breaker_alert_clears_on_a_clean_pass() -> None:
    store = await MessageStore.open(":memory:")
    try:
        names = [f"user{i:02d}" for i in range(12)]
        ldap = _FakeLdap({n: _principal(n) for n in names})
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        for name in names:
            await _signed_in_ad_user(service, store, name)

        present = dict(ldap.present)
        ldap.present.clear()
        await service.reconcile_directory_sessions()  # strike 1
        await service.reconcile_directory_sessions()  # strike 2 -> the breaker trips
        assert service.directory_reconcile_alert is not None

        # An empty pass learns NOTHING about the directory, so it must not clear a standing alarm.
        for name in names:
            user = await store.get_user_by_username(name)
            assert user is not None
            await store.revoke_user_sessions(user.id, audit=no_audit_row)
        await service.reconcile_directory_sessions()
        assert service.directory_reconcile_alert is not None

        ldap.present.update(present)  # the operator fixed the search base; people sign back in
        for name in names:
            await _signed_in_ad_user(service, store, name)
        await service.reconcile_directory_sessions()
        assert service.directory_reconcile_alert is None
    finally:
        await store.close()


def _referred_rows(audit: list[Any]) -> list[dict[str, Any]]:
    return [json.loads(a["detail"]) for a in audit if a["action"] == "auth.ad_reconcile_referred"]


async def test_a_referring_user_search_base_judges_nothing_and_pages_every_pass(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """BACKLOG #2538. A user search base in another domain of the forest refers every probe. Read
    as an outage, every pass would skip, page nobody and revoke nothing, for as long as it lasted.
    It must be recorded as a referral instead: a referred row naming the reason, a latched message
    naming the settings, and no skipped row. Every account is still probed. Once the base is fixed,
    a clean pass clears the message.

    RED when: the referral is caught as a plain LdapError and the pass reads as an outage."""
    store = await MessageStore.open(":memory:")
    try:
        ldap = _FakeLdap({"jdoe": _principal("jdoe"), "asmith": _principal("asmith")})
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        tokens = [await _signed_in_ad_user(service, store, u) for u in ("jdoe", "asmith")]

        ldap.referring = {"jdoe", "asmith"}
        for _ in range(3):
            ldap.probes.clear()
            caplog.clear()
            with caplog.at_level(logging.WARNING, logger="messagefoundry.auth.service"):
                plan = await service.reconcile_directory_sessions()
            assert plan.aborted == "directory_referral" and not plan.directory_outage
            assert len(plan.referred) == 2 and plan.revocations == ()
            assert not plan.breaker_clear and not plan.hold_clear and not plan.referral_clear
            assert sorted(ldap.probes) == ["asmith", "jdoe"]  # no early stop on a referral
            # One line per pass, not one per referred account, carrying the first referral's
            # text: the search and the hosts, which say which base to fix after a log rotation.
            lines = [r for r in caplog.records if "referr" in r.getMessage()]
            assert [r.levelno for r in lines] == [logging.ERROR]
            assert "First referral:" in lines[0].getMessage()
            assert "answered the user search with a referral" in lines[0].getMessage()
            # BACKLOG #3100 item 5: the base is the fault, so the line names no account.
            assert "jdoe" not in lines[0].getMessage() and "asmith" not in lines[0].getMessage()

        for token in tokens:
            assert token is not None and await service.identity_for_token(token) is not None
        alert = service.directory_reconcile_referral
        assert alert is not None and "referral" in alert
        # Both settings inside the first 200 characters: the store keeps only that much of an
        # alert instance's reason, and the setting is what the page exists to name.
        assert "ad_user_search_base" in alert[:200] and "ad_group_search_base" in alert[:200]
        assert "revoked nothing" in alert and "circuit breaker" not in alert
        # BACKLOG #3100 items 4 and 6. The detail says what a referral costs: a disabled account
        # behind the base is not revoked while it lasts. Inside the 200 characters the alert
        # instance keeps, beside the settings (BACKLOG #3100 P5). No account named.
        assert "never revoked while it is referred" in alert[:200]
        assert "jdoe" not in alert and "asmith" not in alert
        audit = await store.list_audit()
        referred = _referred_rows(audit)
        expected = {
            "reason": "directory_referral",
            "referred": 2,
            "unavailable": 0,
            "asked": 2,
            "aborted": "directory_referral",
        }
        assert len(referred) == 3 and all(d == expected for d in referred)
        assert not any(a["action"] == "auth.ad_reconcile_skipped" for a in audit)
        assert not any(a["action"] == "auth.ad_reconcile_aborted" for a in audit)

        ldap.referring.clear()  # the operator moved the search base into this domain
        plan = await service.reconcile_directory_sessions()
        assert plan.aborted is None and plan.referred == ()
        assert service.directory_reconcile_referral is None
    finally:
        await store.close()


async def test_a_referral_beside_other_answers_still_revokes_them_and_pages() -> None:
    """BACKLOG #2538, the defect the first fix introduced. A referral on one account must not stop
    the pass: the account that left the directory is struck and revoked as usual, the referred one
    keeps its session, and every pass still alerts and writes a referred row. No clear is marked
    while the referral stands.

    RED when: any referral aborts the whole pass, so the departed account keeps its session."""
    store = await MessageStore.open(":memory:")
    try:
        names = ("jdoe", "asmith", "bwong")
        ldap = _FakeLdap({n: _principal(n) for n in names})
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        tokens = {n: await _signed_in_ad_user(service, store, n) for n in names}

        ldap.referring = {"jdoe"}
        del ldap.present["asmith"]  # offboarded
        first = await service.reconcile_directory_sessions()
        second = await service.reconcile_directory_sessions()
        for plan in (first, second):
            assert plan.aborted is None and len(plan.referred) == 1
            assert not plan.breaker_clear and not plan.hold_clear
        assert [(r.username, r.reason) for r in second.revocations] == [
            ("asmith", "directory_absent")
        ]
        alive = {n for n, t in tokens.items() if await service.identity_for_token(t or "")}
        assert alive == {"jdoe", "bwong"}

        alert = service.directory_reconcile_referral
        assert alert is not None
        assert "ad_user_search_base" in alert[:200] and "ad_group_search_base" in alert[:200]
        assert "1 of 3" in alert and "without a referral were judged as usual" in alert
        assert service.directory_reconcile_alert is None  # the breaker's own latch is untouched
        referred = _referred_rows(await store.list_audit())
        assert len(referred) == 2
        assert all(d["aborted"] is None and d["referred"] == 1 for d in referred)

        ldap.referring.clear()
        clean = await service.reconcile_directory_sessions()
        # asmith was signed in at the referral and left, revoked, before a pass read it PRESENT.
        # So this process forfeits the referral's clear, and keeps its message, until it restarts
        # (`_forfeit_clears_on_attrition`). It never tripped or held, so it marks neither of those
        # clears either (BACKLOG #2136).
        assert clean.referred == () and service.directory_reconcile_referral is not None
        assert not clean.referral_clear and not clean.breaker_clear and not clean.hold_clear
    finally:
        await store.close()


async def test_a_referral_is_not_cleared_by_a_sample_that_missed_an_account_it_still_refers() -> (
    None
):
    """BACKLOG #2538. A referral that starts mid-process marks EVERY candidate, not only the one
    the sample happened to probe. With one probe per pass, the referred account signs out, and the
    next sample reads only a clean account. Another account the same base still refers was last
    read before the referral began, so its answer on record says nothing about it. And the
    referred account left before a pass read it PRESENT, so the process forfeits the clear: even
    a pass that later reads every remaining account PRESENT resolves nothing.

    RED when: only referred ids are tracked, so that pass marks ``referral_clear`` and releases the
    message while the base still refers an account no pass has read since."""
    store = await MessageStore.open(":memory:")
    try:
        names = ("jdoe", "asmith", "bwong")
        ldap = _FakeLdap({n: _principal(n) for n in names})
        service = AuthService(store, _ad_settings(ad_session_recheck_max_users=1), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        for name in names:
            await _signed_in_ad_user(service, store, name)

        def _probed() -> str:
            assert len(ldap.probes) == 1
            return ldap.probes.pop()

        ldap.probes.clear()
        order = []
        for _ in names:  # one full rotation, every answer PRESENT and on record
            await service.reconcile_directory_sessions()
            order.append(_probed())
        assert sorted(order) == sorted(names)
        first, second, third = order

        ldap.referring = {first, third}  # a referring base that refers two of the three
        referral = await service.reconcile_directory_sessions()
        assert _probed() == first and referral.referred and not referral.referral_clear
        everyone = {u.id for u in await store.list_users() if u.username in names}
        assert len(everyone) == 3
        assert service._reconcile_referred == everyone, "only the probed account was marked"
        row = await store.get_user_by_username(first)
        assert row is not None
        await store.revoke_user_sessions(
            row.id, audit=no_audit_row
        )  # it signs out, and leaves the candidate set

        missed = await service.reconcile_directory_sessions()
        assert _probed() == second and missed.referred == ()
        assert not missed.referral_clear, "a sample that never read the third account cleared it"
        assert service.directory_reconcile_referral is not None

        still = await service.reconcile_directory_sessions()
        assert _probed() == third and len(still.referred) == 1  # the base still refers it

        ldap.referring.clear()  # the operator fixes the base
        partial = await service.reconcile_directory_sessions()
        assert _probed() == second and not partial.referral_clear
        fixed = await service.reconcile_directory_sessions()
        assert _probed() == third and not fixed.referral_clear  # forfeit: `first` left unread
        assert service.directory_reconcile_referral is not None
    finally:
        await store.close()


async def test_a_referral_whose_accounts_all_left_is_not_cleared_by_the_accounts_that_remain() -> (
    None
):
    """BACKLOG #2538. Every account signed in at the referral signs out before a pass reads it
    PRESENT, so the process forfeits the referral's clear until it restarts. A newcomer that reads
    ABSENT, and then PRESENT, resolves nothing: neither says anything about the accounts that left.

    RED when: a referral clear needs only that no marked account is still signed in, or that one
    account has read PRESENT since."""
    store = await MessageStore.open(":memory:")
    try:
        ldap = _FakeLdap({n: _principal(n) for n in ("jdoe", "asmith", "bwong")})
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        for name in ("jdoe", "asmith"):
            await _signed_in_ad_user(service, store, name)

        ldap.referring = {"jdoe"}
        referral = await service.reconcile_directory_sessions()
        assert referral.referred and service.directory_reconcile_referral is not None
        ldap.referring.clear()
        for name in ("jdoe", "asmith"):
            row = await store.get_user_by_username(name)
            assert row is not None
            await store.revoke_user_sessions(row.id, audit=no_audit_row)  # both sign out
        await _signed_in_ad_user(service, store, "bwong")
        del ldap.present["bwong"]  # one strike, so still signed in

        absent = await service.reconcile_directory_sessions()
        assert absent.revocations == () and not absent.referral_clear
        assert service.directory_reconcile_referral is not None

        ldap.present["bwong"] = _principal("bwong")
        present = await service.reconcile_directory_sessions()
        assert present.readable == 1 and not present.referral_clear
        assert service.directory_reconcile_referral is not None
    finally:
        await store.close()


async def test_revoking_an_account_signed_in_at_a_referral_forfeits_the_clear_on_that_pass() -> (
    None
):
    """BACKLOG #3100 item 6, the revocation-loop forfeit. ``asmith`` is signed in at the referral
    and takes its first strike on that pass. The base is fixed, and the next pass reads ``jdoe`` PRESENT and
    revokes ``asmith`` on its second strike. ``asmith`` was never read PRESENT, so that pass is no
    evidence the referral cleared, although every account it leaves signed in reads clean.

    RED when: the revocation loop does not forfeit, so the pass that revokes ``asmith`` marks
    ``referral_clear`` itself, before the next pass's attrition check could forfeit it."""
    store = await MessageStore.open(":memory:")
    try:
        ldap = _FakeLdap({n: _principal(n) for n in ("jdoe", "asmith")})
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        tokens = {n: await _signed_in_ad_user(service, store, n) for n in ("jdoe", "asmith")}
        assert tokens["asmith"] is not None
        assert await service.identity_for_token(tokens["asmith"]) is not None

        ldap.referring = {"jdoe"}
        del ldap.present["asmith"]
        referral = await service.reconcile_directory_sessions()
        assert referral.referred and referral.revocations == ()  # asmith's first strike

        ldap.referring.clear()
        plan = await service.reconcile_directory_sessions()
        assert [r.username for r in plan.revocations] == ["asmith"]
        assert await service.identity_for_token(tokens["asmith"]) is None
        assert not plan.referral_clear
        assert service.directory_reconcile_referral is not None
    finally:
        await store.close()


async def test_a_referral_does_not_clear_while_an_account_signed_in_since_has_no_answer() -> None:
    """BACKLOG #3100 item 6, coverage on the referral clear. ``asmith`` signs in after the referral,
    so it was never marked, and its first probe cannot reach the directory. The pass reads ``jdoe``
    PRESENT, but it has no answer for ``asmith``, which the same base may refer. The control: once
    ``asmith`` answers, the referral clears.

    RED when: the referral clear does not need an answer on record for every signed-in account."""
    store = await MessageStore.open(":memory:")
    try:
        ldap = _FakeLdap({n: _principal(n) for n in ("jdoe", "asmith")})
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        await _signed_in_ad_user(service, store, "jdoe")

        ldap.referring = {"jdoe"}
        assert (await service.reconcile_directory_sessions()).referred
        await _signed_in_ad_user(service, store, "asmith")

        ldap.referring.clear()
        ldap.unreachable = {"asmith"}
        unread = await service.reconcile_directory_sessions()
        assert unread.aborted is None and unread.unavailable == 1
        assert not unread.referral_clear
        assert service.directory_reconcile_referral is not None

        ldap.unreachable.clear()
        read = await service.reconcile_directory_sessions()
        assert read.referral_clear and service.directory_reconcile_referral is None
    finally:
        await store.close()


async def test_a_referral_beside_an_outage_judges_what_answered_and_pages() -> None:
    """Referral, outage and answer in one pass. The answer is judged; the referral pages; the
    outage leaves its account's strike alone. With the answer removed, referral plus outage alone
    judges nothing. It is a referral, not an outage, so it still pages and writes no skipped
    row."""
    store = await MessageStore.open(":memory:")
    try:
        names = ("jdoe", "asmith", "bwong")
        ldap = _FakeLdap({n: _principal(n) for n in names})
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        tokens = {n: await _signed_in_ad_user(service, store, n) for n in names}

        ldap.referring = {"jdoe"}
        ldap.unreachable = {"bwong"}
        del ldap.present["asmith"]
        await service.reconcile_directory_sessions()
        plan = await service.reconcile_directory_sessions()
        assert plan.aborted is None and (len(plan.referred), plan.unavailable) == (1, 1)
        assert [r.username for r in plan.revocations] == ["asmith"]
        assert service.directory_reconcile_referral is not None

        # asmith is revoked, so it is no longer a candidate: the referral and the outage remain.
        both = await service.reconcile_directory_sessions()
        assert both.directory_referral and not both.directory_outage and both.revocations == ()
        # The failures are counted beside the referral, or the outage would read as a base fault.
        message = service.directory_reconcile_referral
        assert message is not None and "1 could not be read" in message
        audit = await store.list_audit()
        assert not any(a["action"] == "auth.ad_reconcile_skipped" for a in audit)
        # list_audit is newest first: the referral-and-outage pass, then the two judged passes.
        rows = _referred_rows(audit)
        assert [d["aborted"] for d in rows] == ["directory_referral", None, None]
        assert [d["unavailable"] for d in rows] == [1, 1, 1]
        for name in ("jdoe", "bwong"):
            assert await service.identity_for_token(tokens[name] or "") is not None
    finally:
        await store.close()


async def test_a_breaker_trip_beside_a_referral_keeps_both_conditions_apart() -> None:
    """A pass that trips the breaker and also sees a referral revokes nothing. Each condition keeps
    its own latched message and its own row, so neither hides the other."""
    store = await MessageStore.open(":memory:")
    try:
        names = [f"user{i:02d}" for i in range(12)]
        ldap = _FakeLdap({n: _principal(n) for n in names})
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        for name in names:
            await _signed_in_ad_user(service, store, name)

        ldap.referring = {"user00"}
        for name in names[1:]:
            del ldap.present[name]
        await service.reconcile_directory_sessions()  # strike 1
        plan = await service.reconcile_directory_sessions()
        assert plan.aborted == "mass_revoke_breaker" and len(plan.referred) == 1
        assert plan.revocations == ()
        assert not plan.referral_clear
        breaker = service.directory_reconcile_alert
        assert breaker is not None and breaker.startswith("mass-revoke circuit breaker TRIPPED")
        assert "LDAP referral" not in breaker
        referral = service.directory_reconcile_referral
        assert referral is not None and referral.startswith("LDAP referral")
        assert "ad_group_search_base" in referral[:200] and "The pass revoked nothing" in referral
        # BACKLOG #3100 item 2. Both texts count the same probes, referred ones included.
        assert "of the 12 signed-in" in breaker and "1 of 12 signed-in" in referral
        audit = await store.list_audit()
        assert any(a["action"] == "auth.ad_reconcile_aborted" for a in audit)
        # Newest first: the tripped pass, then the first pass, which only struck.
        assert [d["aborted"] for d in _referred_rows(audit)] == ["mass_revoke_breaker", None]
    finally:
        await store.close()


async def test_one_principal_that_raises_no_longer_ends_the_pass(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """BACKLOG #2241. A lookup that raises something other than LdapError used to escape the probe
    and end the WHOLE pass, so one such account stopped revocation for every account. It is read as
    a probe fault for that account alone (BACKLOG #3100), logged at WARNING by name, and the rest
    is reconciled.

    RED when: the KeyError escapes reconcile_directory_sessions."""
    store = await MessageStore.open(":memory:")
    try:
        ldap = _FakeLdap({"jdoe": _principal("jdoe"), "asmith": _principal("asmith")})
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        tokens = {u: await _signed_in_ad_user(service, store, u) for u in ("jdoe", "asmith")}

        ldap.broken["jdoe"] = KeyError("userAccountControl")  # a malformed entry, every pass
        del ldap.present["asmith"]  # genuinely gone from the directory
        with caplog.at_level(logging.WARNING, logger="messagefoundry.auth.service"):
            first = await service.reconcile_directory_sessions()
            second = await service.reconcile_directory_sessions()

        # A fault, not an outage (BACKLOG #3100): counted apart from the unreachable probes.
        assert first.aborted is None and first.unavailable == 0 and len(first.faulted) == 1
        assert [r.username for r in second.revocations] == ["asmith"]
        assert await service.identity_for_token(tokens["asmith"] or "") is None
        # Fail open for the account that raised: never struck, never revoked.
        assert await service.identity_for_token(tokens["jdoe"] or "") is not None
        warned = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
        assert sum("jdoe" in m and "KeyError" in m for m in warned) == 2  # every pass, by name
    finally:
        await store.close()


_NETWORK_ERRNOS = [
    name
    for name in ("ENETUNREACH", "EHOSTUNREACH", "ENETDOWN", "EHOSTDOWN", "ENETRESET")
    if hasattr(errno, name)
]


def _os_error(code: object) -> Callable[[], Exception]:
    # Built inside the test, so a raised instance does not outlive it holding the service.
    return lambda: OSError(code, "synthetic: directory probe")


class _Win32Error(OSError):
    """A Win32-raised OSError on every platform: errno EINVAL, the cause in ``winerror``."""

    def __init__(self, winerror: object) -> None:
        super().__init__(errno.EINVAL, "synthetic: directory probe")
        self.winerror = winerror


@pytest.mark.parametrize(
    ("make_exc", "outage"),
    [
        pytest.param(lambda: TimeoutError("synthetic: read timed out"), True, id="TimeoutError"),
        # Python gives these errnos no ConnectionError subclass, so a type test alone read an
        # unreachable network as a probe fault, which would page (BACKLOG #3100 follow-up).
        *[pytest.param(_os_error(getattr(errno, n)), True, id=n) for n in _NETWORK_ERRNOS],
        # Raised from Win32 rather than Winsock: errno is only EINVAL, winerror names the cause.
        *[
            pytest.param(lambda w=w: _Win32Error(w), True, id=f"winerror-{w}")
            for w in (1225, 1231, 1232, 1234, 1236)
        ],
        # The control: the set is narrow. A missing file is the engine failing, not the
        # directory, so it still reads as FAULT and still pages. So does an unhashable errno or
        # winerror, rather than the classifier raising and ending the pass.
        pytest.param(_os_error(errno.ENOENT), False, id="ENOENT"),
        pytest.param(_os_error([errno.ENETUNREACH]), False, id="unhashable-errno"),
        pytest.param(lambda: _Win32Error([1231]), False, id="unhashable-winerror"),
    ],
)
async def test_an_os_error_escaping_the_directory_layer_reads_by_its_cause(
    make_exc: Callable[[], Exception], outage: bool
) -> None:
    """BACKLOG #3100, the review's ask. A socket fault ldap.py did not wrap is the directory not
    being reached. Read as a probe fault, a network blip would page and open an alert that nothing
    resolves. Any other OSError is an engine fault.

    RED when: a network-class OSError maps to FAULT, or every OSError maps to UNAVAILABLE."""
    store = await MessageStore.open(":memory:")
    try:
        ldap = _FakeLdap({"jdoe": _principal("jdoe")})
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        await _signed_in_ad_user(service, store, "jdoe")

        ldap.broken["jdoe"] = make_exc()
        plan = await service.reconcile_directory_sessions()
        if outage:
            assert plan.directory_outage and plan.faulted == () and plan.unavailable == 1
            assert service.directory_reconcile_fault is None
        else:
            assert not plan.directory_outage
            assert len(plan.faulted) == 1 and plan.unavailable == 0
            assert service.directory_reconcile_fault is not None
    finally:
        await store.close()


def _faulted_rows(audit: list[Any]) -> list[dict[str, Any]]:
    return [json.loads(a["detail"]) for a in audit if a["action"] == "auth.ad_reconcile_faulted"]


async def test_when_every_probe_raises_the_operator_sees_a_probe_fault_not_an_outage(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """BACKLOG #3100 items 1 and 3. Every probe raising used to read as a directory outage: a
    skipped row and a WARNING, paging nobody, while the accounts kept their sessions to the cap.
    Now every such pass aborts as ``probe_fault``, which judges nothing, and an operator sees one
    ERROR per pass naming no account, a latched message naming the gap, and a faulted row, and no
    skipped row. A pass beside a single fault records it too. A clean pass releases the message.

    RED when: the pass reads as ``directory_unavailable``, or nothing pages it."""
    store = await MessageStore.open(":memory:")
    try:
        ldap = _FakeLdap({"jdoe": _principal("jdoe"), "asmith": _principal("asmith")})
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        tokens = [await _signed_in_ad_user(service, store, u) for u in ("jdoe", "asmith")]

        ldap.broken["jdoe"] = KeyError("userAccountControl")
        ldap.broken["asmith"] = ValueError("synthetic: malformed objectGUID")
        for _ in range(2):
            caplog.clear()
            with caplog.at_level(logging.WARNING, logger="messagefoundry.auth.service"):
                plan = await service.reconcile_directory_sessions()
            assert plan.aborted == "probe_fault" and plan.probe_fault
            assert not plan.directory_outage and plan.judged_nothing
            assert len(plan.faulted) == 2 and plan.unavailable == 0 and plan.revocations == ()
            assert not plan.breaker_clear and not plan.hold_clear and not plan.referral_clear
            errors = [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR]
            assert len(errors) == 1 and "directory probe fault" in errors[0]
            assert "jdoe" not in errors[0] and "asmith" not in errors[0]
            assert not any("unreachable" in r.getMessage() for r in caplog.records)

        for token in tokens:  # fail open: a fault never revokes
            assert token is not None and await service.identity_for_token(token) is not None
        alert = service.directory_reconcile_fault
        assert alert is not None and "revoked nothing" in alert
        assert "session_absolute_hours" in alert
        # The store keeps 200 characters of the alert's reason: the pointer must fit in them.
        assert "names the account" in alert[:200]
        assert "never revoked while its probe faults" in alert[:200]  # and so must the cost (P5)
        audit = await store.list_audit()
        expected = {
            "reason": "probe_fault",
            "faulted": 2,
            "unavailable": 0,
            "asked": 2,
            "aborted": "probe_fault",
        }
        assert _faulted_rows(audit) == [expected, expected]
        assert not any(a["action"] == "auth.ad_reconcile_skipped" for a in audit)
        assert not any(a["action"] == "auth.ad_reconcile_aborted" for a in audit)

        del ldap.broken["asmith"]  # one account still faults beside a healthy one
        plan = await service.reconcile_directory_sessions()
        assert plan.aborted is None and len(plan.faulted) == 1
        assert service.directory_reconcile_fault is not None
        assert "judged as usual" in service.directory_reconcile_fault

        del ldap.broken["jdoe"]  # the entry or the engine was fixed
        plan = await service.reconcile_directory_sessions()
        assert plan.aborted is None and plan.faulted == ()
        assert service.directory_reconcile_fault is None
    finally:
        await store.close()


async def test_role_demotion_in_the_directory_takes_effect_on_the_same_pass() -> None:
    """The free win: ``resolve_principal`` already returns the group set, so a demotion costs no
    extra bind. It rides the SAME breaker budget as an absence."""
    store = await MessageStore.open(":memory:")
    try:
        ldap = _FakeLdap({"jdoe": _principal("jdoe", "cn=mf-admins,dc=test,dc=invalid")})
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        await service.set_ad_group_map(
            [("cn=mf-admins,dc=test,dc=invalid", "administrator")], actor="admin"
        )
        token = await _signed_in_ad_user(service, store, "jdoe")
        assert token is not None
        identity = await service.identity_for_token(token)
        assert identity is not None and "administrator" in {r.value for r in identity.roles}

        # Removed from the admin group in AD; the session must not keep the elevated role.
        ldap.present["jdoe"] = _principal("jdoe")
        plan = await service.reconcile_directory_sessions()
        assert [(r.username, r.reason) for r in plan.revocations] == [("jdoe", "roles_changed")]
        assert await service.identity_for_token(token) is None

        user = await store.get_user_by_username("jdoe")
        assert user is not None
        assert await store.get_user_role_ids(user.id) == []  # the demotion is persisted
    finally:
        await store.close()


async def test_local_sessions_and_signed_out_users_are_never_probed() -> None:
    """Local accounts have no directory to coordinate with, and probing a directory user with no
    live session would be pure DC load for nothing."""
    store = await MessageStore.open(":memory:")
    try:
        ldap = _FakeLdap({"jdoe": _principal("jdoe"), "dormant": _principal("dormant")})
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        await create_local_user_chosen(
            service,
            username="alice",
            password=PW,
            display_name=None,
            email=None,
            roles=[],
            actor="test",
        )
        await store.create_user(
            user_id="dormant",
            username="dormant",
            auth_provider="ad",
            password_generated=False,
            audits=(),
        )
        await _signed_in_ad_user(service, store, "jdoe")

        await service.reconcile_directory_sessions()
        assert ldap.probes == ["jdoe"]  # not alice (local), not dormant (no live session)
    finally:
        await store.close()


async def test_a_map_edit_revokes_rows_the_clock_calls_expired() -> None:
    """BACKLOG #2283: an AD map edit revokes directory sessions so it applies at once. It used to
    revoke only an account that ``list_sessions`` found a row for, and that read filters on the
    wall clock, so after a forward step past the absolute lifetime it revoked nothing. Those rows
    would validate again on the OLD mapping once the clock was set right. Here the row is past its
    expiry by the clock and still unrevoked; the edit must revoke it."""
    import time

    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, _ad_settings(), ldap=_FakeLdap())  # type: ignore[arg-type]
        await service.initialize()
        now = time.time()
        await store.create_user(
            user_id="stepped",
            username="stepped",
            auth_provider="ad",
            password_generated=False,
            audits=(),
        )
        await store.create_session(
            token_hash="stepped-hash", user_id="stepped", expires_at=now - 60, now=now - 120
        )

        await service.set_ad_group_map([("cn=ops", Role.OPERATOR.value)], actor="test")

        row = await store.get_session("stepped-hash")
        assert row is not None and row.revoked_at is not None, (
            "a map edit left a row unrevoked because the clock said it had expired"
        )
    finally:
        await store.close()


async def test_a_user_whose_only_session_is_idle_is_still_probed() -> None:
    """BACKLOG #2283: an idle session can come back, after a backward clock step or a raised idle
    setting, so the reconciler keeps probing its account. Skipping it would let a disabled account
    escape the strikes until its session revived. A session inside the idle window is the control."""
    import time

    store = await MessageStore.open(":memory:")
    try:
        ldap = _FakeLdap({"idler": _principal("idler"), "active": _principal("active")})
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        idle = service.session_idle_seconds
        now = time.time()
        for username, last_used in (("idler", now - idle - 60), ("active", now - idle + 60)):
            await store.create_user(
                user_id=username,
                username=username,
                auth_provider="ad",
                password_generated=False,
                directory_object_id=_object_id_for(username),
                audits=(),
            )
            await store.create_session(
                token_hash=f"{username}-hash",
                user_id=username,
                expires_at=now + 3600,
                now=last_used,
            )

        await service.reconcile_directory_sessions()
        assert sorted(ldap.probes) == ["active", "idler"], (
            "an account holding only an idle session was skipped, though that session can revive"
        )
    finally:
        await store.close()


async def test_a_pass_never_exceeds_its_bind_budget() -> None:
    """Directory-load bound: a pass costs one bind per probed principal, so a large estate must
    degrade to a longer effective interval rather than a bind storm."""
    store = await MessageStore.open(":memory:")
    try:
        names = [f"user{i:02d}" for i in range(10)]
        ldap = _FakeLdap({n: _principal(n) for n in names})
        service = AuthService(
            store,
            _ad_settings(ad_session_recheck_max_users=3),
            ldap=ldap,  # type: ignore[arg-type]
        )
        await service.initialize()
        for name in names:
            await _signed_in_ad_user(service, store, name)

        plan = await service.reconcile_directory_sessions()
        assert plan.probed == 3 and len(ldap.probes) == 3
        # The next pass rotates onto users the first one did not reach.
        await service.reconcile_directory_sessions()
        assert len(set(ldap.probes)) == 6
    finally:
        await store.close()


async def test_disabled_by_default_does_nothing_at_all() -> None:
    store = await MessageStore.open(":memory:")
    try:
        ldap = _FakeLdap({"jdoe": _principal("jdoe")})
        service = AuthService(
            store,
            _ad_settings(ad_session_recheck_seconds=0),
            ldap=ldap,  # type: ignore[arg-type]
        )
        await service.initialize()
        token = await _signed_in_ad_user(service, store, "jdoe")
        ldap.present.clear()  # even a disabled account is left alone when the control is off

        assert service.directory_reconcile_enabled is False
        for _ in range(3):
            assert await service.reconcile_directory_sessions() == reconcile.ReconcilePlan()
        assert ldap.probes == []  # not one directory round trip: the reconciler never ran
        assert token is not None and await service.identity_for_token(token) is not None
    finally:
        await store.close()


async def test_reconcile_is_inert_without_a_directory() -> None:
    """A local-only deployment can never reach the reconciler, even if a knob were set."""
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings())
        await service.initialize()
        assert service.directory_reconcile_enabled is False
        assert await service.reconcile_directory_sessions() == reconcile.ReconcilePlan()
    finally:
        await store.close()


# --- BACKLOG #1532: a directory-side rename must not read as an offboarding ------------------------


async def test_a_directory_rename_keeps_the_account_its_sessions_and_its_single_row() -> None:
    """THE acceptance test for BACKLOG #1532, driven end to end over a real store.

    **The defect this pins, stated as a deploying site would have met it.** BACKLOG #1471 made a
    directory login resolve its row by the immutable ``objectGUID``, so a renamed person kept signing
    in. The reconciler went on probing ``resolve_principal(<the stored name>)``, which a renamed
    account no longer answers to, so every pass read ABSENT -- the same answer a deleted or disabled
    account gives. After ``ad_session_recheck_strikes`` passes the sessions were revoked and the holder
    was emailed a security notice; they signed back in, re-entered the candidate set, and were revoked
    again about five minutes later, with no administrative escape because nothing in the engine could
    write ``users.username``.

    Three assertions, because no two of them together are enough:

    1. the sessions survive an arbitrary number of passes (the revocation cycle is gone);
    2. exactly one directory row exists and its ``user_id`` never moved (uploads, the per-uploader
       quota and saved search presets stay pointed at the same person);
    3. the cached username follows the directory (what stops the probe going stale again).

    The loop runs past the strike threshold because a fix that merely DELAYED the revocation would
    pass a single-pass assertion. **But the loop count is not what makes this hold, and no finite
    count could be.** The mechanism is: ``plan_pass`` sets ``strikes[user_id] = 0`` for every PRESENT
    probe, so an account the directory keeps answering for can never accrue a strike at all. The loop
    is a check that the mechanism is wired, not the evidence that it works -- which is the difference
    between "I ran five passes and nothing happened" and "nothing can happen".

    Worth stating because the alternative reading invites raising the count when someone gets nervous,
    and a bigger number would look like more rigour while proving exactly as much.
    """
    store = await MessageStore.open(":memory:")
    try:
        ldap = _FakeLdap({"jdoe": _principal("jdoe")})
        settings = _ad_settings()
        service = AuthService(store, settings, ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        token = await _signed_in_ad_user(service, store, "jdoe")
        assert token is not None and await service.identity_for_token(token) is not None
        before = await store.get_user_by_username("jdoe")
        assert before is not None

        # THE RENAME. One account object: same objectGUID, new sAMAccountName. The directory stops
        # answering to the old name, which is exactly what re-keying the entry models.
        ldap.present = {
            "jdoe-married": _principal("jdoe-married", object_id=_object_id_for("jdoe"))
        }

        for _ in range(settings.ad_session_recheck_strikes + 3):
            plan = await service.reconcile_directory_sessions()
            assert plan.revocations == (), "a rename was read as an offboarding"
            assert plan.aborted is None

        assert await service.identity_for_token(token) is not None, "the session was revoked"

        ad_rows = [u for u in await store.list_users() if u.auth_provider == "ad"]
        assert len(ad_rows) == 1, "the rename minted a second row"
        assert ad_rows[0].id == before.id, "the account's user_id moved"
        assert ad_rows[0].username == "jdoe-married", (
            "the cached username did not follow the rename"
        )
        assert ad_rows[0].directory_object_id == _object_id_for("jdoe")
    finally:
        await store.close()


async def test_the_probe_is_keyed_on_the_immutable_id_when_the_row_carries_one() -> None:
    """The mechanism behind the test above, asserted directly rather than inferred from its effect.

    Without this, a fix that special-cased renames somewhere downstream would pass the acceptance test
    while leaving the probe keyed on a name -- so the next reader would not know which key the engine
    actually asks on.
    """
    store = await MessageStore.open(":memory:")
    try:
        ldap = _FakeLdap({"jdoe": _principal("jdoe")})
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        await _signed_in_ad_user(service, store, "jdoe")
        ldap.probe_keys.clear()

        await service.reconcile_directory_sessions()
        assert ldap.probe_keys == [("object_id", _object_id_for("jdoe"))]
    finally:
        await store.close()


async def test_a_row_with_no_immutable_id_is_never_probed_by_name() -> None:
    """BACKLOG #2434. A row with no ``objectGUID`` is read as UNKEYED without a lookup.

    No sign-in or step-up admits such a row since BACKLOG #2027, so these are rows made before that
    or planted in the store (the fixture plants them). A name probe would ask a question another
    account can answer: here each name now resolves to an entry whose groups map to Administrator.
    The pass must not ask, must not write that entry's roles onto the row, and must end the rows'
    sessions at the strike threshold. Two id-less rows at once is the case that would latch the
    ADR 0195 hold, and hold them forever, had they been read as UNDETERMINED; so the hold must stay
    off. ``alice`` is an id-bearing control, probed by her id and left alone.
    """
    admin_group = "CN=mf-admins,OU=Groups,DC=test,DC=invalid"
    idless = ("jdoe", "jroe")
    store = await MessageStore.open(":memory:")
    try:
        ldap = _FakeLdap(
            {
                **{n: replace(_principal(n), directory_object_id=None) for n in idless},
                "alice": _principal("alice"),
            }
        )
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        await service.set_ad_group_map([(admin_group, Role.ADMINISTRATOR.value)], actor="test")
        tokens = [await _signed_in_ad_user(service, store, n) for n in idless]
        assert await _signed_in_ad_user(service, store, "alice") is not None
        rows = [await store.get_user_by_username(n) for n in idless]
        assert all(r is not None and r.directory_object_id is None for r in rows)
        ids = sorted(r.id for r in rows if r is not None)
        roles_before = {i: await store.get_user_role_ids(i) for i in ids}
        for n in idless:
            # What a name probe would now read: another account's entry, in the Administrator group.
            ldap.present[n] = replace(
                _principal(n, admin_group, object_id=_object_id_for("mallory")),
                directory_object_id=None,
            )
        ldap.probe_keys.clear()

        plans = [await service.reconcile_directory_sessions() for _ in range(2)]

        assert [k for k in ldap.probe_keys if k[0] == "username"] == [], (
            "an id-less row was probed by name"
        )
        assert ldap.probe_keys == [("object_id", _object_id_for("alice"))] * 2
        assert {i: await store.get_user_role_ids(i) for i in ids} == roles_before, (
            "roles were written onto an id-less row"
        )
        assert plans[0].revocations == ()
        assert sorted((r.user_id, r.reason) for r in plans[1].revocations) == [
            (i, "directory_object_id_missing") for i in ids
        ]
        assert not any(plan.hold or plan.held or plan.latched for plan in plans)
        assert service.directory_reconcile_hold is None
        assert service._reconcile_hold_standing != "forfeit"
        for token in tokens:
            assert token is not None and await service.identity_for_token(token) is None
    finally:
        await store.close()


async def test_a_referral_does_not_mark_an_id_less_row_it_can_never_confirm() -> None:
    """BACKLOG #2434. A referral marks every candidate until a pass reads it PRESENT. An id-less
    row is never probed, so it could never be confirmed, and its UNKEYED revocation would forfeit
    the referral's clear. It is left unmarked; the id-bearing accounts are marked as before."""
    store = await MessageStore.open(":memory:")
    try:
        ldap = _FakeLdap(
            {
                "alice": _principal("alice"),
                "bob": _principal("bob"),
                "jdoe": replace(_principal("jdoe"), directory_object_id=None),
            }
        )
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        for name in ("alice", "bob", "jdoe"):
            assert await _signed_in_ad_user(service, store, name) is not None
        ids = {n: (await store.get_user_by_username(n)).id for n in ("alice", "bob", "jdoe")}  # type: ignore[union-attr]
        ldap.referring.add("alice")

        plan = await service.reconcile_directory_sessions()

        assert plan.referred == (ids["alice"],)
        assert service._reconcile_referred == {ids["alice"], ids["bob"]}
    finally:
        await store.close()


async def test_a_referral_is_counted_over_the_probes_asked() -> None:
    """BACKLOG #3170 item 1. An id-less row is never sent to the directory, so no referral could
    answer it. The referral's row, its latched message and its alert count the probes asked, and
    the row names the field ``asked``, as the outage's row does (#2434).

    RED before #3170: all three counted ``probed``, which takes in the id-less row."""
    from messagefoundry.api.app import _alert_reconcile_plan
    from messagefoundry.pipeline.alerts import LoggingAlertSink

    store = await MessageStore.open(":memory:")
    try:
        ldap = _FakeLdap(
            {
                "alice": _principal("alice"),
                "bob": _principal("bob"),
                "jdoe": replace(_principal("jdoe"), directory_object_id=None),
            }
        )
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        for name in ("alice", "bob", "jdoe"):
            assert await _signed_in_ad_user(service, store, name) is not None
        ldap.referring.add("alice")

        plan = await service.reconcile_directory_sessions()

        assert (plan.probed, plan.asked, len(plan.referred)) == (3, 2, 1)
        [row] = _referred_rows(await store.list_audit())
        assert row["asked"] == 2 and "probed" not in row
        message = service.directory_reconcile_referral
        assert message is not None and "1 of 2 signed-in" in message

        counts: list[tuple[str, int]] = []

        class _Sink(LoggingAlertSink):
            def ad_reconcile_aborted(
                self, name: str, *, reason: str, probed: int, detail: str
            ) -> None:
                counts.append((reason, probed))

        _alert_reconcile_plan(plan, service, _Sink())
        assert counts == [("directory_referral", 2)]
        # The breaker's page keeps its judged denominator, which counts the id-less row.
        counts.clear()
        tripped = replace(plan, aborted="mass_revoke_breaker")
        _alert_reconcile_plan(tripped, service, _Sink())
        assert counts == [("mass_revoke_breaker", 3), ("directory_referral", 2)]
    finally:
        await store.close()


def _no_such_base() -> LdapUnansweredError:
    """What ``_search`` raises when the user search base was deleted: engine text, a code and its
    name, never the directory's diagnostic message."""
    return LdapUnansweredError(
        "AD ended the user search with result code 32 (noSuchObject), which is not an answer",
        code=32,
        code_name="noSuchObject",
    )


#: The two unjudged outcomes that count over the probes asked besides the referral: what makes
#: ``alice``'s probe one, its audit action, the row field holding its count, the plan field, the
#: latched message's property and the alert's reason.
_COUNTED_OVER_ASKED = [
    pytest.param(
        lambda: KeyError("userAccountControl"),
        "auth.ad_reconcile_faulted",
        "faulted",
        "directory_reconcile_fault",
        reconcile.PROBE_FAULT_ABORT,
        id="probe-fault",
    ),
    pytest.param(
        _no_such_base,
        "auth.ad_reconcile_misconfigured",
        "misconfigured",
        "directory_reconcile_misconfigured",
        reconcile.MISCONFIGURED_ABORT,
        id="configuration-refusal",
    ),
]


@pytest.mark.parametrize(("raised", "action", "field", "latch", "reason"), _COUNTED_OVER_ASKED)
async def test_a_fault_or_refusal_is_counted_over_the_probes_asked(
    raised: Any, action: str, field: str, latch: str, reason: str
) -> None:
    """The twin of the referral's test above (BACKLOG #3170, Manager ruling: one event, one count).
    The fault's row, message and alert count the probes asked, so the id-less row is left out, and
    the row names the field ``asked``. The configuration refusal (BACKLOG #3010) does the same.

    RED before D3b: the fault's row carried ``probed`` and its alert counted the id-less row."""
    from messagefoundry.api.app import _alert_reconcile_plan
    from messagefoundry.pipeline.alerts import LoggingAlertSink

    store = await MessageStore.open(":memory:")
    try:
        ldap = _FakeLdap(
            {
                "alice": _principal("alice"),
                "bob": _principal("bob"),
                "jdoe": replace(_principal("jdoe"), directory_object_id=None),
            }
        )
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        for name in ("alice", "bob", "jdoe"):
            assert await _signed_in_ad_user(service, store, name) is not None
        ldap.broken["alice"] = raised()

        plan = await service.reconcile_directory_sessions()

        assert (plan.probed, plan.asked, len(getattr(plan, field))) == (3, 2, 1)
        [row] = [json.loads(a["detail"]) for a in await store.list_audit() if a["action"] == action]
        assert row["asked"] == 2 and "probed" not in row
        message = getattr(service, latch)
        assert message is not None and "1 of 2 signed-in" in message

        counts: list[tuple[str, int]] = []

        class _Sink(LoggingAlertSink):
            def ad_reconcile_aborted(
                self, name: str, *, reason: str, probed: int, detail: str
            ) -> None:
                counts.append((reason, probed))

        _alert_reconcile_plan(plan, service, _Sink())
        assert counts == [(reason, 2)]
        # The breaker's page keeps its judged denominator, which counts the id-less row.
        counts.clear()
        _alert_reconcile_plan(replace(plan, aborted="mass_revoke_breaker"), service, _Sink())
        assert counts == [("mass_revoke_breaker", 3), (reason, 2)]
    finally:
        await store.close()


@pytest.mark.parametrize(("raised", "action", "field", "latch", "reason"), _COUNTED_OVER_ASKED)
async def test_a_pass_of_faults_or_refusals_only_strikes_an_id_less_row_and_never_revokes_it(
    raised: Any, action: str, field: str, latch: str, reason: str
) -> None:
    """BACKLOG #3170 item 3 at the service, for a pass that judged nothing the directory answered.
    The id-less row is struck on every such pass, past the strike threshold, and its session is
    never revoked: only a pass that is not aborted can revoke it. Then one such pass ends, and the
    row is revoked on the next clean pass, which proves the strikes were counted."""
    store = await MessageStore.open(":memory:")
    try:
        ldap = _FakeLdap(
            {
                "alice": _principal("alice"),
                "jdoe": replace(_principal("jdoe"), directory_object_id=None),
            }
        )
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        token = await _signed_in_ad_user(service, store, "jdoe")
        assert token is not None and await _signed_in_ad_user(service, store, "alice") is not None
        jdoe = await store.get_user_by_username("jdoe")
        assert jdoe is not None
        ldap.broken["alice"] = raised()

        for strike in (1, 2, 3):  # the threshold is 2
            plan = await service.reconcile_directory_sessions()
            assert plan.aborted == reason and plan.judged_nothing
            assert plan.revocations == () and plan.strikes == {jdoe.id: strike}
            assert await service.identity_for_token(token) is not None, "an aborted pass revoked"
        audit = await store.list_audit()
        assert not any(a["action"] == "auth.ad_session_revoked" for a in audit)

        del ldap.broken["alice"]  # THE CONTROL: the first pass that is not aborted revokes it
        plan = await service.reconcile_directory_sessions()
        assert [(r.user_id, r.reason) for r in plan.revocations] == [
            (jdoe.id, "directory_object_id_missing")
        ]
    finally:
        await store.close()


async def test_a_deleted_search_base_aborts_alerts_and_never_revokes(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """BACKLOG #3010 limb 5. A deleted or moved user search base answers noSuchObject for every
    account on every pass. Before #3010 it read "not found", struck everyone and tripped the
    breaker; with #3010 alone it read as an outage, which pages nobody. Now each pass aborts as
    ``directory_misconfigured``: one ERROR naming the code and no account, a latched message
    naming the settings, a misconfigured row, and no skipped or aborted row. One refusal beside a
    healthy account is recorded the same way; a pass with none releases the message.

    RED before D3b: the pass is ``directory_unavailable`` and nothing latches."""
    store = await MessageStore.open(":memory:")
    try:
        ldap = _FakeLdap({"jdoe": _principal("jdoe"), "asmith": _principal("asmith")})
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        tokens = [await _signed_in_ad_user(service, store, u) for u in ("jdoe", "asmith")]
        for name in ("jdoe", "asmith"):
            ldap.broken[name] = _no_such_base()

        for _ in range(3):  # past the strike threshold
            caplog.clear()
            with caplog.at_level(logging.WARNING, logger="messagefoundry.auth.service"):
                plan = await service.reconcile_directory_sessions()
            assert plan.aborted == reconcile.MISCONFIGURED_ABORT and plan.directory_misconfigured
            assert not plan.directory_outage and plan.judged_nothing
            assert len(plan.misconfigured) == 2 and plan.revocations == ()
            assert not plan.breaker_clear and not plan.hold_clear and not plan.referral_clear
            errors = [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR]
            assert len(errors) == 1 and "noSuchObject" in errors[0]
            assert "jdoe" not in errors[0] and "asmith" not in errors[0]
        for token in tokens:
            assert token is not None and await service.identity_for_token(token) is not None
        message = service.directory_reconcile_misconfigured
        assert message is not None and "revoked nothing" in message
        assert "ad_user_search_base" in message[:200]
        assert "never revoked while the refusal lasts" in message[:200]  # BACKLOG #3100 P5
        audit = await store.list_audit()
        rows = [
            json.loads(a["detail"])
            for a in audit
            if a["action"] == "auth.ad_reconcile_misconfigured"
        ]
        expected = {
            "reason": "directory_misconfigured",
            "misconfigured": 2,
            "unavailable": 0,
            "asked": 2,
            "aborted": "directory_misconfigured",
        }
        assert rows == [expected] * 3
        assert not any(
            a["action"] in ("auth.ad_reconcile_skipped", "auth.ad_reconcile_aborted") for a in audit
        )

        del ldap.broken["asmith"]  # one refusal beside a healthy account
        plan = await service.reconcile_directory_sessions()
        assert plan.aborted is None and plan.misconfigured != ()
        assert service.directory_reconcile_misconfigured is not None
        assert "judged as usual" in service.directory_reconcile_misconfigured

        del ldap.broken["jdoe"]  # the base is restored
        plan = await service.reconcile_directory_sessions()
        assert plan.aborted is None and plan.misconfigured == ()
        assert service.directory_reconcile_misconfigured is None
    finally:
        await store.close()


# --- an unanswered account blocks the clears across passes (BACKLOG #3844) -------------------------

_UnansweredKind = Literal["referred", "faulted", "misconfigured"]
_UNANSWERED_KINDS: tuple[_UnansweredKind, ...] = get_args(_UnansweredKind)


def test_the_unanswered_outcomes_are_the_unjudged_ones_less_unavailable() -> None:
    """BACKLOG #3844. ``service._UNANSWERED_OUTCOMES`` is written out by hand beside
    ``reconcile._UNJUDGED``. An unjudged outcome added there and not here would not be carried.

    RED when: the two sets drift apart."""
    expected = reconcile._UNJUDGED - {reconcile.ProbeOutcome.UNAVAILABLE}
    assert expected == _UNANSWERED_OUTCOMES


def _leave_unanswered(ldap: _FakeLdap, name: str, kind: _UnansweredKind) -> None:
    """Make every probe of ``name`` go unanswered, as a referral, a fault or a refusal."""
    if kind == "referred":
        ldap.referring.add(name)
    elif kind == "faulted":
        ldap.broken[name] = KeyError("userAccountControl")  # a malformed entry
    else:
        ldap.broken[name] = _no_such_base()


async def _sampled_pass(
    service: AuthService, ids: dict[str, str], sample: set[str]
) -> reconcile.ReconcilePlan:
    """One pass whose probe sample is exactly ``sample``, on a budget of ``len(sample)``: those
    accounts read as never probed, so they sort first, and every other one as probed last."""
    assert len(sample) == service._settings.ad_session_recheck_max_users, "the sample is the budget"
    later = time.monotonic() + 1e6
    for name, user_id in ids.items():
        if name in sample:
            service._reconcile_last_probed.pop(user_id, None)
        else:
            service._reconcile_last_probed[user_id] = later
    return await service.reconcile_directory_sessions()


async def _watched_estate(
    store: MessageStore, names: tuple[str, ...]
) -> tuple[AuthService, _FakeLdap, dict[str, str]]:
    """Every account in ``names`` signed in and read PRESENT once, two per pass, on a process whose
    own passes held, tripped and saw a referral before, with nothing left unconfirmed or referred.
    Set directly, as ``_marked`` in ``tests/test_ad_user_account_control.py`` does, so the clear
    predicate is the only thing left to decide. The pass that completes the record is the
    control: it marks both clears."""
    ldap = _FakeLdap({n: _principal(n) for n in names})
    service = AuthService(store, _ad_settings(ad_session_recheck_max_users=2), ldap=ldap)  # type: ignore[arg-type]
    await service.initialize()
    for name in names:
        assert await _signed_in_ad_user(service, store, name) is not None
    ids = {n: (await store.get_user_by_username(n)).id for n in names}  # type: ignore[union-attr]
    service._reconcile_hold_standing = "held"
    service._reconcile_breaker_standing = "tripped"
    service._reconcile_referral_standing = "referred"
    first = await _sampled_pass(service, ids, {names[0], names[1]})
    assert (first.breaker_clear, first.hold_clear) == (False, False)  # one account unread yet
    control = await _sampled_pass(service, ids, {names[0], names[2]})
    assert (control.breaker_clear, control.hold_clear) == (True, True), "the control did not clear"
    return service, ldap, ids


@pytest.mark.parametrize("kind", _UNANSWERED_KINDS)
async def test_an_unanswered_account_a_later_sample_misses_still_blocks_both_clears(
    kind: _UnansweredKind,
) -> None:
    """BACKLOG #3844, the two-pass case. ``cdoe`` reads PRESENT, then its probe is referred,
    faults or is refused for its configuration, beside a clean ``alice``: that pass marks no clear.
    The next sample misses ``cdoe``, whose older PRESENT is still on record. It must mark neither
    the breaker's clear nor the hold's: that answer predates the probe that went unanswered. The
    positive control: once a pass reads ``cdoe`` PRESENT again, both clear.

    The referral's own clear does not read the carried set (``_mark_reconcile_clears`` says why):
    after a fault or a refusal the missed pass marks it, and after a referral ``cdoe`` is still
    marked on the referral's own record, so it does not.

    RED when: only THIS pass's referred, faulted or refused accounts stop a clear, so the second
    pass reads the older answer as current and marks both, or a fault or a refusal holds the
    referral's clear."""
    store = await MessageStore.open(":memory:")
    try:
        service, ldap, ids = await _watched_estate(store, ("alice", "bwong", "cdoe"))

        _leave_unanswered(ldap, "cdoe", kind)
        unanswered = await _sampled_pass(service, ids, {"alice", "cdoe"})
        assert unanswered.aborted is None
        assert getattr(unanswered, kind) == (ids["cdoe"],)
        assert (unanswered.breaker_clear, unanswered.hold_clear) == (False, False)

        missed = await _sampled_pass(service, ids, {"alice", "bwong"})
        assert missed.aborted is None and getattr(missed, kind) == ()
        assert service._reconcile_outcomes[ids["cdoe"]] is reconcile.ProbeOutcome.PRESENT
        assert (missed.breaker_clear, missed.hold_clear) == (False, False), (
            f"a sample that missed the {kind} account read its older answer as current"
        )
        assert missed.referral_clear is (kind != "referred")

        ldap.referring.clear()
        ldap.broken.clear()  # the cause is gone
        answered = await _sampled_pass(service, ids, {"alice", "cdoe"})
        assert (answered.breaker_clear, answered.hold_clear) == (True, True)
        assert answered.referral_clear
        assert service._reconcile_unanswered == set()
    finally:
        await store.close()


@pytest.mark.parametrize("kind", _UNANSWERED_KINDS)
async def test_an_unanswered_account_is_marked_by_a_pass_that_raises_after_its_probes(
    kind: _UnansweredKind,
) -> None:
    """BACKLOG #3844. A pass stamps each probed account to the back of the rotation as it probes.
    One that raises after its probes, on a store read for instance, must still have marked
    ``cdoe`` unanswered, or a next sample that misses ``cdoe``, as the stamp makes likely, reads
    its older answer as current. The helper picks that sample by hand; the mark is the subject.

    RED when: the mark is written only once the pass has planned, after the stamp."""
    store = await MessageStore.open(":memory:")
    try:
        service, ldap, ids = await _watched_estate(store, ("alice", "bwong", "cdoe"))
        _leave_unanswered(ldap, "cdoe", kind)

        async def _refused(name: str) -> Any:
            raise RuntimeError("synthetic: store read refused")

        healthy = service._ad_map
        service._ad_map = _refused  # type: ignore[method-assign]
        try:
            with pytest.raises(RuntimeError, match="store read refused"):
                await _sampled_pass(service, ids, {"alice", "cdoe"})
        finally:
            service._ad_map = healthy  # type: ignore[method-assign]
        assert service._reconcile_unanswered == {ids["cdoe"]}

        missed = await _sampled_pass(service, ids, {"alice", "bwong"})
        assert (missed.breaker_clear, missed.hold_clear) == (False, False)
    finally:
        await store.close()


@pytest.mark.parametrize("kind", _UNANSWERED_KINDS)
async def test_any_later_answer_ends_an_unanswered_account_and_an_unreachable_probe_does_not(
    kind: _UnansweredKind,
) -> None:
    """BACKLOG #3844. What ends an account's part is a later answer on record, any answer, because
    the test asks only whether the record postdates the probe that went unanswered; the other
    tests then judge it. So an ABSENT read ends it, and its strike, not the set, then keeps the
    breaker's clear. A probe that could not reach the directory recorded nothing, so it does not.

    RED when: only PRESENT ends a part, or an unavailable probe ends one."""
    store = await MessageStore.open(":memory:")
    try:
        service, ldap, ids = await _watched_estate(store, ("alice", "bwong", "cdoe"))
        _leave_unanswered(ldap, "cdoe", kind)
        await _sampled_pass(service, ids, {"alice", "cdoe"})

        ldap.referring.clear()
        ldap.broken.clear()
        ldap.unreachable.add("cdoe")
        unreachable = await _sampled_pass(service, ids, {"alice", "cdoe"})
        assert unreachable.unavailable == 1
        assert service._reconcile_unanswered == {ids["cdoe"]}
        assert (unreachable.breaker_clear, unreachable.hold_clear) == (False, False)

        ldap.unreachable.clear()
        del ldap.present["cdoe"]  # answered, as gone from the directory
        absent = await _sampled_pass(service, ids, {"alice", "cdoe"})
        assert absent.outcomes[ids["cdoe"]] is reconcile.ProbeOutcome.ABSENT
        assert service._reconcile_unanswered == set()
        # The hold reads a fresh answer that is not undetermined; the breaker reads a strike.
        assert (absent.breaker_clear, absent.hold_clear) == (False, True)
    finally:
        await store.close()


@pytest.mark.parametrize("kind", _UNANSWERED_KINDS)
async def test_an_unanswered_account_that_signs_out_takes_its_part_with_it(
    kind: _UnansweredKind,
) -> None:
    """BACKLOG #3844. The carried set holds accounts still signed in. Once ``cdoe`` signs out
    unanswered, a clear rests only on the accounts that remain, each with a fresh answer on
    record, and this rule forfeits nothing: an unjudged probe left the outcome record and the
    trip's marks as they were, and those are what forfeit on leaving
    (``_forfeit_clears_on_attrition``). The referral's own record still does: a referred account
    that leaves before it reads PRESENT forfeits the referral's clear.

    RED when: an unanswered account's leaving forfeits a clear or blocks one, or the set keeps an
    account that holds no session, so it grows without bound under churn."""
    store = await MessageStore.open(":memory:")
    try:
        service, ldap, ids = await _watched_estate(store, ("alice", "bwong", "cdoe"))
        _leave_unanswered(ldap, "cdoe", kind)
        await _sampled_pass(service, ids, {"alice", "cdoe"})
        assert service._reconcile_unanswered == {ids["cdoe"]}

        await store.revoke_user_sessions(
            ids["cdoe"], audit=no_audit_row
        )  # signs out, still unanswered
        del ids["cdoe"]
        after = await _sampled_pass(service, ids, {"alice", "bwong"})
        assert service._reconcile_unanswered == set()
        assert (after.breaker_clear, after.hold_clear) == (True, True)
        assert service._reconcile_breaker_standing == "tripped"
        assert service._reconcile_hold_standing == "settled"
        forfeited = service._reconcile_referral_standing == "forfeit"
        assert forfeited is (kind == "referred")
    finally:
        await store.close()


async def test_a_breaker_trip_does_not_mark_an_id_less_row_or_forfeit_its_clear() -> None:
    """BACKLOG #2434, the breaker's half of the referral test above. A trip marks every candidate
    unconfirmed until a pass reads it PRESENT, and revoking a marked account forfeits the clear. An
    id-less row is never probed, so marked, its UNKEYED revocation on the first clean pass would
    forfeit the clear every time. It is left unmarked, and that pass is evidence the trip cleared.
    """
    names = [f"user{i:02d}" for i in range(12)]
    store = await MessageStore.open(":memory:")
    try:
        ldap = _FakeLdap(
            {
                **{n: _principal(n) for n in names},
                "jdoe": replace(_principal("jdoe"), directory_object_id=None),
            }
        )
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        for name in [*names, "jdoe"]:
            assert await _signed_in_ad_user(service, store, name) is not None
        ids = {n: (await store.get_user_by_username(n)).id for n in [*names, "jdoe"]}  # type: ignore[union-attr]
        present = {n: ldap.present.pop(n) for n in names}  # a wrong search base: nobody is found

        assert (await service.reconcile_directory_sessions()).aborted is None  # strike 1
        tripped = await service.reconcile_directory_sessions()  # strike 2: 13 revocations
        assert tripped.aborted == "mass_revoke_breaker"
        assert service._reconcile_unconfirmed == {ids[n] for n in names}, (
            "the id-less row was marked by the trip"
        )

        ldap.present.update(present)  # the operator fixes the search base
        clean = await service.reconcile_directory_sessions()

        assert [(r.user_id, r.reason) for r in clean.revocations] == [
            (ids["jdoe"], "directory_object_id_missing")
        ]
        assert service._reconcile_breaker_standing == "tripped", "the clear was forfeited"
        assert clean.breaker_clear
    finally:
        await store.close()


async def test_a_forfeited_breaker_logs_a_trip_of_id_less_rows_once_not_per_pass(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """BACKLOG #3083 beside #2434. A trip leaves an id-less row unmarked, so a trip of id-less rows
    alone marks nothing. It is still one trip: a process that has given up resolving the breaker
    says once that it will not resolve it, not on every pass the trip stands.

    RED when: whether a trip is open is read off the marks, which an id-less trip never sets."""
    names = [f"user{i:02d}" for i in range(12)]
    legacy = [f"legacy{i:02d}" for i in range(12)]
    store = await MessageStore.open(":memory:")
    try:
        ldap = _FakeLdap(
            {
                **{n: _principal(n) for n in names},
                **{n: replace(_principal(n), directory_object_id=None) for n in legacy},
            }
        )
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        for name in names:
            assert await _signed_in_ad_user(service, store, name) is not None
        for name in names:
            del ldap.present[name]  # a wrong search base: nobody is found
        assert (await service.reconcile_directory_sessions()).aborted is None  # strike 1
        assert (await service.reconcile_directory_sessions()).aborted == "mass_revoke_breaker"
        for name in names:
            user = await store.get_user_by_username(name)
            assert user is not None
            await store.revoke_user_sessions(user.id, audit=no_audit_row)
        assert (await service.reconcile_directory_sessions()).probed == 0
        assert service._reconcile_breaker_standing == "forfeit"

        for name in legacy:
            assert await _signed_in_ad_user(service, store, name) is not None
        with caplog.at_level(logging.WARNING, logger="messagefoundry.auth.service"):
            assert (await service.reconcile_directory_sessions()).aborted is None  # strike 1
            for _ in range(3):  # the new trip, then later passes of the same trip
                plan = await service.reconcile_directory_sessions()
                assert plan.aborted == "mass_revoke_breaker"
                assert service._reconcile_unconfirmed == set()  # nothing was marked
        said = [
            r
            for r in caplog.records
            if r.levelno == logging.WARNING and "the breaker tripped after" in r.getMessage()
        ]
        assert len(said) == 1
    finally:
        await store.close()


async def test_an_outage_beside_an_id_less_row_counts_only_the_probes_asked(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """BACKLOG #2434. An id-less row is never asked, so it is no part of an outage: the pass is
    still named one, and its warning and its ``auth.ad_reconcile_skipped`` row count the two
    probes that failed, not the three rows the pass judged."""
    store = await MessageStore.open(":memory:")
    try:
        ldap = _FakeLdap(
            {
                "alice": _principal("alice"),
                "bob": _principal("bob"),
                "jdoe": replace(_principal("jdoe"), directory_object_id=None),
            }
        )
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        for name in ("alice", "bob", "jdoe"):
            assert await _signed_in_ad_user(service, store, name) is not None
        ldap.unreachable = {"alice", "bob"}  # the DC goes away

        with caplog.at_level(logging.WARNING, logger="messagefoundry.auth.service"):
            plan = await service.reconcile_directory_sessions()

        assert plan.aborted == "directory_unavailable"
        skipped = [
            json.loads(a["detail"])
            for a in await store.list_audit()
            if a["action"] == "auth.ad_reconcile_skipped"
        ]
        assert skipped == [{"reason": "directory_unavailable", "asked": 2, "passes": 1}]
        warned = [r.getMessage() for r in caplog.records if "probes failed" in r.getMessage()]
        assert len(warned) == 1 and "ALL 2 probes failed" in warned[0]
        assert (plan.probed, plan.asked, plan.unavailable) == (3, 2, 2)
    finally:
        await store.close()


def _outage_events(sink: _InverseSink) -> list[tuple[str, str, dict[str, Any]]]:
    return [e for e in sink.events if e[1] == _OUTAGE_ALERT_SOURCE]


async def _outage_service(store: MessageStore, **over: object) -> tuple[AuthService, _FakeLdap]:
    ldap = _FakeLdap({"alice": _principal("alice"), "bob": _principal("bob")})
    service = AuthService(store, _ad_settings(**over), ldap=ldap)  # type: ignore[arg-type]
    await service.initialize()
    for name in ("alice", "bob"):
        assert await _signed_in_ad_user(service, store, name) is not None
    return service, ldap


async def _pass(service: AuthService, sink: AlertSink) -> reconcile.ReconcilePlan:
    plan = await service.reconcile_directory_sessions()
    _alert_reconcile_plan(plan, service, sink)
    return plan


@pytest.mark.parametrize("threshold", [2, 3, 5])
async def test_a_lasting_outage_pages_once_and_the_next_reach_resolves_it(threshold: int) -> None:
    """BACKLOG #3709. ``threshold`` unreachable passes page exactly once; one more unreachable pass
    pages nothing more; the first pass that reaches the directory resolves the instance.

    RED when: an outage never pages, pages on every pass, or nothing resolves it."""
    store = await MessageStore.open(":memory:")
    try:
        service, ldap = await _outage_service(store, ad_reconcile_outage_passes=threshold)
        sink = _InverseSink()
        ldap.unreachable = {"alice", "bob"}
        for n in range(1, threshold):
            plan = await _pass(service, sink)
            assert plan.directory_outage and plan.outage_passes == n
        assert _outage_events(sink) == []  # the N-1 control: no page yet
        plan = await _pass(service, sink)
        assert plan.outage_page and plan.outage_passes == threshold
        paged = _outage_events(sink)
        assert len(paged) == 1
        kind, _source, payload = paged[0]
        assert kind == "ad_reconcile_aborted"
        assert payload["reason"] == "directory_unavailable" and payload["probed"] == 2
        assert f"succeeded in {threshold} reconcile passes" in payload["detail"]
        assert len(payload["detail"]) <= 200  # the store keeps 200 characters of a reason

        await _pass(service, sink)  # one more unreachable pass after firing
        assert len(_outage_events(sink)) == 1

        ldap.unreachable = set()  # the directory comes back
        plan = await _pass(service, sink)
        assert plan.outage_clear and plan.outage_passes == 0
        assert _outage_events(sink)[1:] == [
            ("ad_reconcile_breaker_cleared", _OUTAGE_ALERT_SOURCE, {})
        ]
        skipped = [
            json.loads(a["detail"])["passes"]
            for a in await store.list_audit()
            if a["action"] == "auth.ad_reconcile_skipped"
        ]
        assert sorted(skipped) == list(range(1, threshold + 2))  # newest first, so sorted
    finally:
        await store.close()


async def test_an_outage_run_one_short_pages_nothing_and_a_reach_restarts_the_count() -> None:
    """BACKLOG #3709. N-1 unreachable passes page nothing, and a reach between two short runs
    restarts the count, so two short runs never add up to a page. Nothing paged, so nothing
    resolves either.

    RED when: the count survives a pass that reached the directory, or a reach with nothing paged
    raises the inverse."""
    store = await MessageStore.open(":memory:")
    try:
        service, ldap = await _outage_service(store)  # the default, 3
        sink = _InverseSink()
        for _run in range(2):
            ldap.unreachable = {"alice", "bob"}
            for _ in range(2):
                assert (await _pass(service, sink)).directory_outage
            ldap.unreachable = set()
            plan = await _pass(service, sink)
            assert not plan.outage_clear and plan.outage_passes == 0
        assert _outage_events(sink) == []
    finally:
        await store.close()


async def test_a_pass_that_asks_nothing_leaves_the_outage_run_alone() -> None:
    """BACKLOG #3709. A pass with nobody signed in asks the directory nothing, so it neither ends
    nor extends a run: it learned nothing about the directory.

    RED when: a no-candidate pass resets the count, or counts as unreachable."""
    store = await MessageStore.open(":memory:")
    try:
        service, ldap = await _outage_service(store)
        sink = _InverseSink()
        ldap.unreachable = {"alice", "bob"}
        for _ in range(2):
            await _pass(service, sink)
        for name in ("alice", "bob"):  # everyone signs out
            row = await store.get_user_by_username(name)
            assert row is not None
            await store.revoke_user_sessions(row.id, audit=no_audit_row)
            assert await store.list_sessions(row.id) == []
        empty = await _pass(service, sink)
        assert empty.asked == 0 and not empty.outage_page and not empty.outage_clear
        assert _outage_events(sink) == []
        ldap.unreachable = set()  # to sign back in; the directory then goes away again
        assert await _signed_in_ad_user(service, store, "alice") is not None
        ldap.unreachable = {"alice", "bob"}
        third = await _pass(service, sink)  # the run's third, not a new run's first
        assert third.outage_page and third.outage_passes == 3
        assert len(_outage_events(sink)) == 1
    finally:
        await store.close()


def test_the_outage_page_threshold_is_at_least_two() -> None:
    """BACKLOG #3709. One pass is a blip, so a threshold of one would page on every blip."""
    assert _ad_settings().ad_reconcile_outage_passes == 3
    for refused in (1, 101):  # 101: a huge value would switch the page off in all but name
        with pytest.raises(ValidationError, match="ad_reconcile_outage_passes"):
            _ad_settings(ad_reconcile_outage_passes=refused)
    for kept in (2, 100):
        assert _ad_settings(ad_reconcile_outage_passes=kept).ad_reconcile_outage_passes == kept


async def test_a_pass_of_id_less_rows_only_leaves_the_outage_run_alone() -> None:
    """BACKLOG #3709. A pass whose only candidates are id-less rows asks the directory nothing, so
    it neither ends the run nor resolves a page.

    RED when: such a pass resets the count, or raises the inverse."""
    store = await MessageStore.open(":memory:")
    try:
        service, ldap = await _outage_service(store, ad_reconcile_outage_passes=2)
        sink = _InverseSink()
        ldap.unreachable = {"alice", "bob"}
        for _ in range(2):
            await _pass(service, sink)
        assert len(_outage_events(sink)) == 1
        for name in ("alice", "bob"):
            await _clear_directory_object_id(store, name)
        unasked = await _pass(service, sink)
        assert unasked.asked == 0 and unasked.outage_passes == 2 and not unasked.outage_clear
        assert len(_outage_events(sink)) == 1
    finally:
        await store.close()


async def test_a_fault_only_pass_leaves_the_run_and_a_referral_pass_resolves_it() -> None:
    """BACKLOG #3709. A pass whose every probe failed or faulted says nothing about whether the
    directory was reached, so it neither ends the run nor resolves the page. A pass of referrals
    only judged nothing, but the directory answered it, so it resolves the page.

    RED when: a fault-only pass reads as a reach, or a referral-only pass does not."""
    store = await MessageStore.open(":memory:")
    try:
        service, ldap = await _outage_service(store, ad_reconcile_outage_passes=2)
        sink = _InverseSink()
        ldap.unreachable = {"alice", "bob"}
        for _ in range(2):
            await _pass(service, sink)
        assert len(_outage_events(sink)) == 1
        ldap.unreachable = {"bob"}
        ldap.broken = {"alice": ValueError("synthetic: unreadable entry")}
        faulted = await _pass(service, sink)
        assert faulted.probe_fault and faulted.outage_passes == 2 and not faulted.outage_clear
        ldap.unreachable, ldap.broken = set(), {}
        ldap.referring = {"alice", "bob"}
        referred = await _pass(service, sink)
        assert referred.directory_referral and referred.outage_clear
        assert _outage_events(sink)[-1] == (
            "ad_reconcile_breaker_cleared",
            _OUTAGE_ALERT_SOURCE,
            {},
        )
    finally:
        await store.close()


async def test_a_threshold_pass_that_raises_pages_on_the_next_pass(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #3709. The page is latched only once its pass's rows are written, so a pass that
    raises first leaves the next outage pass to page, as a paging refusal's does.

    RED when: the latch is set before the pass can raise, so the run never pages."""
    store = await MessageStore.open(":memory:")
    try:
        service, ldap = await _outage_service(store, ad_reconcile_outage_passes=2)
        sink = _InverseSink()
        ldap.unreachable = {"alice", "bob"}
        await _pass(service, sink)
        real = service._record_paging_refusals

        async def boom(plan: reconcile.ReconcilePlan) -> None:
            raise RuntimeError("synthetic: store refused")

        monkeypatch.setattr(service, "_record_paging_refusals", boom)
        with pytest.raises(RuntimeError):
            await service.reconcile_directory_sessions()
        monkeypatch.setattr(service, "_record_paging_refusals", real)
        plan = await _pass(service, sink)
        assert plan.outage_page and plan.outage_passes == 3
        assert len(_outage_events(sink)) == 1
        await _pass(service, sink)
        assert len(_outage_events(sink)) == 1
    finally:
        await store.close()


# --- BACKLOG #3100 closing step 2: one account the directory keeps failing for pages ------------

_UNREACHED_PREFIX = "directory-reconciler-unreached:"


def _unreached_events(sink: _InverseSink) -> list[tuple[str, str, dict[str, Any]]]:
    return [e for e in sink.events if e[1].startswith(_UNREACHED_PREFIX)]


def _rollup_events(sink: _InverseSink) -> list[tuple[str, str, dict[str, Any]]]:
    """Each rollup's page, whatever accounts key its source (BACKLOG #3100 item 14)."""
    return [e for e in sink.events if e[1].startswith(f"{_UNREACHED_ROLLUP_SOURCE}:")]


async def _unreached_rows(store: MessageStore) -> list[tuple[str, int]]:
    """``(actor, probes)`` of each lasting unreachable account's audit row."""
    rows = [dict(r) for r in await store.list_audit(action="auth.ad_reconcile_unreached")]
    return [(str(r["actor"]), json.loads(str(r["detail"]))["probes"]) for r in rows]


@pytest.mark.parametrize("threshold", [2, 3])
async def test_an_account_the_directory_keeps_failing_for_pages_once_naming_it(
    threshold: int,
) -> None:
    """BACKLOG #3100 closing step 2. An ``LdapError`` on one account's probe, while the directory
    answers the other, reads UNAVAILABLE: no strike, no revocation. Without a bound the account's
    sessions would run to the absolute cap and nobody would be told. So
    ``ad_reconcile_outage_passes`` of its last ``2K - 1`` probes page once, naming the account in
    the source, with one audit row. The next failing pass pages nothing more; one answer does not
    re-arm the page (#3709 closing step 6), and a window of answers does. It is still fail-open
    throughout, and the whole-directory outage page never fires.

    RED when: the arm pages nobody, pages on every pass, or never re-arms."""
    store = await MessageStore.open(":memory:")
    try:
        service, ldap = await _outage_service(store, ad_reconcile_outage_passes=threshold)
        span = 2 * threshold - 1
        alice = await store.get_user_by_username("alice")
        assert alice is not None
        sink = _InverseSink()
        ldap.unreachable = {"alice"}
        for n in range(1, threshold):
            plan = await _pass(service, sink)
            assert not plan.directory_outage and plan.unavailable == 1 and plan.unreached == ()
            assert service._reconcile_unreached_windows == {alice.id: (True,) * n}
        assert _unreached_events(sink) == []  # the N-1 control
        plan = await _pass(service, sink)
        assert plan.unreached == ((alice.id, "alice", threshold),)
        [(kind, source, payload)] = _unreached_events(sink)
        assert (kind, source) == ("ad_reconcile_aborted", f"{_UNREACHED_PREFIX}alice")
        assert payload["reason"] == reconcile.UNREACHED_ACCOUNT and payload["probed"] == 2
        assert (
            f"{threshold} of up to its last {span} directory probes, faults aside, failed"
            in payload["detail"]
        )
        assert "sessions are not revoked" in payload["detail"][:200]
        assert len(payload["detail"]) <= 200 and "alice" not in payload["detail"]
        assert await _unreached_rows(store) == [("alice", threshold)]
        [row] = [dict(r) for r in await store.list_audit(action="auth.ad_reconcile_unreached")]
        assert json.loads(str(row["detail"]))["window_up_to"] == span

        assert (await _pass(service, sink)).unreached == ()  # latched: no second page
        assert len(_unreached_events(sink)) == 1 and len(await _unreached_rows(store)) == 1

        ldap.unreachable = set()  # the account answers once: the window still holds failures
        assert (await _pass(service, sink)).unreached == ()
        assert alice.id in service._reconcile_unreached_paged
        ldap.unreachable = {"alice"}
        assert (await _pass(service, sink)).unreached == (), "one answer re-armed the page"
        ldap.unreachable = set()
        for _ in range(span):  # a window of answers re-arms it
            assert (await _pass(service, sink)).unreached == ()
        assert service._reconcile_unreached_windows == {}
        assert service._reconcile_unreached_paged == set()
        ldap.unreachable = {"alice"}
        for _ in range(threshold):
            plan = await _pass(service, sink)
        assert plan.unreached == ((alice.id, "alice", threshold),), "the page did not re-arm"
        assert len(_unreached_events(sink)) == 2
        assert _outage_events(sink) == []
        assert await store.list_sessions(alice.id), "the account's sessions were revoked"
    finally:
        await store.close()


async def test_a_whole_directory_outage_pages_once_and_no_account_pages_beside_it() -> None:
    """BACKLOG #3100 closing step 2, round-two review. Every pass that probes an account counts,
    an outage pass too, but the lasting outage page covers a whole-directory outage: no account
    enters on the pass that raises it or while it stands. Once a pass reaches the directory, an
    account still unreachable enters at once.

    RED when: a whole-directory outage also pages each account, or the account stays unpaged
    after the directory comes back for the others."""
    store = await MessageStore.open(":memory:")
    try:
        service, ldap = await _outage_service(store)  # the default threshold, 3
        alice = await store.get_user_by_username("alice")
        assert alice is not None
        sink = _InverseSink()
        ldap.unreachable = {"alice", "bob"}
        for n in range(1, 5):
            plan = await _pass(service, sink)
            assert plan.directory_outage and plan.unreached == (), f"outage pass {n}"
        assert len(_outage_events(sink)) == 1 and _unreached_events(sink) == []
        ldap.unreachable = {"alice"}  # the directory answers bob again
        back = await _pass(service, sink)
        assert back.outage_clear and back.unreached == ((alice.id, "alice", 5),)
        assert len(_unreached_events(sink)) == 1
    finally:
        await store.close()


async def test_an_account_alone_in_its_probe_sample_still_pages(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """BACKLOG #3100 closing step 2, round-two review. At a budget of one, every pass that probes
    the unreachable account reads as an outage, and the next pass, which reaches the other
    account, ends that outage run. Neither page came. The account's own run counts its outage
    passes, so it pages after its third probe.

    RED when: an account whose sample holds only unreachable accounts is never paged."""
    store = await MessageStore.open(":memory:")
    try:
        service, ldap = await _outage_service(store, ad_session_recheck_max_users=1)
        sink = _InverseSink()
        ldap.unreachable = {"alice"}
        for _ in range(8):
            await _pass(service, sink)
        assert [source for _k, source, _p in _unreached_events(sink)] == [
            f"{_UNREACHED_PREFIX}alice"
        ]
        assert _outage_events(sink) == []
    finally:
        await store.close()


async def test_an_unreached_page_is_latched_only_once_its_row_is_written(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #3100 closing step 2. As a paging refusal's, the page is latched only once its row
    is recorded, so a pass whose own row write raises leaves the next pass to page.

    RED when: the latch is set before the row is written, so the account never pages."""
    store = await MessageStore.open(":memory:")
    try:
        service, ldap = await _outage_service(store, ad_reconcile_outage_passes=2)
        sink = _InverseSink()
        ldap.unreachable = {"alice"}
        await _pass(service, sink)
        real = service._audit_reconciler_row

        async def boom(action: str, **kwargs: Any) -> bool:
            if action == "auth.ad_reconcile_unreached":
                raise RuntimeError("synthetic: a defect in the row write")
            return await real(action, **kwargs)

        monkeypatch.setattr(service, "_audit_reconciler_row", boom)
        with pytest.raises(RuntimeError):
            await service.reconcile_directory_sessions()
        assert service._reconcile_unreached_paged == set()
        monkeypatch.setattr(service, "_audit_reconciler_row", real)
        plan = await _pass(service, sink)
        assert [name for _uid, name, _n in plan.unreached] == ["alice"]
        assert len(_unreached_events(sink)) == 1
    finally:
        await store.close()


async def test_a_pass_that_raises_after_the_unreached_row_leaves_the_next_pass_to_page(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #3100 closing step 2, round-two review. The latch is set last in the pass, as the
    outage's is, so a pass that writes the row and then raises, and so returns no plan to page
    from, leaves the next pass to page.

    RED when: the latch is set as the row is written, so the account is latched and never paged."""
    store = await MessageStore.open(":memory:")
    try:
        service, ldap = await _outage_service(store, ad_reconcile_outage_passes=2)
        sink = _InverseSink()
        ldap.unreachable = {"alice"}
        await _pass(service, sink)
        real = service._record_reconcile_hold

        async def boom(plan: reconcile.ReconcilePlan) -> None:
            raise RuntimeError("synthetic: a store read failed after the rows")

        monkeypatch.setattr(service, "_record_reconcile_hold", boom)
        with pytest.raises(RuntimeError):
            await service.reconcile_directory_sessions()
        assert len(await _unreached_rows(store)) == 1
        assert service._reconcile_unreached_paged == set()
        monkeypatch.setattr(service, "_record_reconcile_hold", real)
        plan = await _pass(service, sink)
        assert [name for _uid, name, _n in plan.unreached] == ["alice"]
        assert len(_unreached_events(sink)) == 1
    finally:
        await store.close()


async def test_a_flapping_directory_pages_once_for_many_unreached_accounts() -> None:
    """BACKLOG #3100 closing step 2, round-one review. A directory that answers only a few probes
    in each pass is not an outage, so each failing account would enter its own run. Past
    ``_UNREACHED_ROLLUP_ABOVE`` of them on one pass, one rollup page covers them,
    naming none, and each account still has its own row.

    RED when: such a pass opens one instance per account."""
    store = await MessageStore.open(":memory:")
    try:
        names = ["ok"] + [f"flap{i}" for i in range(7)]
        ldap = _FakeLdap({n: _principal(n) for n in names})
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        for n in names:
            assert await _signed_in_ad_user(service, store, n) is not None
        sink = _InverseSink()
        ldap.unreachable = set(names[1:])
        for _ in range(3):
            plan = await _pass(service, sink)
        assert plan.unreached_rollup and len(plan.unreached) == 7
        assert _unreached_events(sink) == []
        [(kind, source, payload)] = _rollup_events(sink)
        assert kind == "ad_reconcile_aborted"
        ids = [await uac._id(store, n) for n in names[1:]]
        assert source == f"{_UNREACHED_ROLLUP_SOURCE}:{plan.unreached_rollup}"
        assert plan.unreached_rollup == service_module._unreached_rollup_key(reversed(ids))
        assert "flap" not in source  # keyed by user id, never by name
        assert payload["reason"] == reconcile.UNREACHED_ACCOUNT and payload["probed"] == 8
        assert payload["detail"].startswith("Accounts newly unreachable: 7.")
        assert len(payload["detail"]) <= 200 and "flap" not in payload["detail"]
        assert sorted(a for a, _n in await _unreached_rows(store)) == sorted(names[1:])
        assert (await _pass(service, sink)).unreached == ()
    finally:
        await store.close()


async def test_a_lone_entrant_after_a_rollup_pages_under_its_own_name() -> None:
    """BACKLOG #3709, #3100 item 14, finding 1 of the Lander's hold on PR 3350. The rollup is
    decided on the rows its own pass wrote, never on the accounts latched before. So with seven
    accounts paged by a rollup, one more entering pages under its own source, naming it, rather
    than in a one-account rollup that names nobody. The first rollup's text counts only the
    accounts entering, as newly unreachable, and the passes between page nothing, so the seven are
    not paged again.

    RED when: the lone entrant pages in a rollup, or the latched seven page again."""
    store = await MessageStore.open(":memory:")
    try:
        names = ["ok", "late"] + [f"flap{i}" for i in range(7)]
        ldap = _FakeLdap({n: _principal(n) for n in names})
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        for n in names:
            assert await _signed_in_ad_user(service, store, n) is not None
        transport = _RecordingTransport("t")
        sink = NotifierAlertSink([transport])  # the default 300 s cooldown
        ldap.unreachable = set(names[2:])
        for _ in range(3):
            first = await _pass(service, sink)
        assert first.unreached_rollup and len(first.unreached) == 7
        ldap.unreachable = set(names[1:])  # "late" joins; the seven still fail
        for _ in range(3):
            later = await _pass(service, sink)
        assert [name for _uid, name, _n in later.unreached] == ["late"]
        assert later.unreached_rollup is None, "a lone entrant was rolled up, naming nobody"
        await _drain(sink)
        pages = _unreached_pages(transport)
        assert [p["connection"] for p in pages] == [
            f"{_UNREACHED_ROLLUP_SOURCE}:{first.unreached_rollup}",
            f"{_UNREACHED_PREFIX}late",
        ], "the late account did not page under its own name, or the seven paged again"
        assert pages[0]["detail"].startswith("Accounts newly unreachable: 7.")
        assert "each failed 3+ of up to its last 5 probes" in pages[0]["detail"]
        assert pages[1]["detail"].startswith("This account's sessions are not revoked")
        assert all("sessions are not revoked" in p["detail"] for p in pages)
    finally:
        await store.close()


def _unreached_pages(transport: _RecordingTransport) -> list[dict[str, Any]]:
    """What reached the transport for an unreached account or a rollup, past the notifier's
    cooldown and suspend gates."""
    return [e for e in transport.events if e.get("reason") == reconcile.UNREACHED_ACCOUNT]


async def test_a_suspended_rollup_does_not_mute_a_later_rollup_of_other_accounts() -> None:
    """BACKLOG #3100 item 14, the Lander's round-627e9b4814. An operator who suspends one rollup's
    alert suspended every later rollup with it, since all shared one source, so six more accounts
    entering paged nobody while the window lasted. Each rollup is now keyed by the accounts it
    covers, so a later rollup of other accounts pages. The suspend still mutes what it named: a
    restarted process that rolls up the same seven again pages nothing.

    RED when: the later rollup is muted by the earlier rollup's suspend."""
    store = await MessageStore.open(":memory:")
    sinks: list[NotifierAlertSink] = []
    try:
        first_group = [f"flap{i}" for i in range(7)]
        second_group = [f"more{i}" for i in range(6)]
        names = ["ok", *first_group, *second_group]
        ldap = _FakeLdap({n: _principal(n) for n in names})
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        for n in names:
            assert await _signed_in_ad_user(service, store, n) is not None
        transport = _RecordingTransport("t")
        # No cooldown, so the suspend alone decides; the store holds the instance the operator
        # suspends, as the API's suspend route reads it.
        sink = NotifierAlertSink([transport], store=store, realert_seconds=0)
        sinks.append(sink)
        ldap.unreachable = set(first_group)
        for _ in range(3):
            first = await _pass(service, sink)
        assert first.unreached_rollup and len(first.unreached) == 7
        await uac._settle(sink)
        # The rollup's instance is the only one open, whatever its source is called, so this
        # suspends it as the API's suspend route does, in the store and in the running notifier,
        # on the code before the fix too.
        [opened] = await store.list_active_alert_instances(allowed_channels=None)
        until = time.time() + 3600
        audit = AuditAppend("alert_suspend", actor="operator", detail=None)
        assert await store.suspend_alert_instance(opened.id, until=until, audit=audit)
        sink.suspend(opened.event_type, opened.connection, until=until)
        ldap.unreachable = set(first_group) | set(second_group)
        for _ in range(3):
            later = await _pass(service, sink)
        assert sorted(name for _uid, name, _n in later.unreached) == second_group
        assert later.unreached_rollup
        await _drain(sink)
        assert [p["detail"].split(".")[0] for p in _unreached_pages(transport)] == [
            "Accounts newly unreachable: 7",
            "Accounts newly unreachable: 6",
        ], "the later rollup was muted by the suspend of the first"
        # The control: a restart forgets the latch and the notifier's memory, so the same seven
        # enter and roll up again, under the instance the operator suspended, whose window the
        # new notifier reads from the store and which stays muted.
        restarted = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await restarted.initialize()
        after = _RecordingTransport("t")
        resink = NotifierAlertSink([after], store=store, realert_seconds=0)
        sinks.append(resink)
        await resink.prime_suspensions()
        ldap.unreachable = set(first_group)
        for _ in range(3):
            again = await _pass(restarted, resink)
        assert again.unreached_rollup
        assert sorted(name for _uid, name, _n in again.unreached) == first_group
        await _drain(resink)
        assert _unreached_pages(after) == [], "the suspend no longer mutes its own rollup"
    finally:
        for each in sinks:  # no state write may outlive the store
            await uac._settle(each)
        await store.close()


async def test_a_rollup_left_with_five_or_fewer_written_rows_pages_each_account(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #3709. The rollup is decided on the rows written. Where rows are refused and five
    or fewer accounts stand, a rollup is not for them: each written account pages under its own
    source, and the refused ones are left to the next pass.

    RED when: one written account of seven entering still pages in a rollup, naming
    none, and gets no instance of its own."""
    store = await MessageStore.open(":memory:")
    try:
        names = ["ok"] + [f"flap{i}" for i in range(7)]
        ldap = _FakeLdap({n: _principal(n) for n in names})
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        for n in names:
            assert await _signed_in_ad_user(service, store, n) is not None
        real = service._audit_reconciler_row

        async def only_flap0(action: str, **kwargs: Any) -> bool:
            if action == "auth.ad_reconcile_unreached" and kwargs.get("actor") != "flap0":
                return False
            return await real(action, **kwargs)

        monkeypatch.setattr(service, "_audit_reconciler_row", only_flap0)
        sink = _InverseSink()
        ldap.unreachable = set(names[1:])
        for _ in range(3):
            plan = await _pass(service, sink)
        assert [name for _uid, name, _n in plan.unreached] == ["flap0"]
        assert not plan.unreached_rollup
        assert [source for _k, source, _p in _unreached_events(sink)] == [
            f"{_UNREACHED_PREFIX}flap0"
        ]
        assert _rollup_events(sink) == []
    finally:
        await store.close()


async def test_a_refused_entrant_after_a_rollup_pages_nothing_and_does_not_raise(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #3709, review round 2. With seven accounts already paged by a rollup, one more
    account entering whose row is refused leaves nothing to page. The rollup must not be set on
    the paged accounts alone: set with no entry, the lifespan task would take the run's length
    from an empty list and raise, costing that pass's later pages and inverses.

    RED when: such a pass carries ``unreached_rollup`` with no entry, so alerting it raises."""
    store = await MessageStore.open(":memory:")
    try:
        names = ["ok", "late"] + [f"flap{i}" for i in range(7)]
        ldap = _FakeLdap({n: _principal(n) for n in names})
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        for n in names:
            assert await _signed_in_ad_user(service, store, n) is not None
        sink = _InverseSink()
        ldap.unreachable = set(names[2:])
        for _ in range(3):
            await _pass(service, sink)
        assert len(service._reconcile_unreached_paged) == 7
        real = service._audit_reconciler_row

        async def refuse_late(action: str, **kwargs: Any) -> bool:
            if action == "auth.ad_reconcile_unreached" and kwargs.get("actor") == "late":
                return False
            return await real(action, **kwargs)

        monkeypatch.setattr(service, "_audit_reconciler_row", refuse_late)
        ldap.unreachable = set(names[1:])
        for _ in range(3):
            plan = await _pass(service, sink)
        assert plan.unreached == () and not plan.unreached_rollup
        assert len(_rollup_events(sink)) == 1
    finally:
        await store.close()


def _unreached_warnings(caplog: pytest.LogCaptureFixture) -> list[str]:
    """The per-account WARNING lines for accounts entering the lasting unreachable state."""
    return [
        r.getMessage()
        for r in caplog.records
        if r.levelno == logging.WARNING and "of up to the last" in r.getMessage()
    ]


async def test_refused_unreached_rows_log_no_per_account_warning(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """BACKLOG #3709, review round 3. Seven accounts entering would roll up, but six rows are
    refused, so the pass does not roll up. Only the written account gets its WARNING; a refused
    one is left to the soft write's own ERROR line. The refusal is raised beneath the soft write,
    by a stand-in for ``_audit``, so that ERROR line is the soft write's own.

    RED when: a refused account still gets the per-account WARNING, or has no ERROR line."""
    store = await MessageStore.open(":memory:")
    try:
        names = ["ok"] + [f"flap{i}" for i in range(7)]
        ldap = _FakeLdap({n: _principal(n) for n in names})
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        for n in names:
            assert await _signed_in_ad_user(service, store, n) is not None
        real = service._audit

        async def only_flap0(action: str, **kwargs: Any) -> None:
            if action == "auth.ad_reconcile_unreached" and kwargs.get("actor") != "flap0":
                raise OSError("store refused")
            await real(action, **kwargs)

        monkeypatch.setattr(service, "_audit", only_flap0)
        sink = _InverseSink()
        ldap.unreachable = set(names[1:])
        for _ in range(2):
            await _pass(service, sink)
        caplog.clear()
        with caplog.at_level(logging.WARNING, logger="messagefoundry.auth.service"):
            plan = await _pass(service, sink)
        assert len(plan.unreached) == 1 and not plan.unreached_rollup
        warned = _unreached_warnings(caplog)
        assert len(warned) == 1 and "flap0" in warned[0]
        for i in range(1, 7):
            assert _logged_at_error(caplog, "auth.ad_reconcile_unreached", f"flap{i}")
    finally:
        await store.close()


@pytest.mark.parametrize("raised", [RuntimeError, asyncio.CancelledError])
@pytest.mark.parametrize("before", [0, 1])
async def test_an_unreached_row_write_that_raises_warns_for_its_account_and_each_written_before(
    before: int,
    raised: type[BaseException],
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """BACKLOG #3709, review round 3 and the final repair. A write that raises ends the pass with
    no page, so every account whose row was written before it still gets its WARNING. So does the
    account whose own write raised, as when each WARNING was logged before its write: here the
    raise comes before its row is written, so it has neither row nor page, and that line is its
    only record. ``before`` is how many rows are written before the raise. ``raised`` includes a
    cancellation (review round 55a1f0b8): it is not an ``Exception``, and the reconciler's task is
    cancelled at shutdown, so a write cancelled in flight keeps its account's WARNING too.

    RED when: a raise leaves no WARNING for an account written before it, or for its own, a
    cancellation included."""
    store = await MessageStore.open(":memory:")
    try:
        names = ["ok", "flapA", "flapB"]
        ldap = _FakeLdap({n: _principal(n) for n in names})
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        for n in names:
            assert await _signed_in_ad_user(service, store, n) is not None
        real = service._audit_reconciler_row
        written: list[str] = []
        tried: list[str] = []

        async def raise_after(action: str, **kwargs: Any) -> bool:
            if action == "auth.ad_reconcile_unreached":
                tried.append(str(kwargs["actor"]))
                if len(written) == before:
                    raise raised("store gone")
                written.append(tried[-1])
            return await real(action, **kwargs)

        monkeypatch.setattr(service, "_audit_reconciler_row", raise_after)
        sink = _InverseSink()
        ldap.unreachable = set(names[1:])
        for _ in range(2):
            await _pass(service, sink)
        caplog.clear()
        with (
            caplog.at_level(logging.WARNING, logger="messagefoundry.auth.service"),
            pytest.raises(raised, match="store gone"),
        ):
            await _pass(service, sink)
        assert len(written) == before and len(tried) == before + 1
        warned = _unreached_warnings(caplog)
        assert len(warned) == before + 1
        assert all(sum(name in w for w in warned) == 1 for name in tried)
        assert not _unreached_events(sink)
    finally:
        await store.close()


class _RaisingEntries:
    """An entry sequence that raises before it yields its first entry."""

    def __iter__(self) -> _RaisingEntries:
        return self

    def __next__(self) -> tuple[str, str, int]:
        raise RuntimeError("entries gone")


@pytest.mark.parametrize("where", ["first-entry", "second-detail", "second-unpack"])
async def test_a_raise_outside_an_unreached_row_write_warns_only_the_accounts_written(
    where: str, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """BACKLOG #3709, review round 55a1f0b8. A raise that does not come out of a row write is
    pinned to no account: the one it reaches is the raise itself, unchanged, and each account
    whose row was written before it gets one WARNING. ``first-entry`` raises before any entry is
    read, ``second-detail`` while the second entry's row detail is built, and ``second-unpack``
    on a second entry that does not unpack.

    RED when: the raise is replaced by an UnboundLocalError, an account whose write was never
    attempted gets a WARNING, or the account written before the raise gets two."""
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, _ad_settings(), ldap=_FakeLdap({}))  # type: ignore[arg-type]
        await service.initialize()
        attempted: list[str] = []

        async def write(action: str, **kwargs: Any) -> bool:
            attempted.append(str(kwargs["actor"]))
            return True

        monkeypatch.setattr(service, "_audit_reconciler_row", write)
        entries: Any = (("u1", "flapA", 3), ("u2", "flapB", 3))
        if where == "first-entry":
            entries = _RaisingEntries()
        elif where == "second-unpack":
            entries = (("u1", "flapA", 3), ("u2", "flapB"))
        else:
            real_json = service_module._json

            def raise_second(obj: Any) -> str:
                if attempted:
                    raise RuntimeError("detail gone")
                return real_json(obj)

            monkeypatch.setattr(service_module, "_json", raise_second)
        plan = replace(reconcile.ReconcilePlan(), unreached=entries, unreached_window=5)
        raises: dict[str, tuple[type[Exception], str]] = {
            "first-entry": (RuntimeError, "entries gone"),
            "second-detail": (RuntimeError, "detail gone"),
            "second-unpack": (ValueError, "not enough values to unpack"),
        }
        kind, text = raises[where]
        caplog.clear()
        with (
            caplog.at_level(logging.WARNING, logger="messagefoundry.auth.service"),
            pytest.raises(kind, match=text),
        ):
            await service._record_unreached_accounts(plan)
        expected = [] if where == "first-entry" else ["flapA"]
        assert attempted == expected
        warned = _unreached_warnings(caplog)
        assert len(warned) == len(expected)
        assert all(sum(name in w for w in warned) == 1 for name in expected)
    finally:
        await store.close()


async def test_a_raise_after_more_than_five_written_rows_logs_one_count_line(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """BACKLOG #3709, review round 3. Where the rows written before a raising write are more than
    the rollup bound, they are logged as the rollup's one count line, not one WARNING each, so a
    raise that recurs every pass does not bring back the per-account flood the rollup prevents.
    Only the account whose own write raised has a WARNING of its own: here the raise comes before
    its row is written, so it has no row.

    RED when: a raise after six written rows logs a WARNING per account."""
    store = await MessageStore.open(":memory:")
    try:
        names = ["ok"] + [f"flap{i}" for i in range(7)]
        ldap = _FakeLdap({n: _principal(n) for n in names})
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        for n in names:
            assert await _signed_in_ad_user(service, store, n) is not None
        real = service._audit_reconciler_row
        written: list[str] = []

        async def raise_on_seventh(action: str, **kwargs: Any) -> bool:
            if action == "auth.ad_reconcile_unreached":
                if len(written) == 6:
                    raise RuntimeError("store gone")
                written.append(str(kwargs["actor"]))
            return await real(action, **kwargs)

        monkeypatch.setattr(service, "_audit_reconciler_row", raise_on_seventh)
        sink = _InverseSink()
        ldap.unreachable = set(names[1:])
        for _ in range(2):
            await _pass(service, sink)
        caplog.clear()
        with (
            caplog.at_level(logging.WARNING, logger="messagefoundry.auth.service"),
            pytest.raises(RuntimeError, match="store gone"),
        ):
            await _pass(service, sink)
        assert len(written) == 6
        (raised,) = set(names[1:]) - set(written)
        warned = _unreached_warnings(caplog)
        assert len(warned) == 1 and raised in warned[0]
        counted = [r.getMessage() for r in caplog.records if "6 accounts entered" in r.getMessage()]
        assert len(counted) == 1
    finally:
        await store.close()


async def test_a_rollup_whose_rows_are_all_refused_pages_nothing_and_does_not_raise(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #3100 closing step 2, final-round finding 1. When every row of a rolled-up pass is
    refused, no entry is left to page, so the rollup flag must go too. Left set, the lifespan task
    took the run's length from an empty list and raised, which cost that pass's later pages and
    inverses.

    RED when: such a pass keeps ``unreached_rollup`` set, so alerting it raises ValueError."""
    store = await MessageStore.open(":memory:")
    try:
        names = ["ok"] + [f"flap{i}" for i in range(7)]
        ldap = _FakeLdap({n: _principal(n) for n in names})
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        for n in names:
            assert await _signed_in_ad_user(service, store, n) is not None
        real = service._audit_reconciler_row

        async def refusing(action: str, **kwargs: Any) -> bool:
            if action == "auth.ad_reconcile_unreached":
                return False
            return await real(action, **kwargs)

        monkeypatch.setattr(service, "_audit_reconciler_row", refusing)
        sink = _InverseSink()
        ldap.unreachable = set(names[1:])
        for _ in range(3):
            plan = await _pass(service, sink)  # raised ValueError on the third pass before the fix
        assert plan.unreached == () and not plan.unreached_rollup
        assert _unreached_events(sink) == []
        assert _rollup_events(sink) == []
    finally:
        await store.close()


async def test_a_refused_unreached_row_leaves_the_account_to_page_again(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #3100 closing step 2, round-one review. The soft write logs a refused row and
    returns False. The latch must wait for a written row, so the next pass writes it and pages
    again, rather than leaving a page with no row that is never retried.

    RED when: a refused row still latches the account."""
    store = await MessageStore.open(":memory:")
    try:
        service, ldap = await _outage_service(store, ad_reconcile_outage_passes=2)
        sink = _InverseSink()
        ldap.unreachable = {"alice"}
        real = service._audit_reconciler_row

        async def refusing(action: str, **kwargs: Any) -> bool:
            if action == "auth.ad_reconcile_unreached":
                return False
            return await real(action, **kwargs)

        monkeypatch.setattr(service, "_audit_reconciler_row", refusing)
        for _ in range(2):
            await _pass(service, sink)
        assert service._reconcile_unreached_paged == set()
        monkeypatch.setattr(service, "_audit_reconciler_row", real)
        plan = await _pass(service, sink)
        assert [name for _uid, name, _n in plan.unreached] == ["alice"]
        assert await _unreached_rows(store) == [("alice", 3)]
        assert (await _pass(service, sink)).unreached == ()
    finally:
        await store.close()


async def test_a_fault_neither_counts_nor_ends_a_run_and_an_answer_says_so(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """BACKLOG #3100 closing step 2, round-one review. A probe fault says nothing about whether
    the directory was reached, on any pass, so it leaves the account's window as it stands. A
    window of answers for a paged account ends its page with a WARNING, so an operator can tell
    when to resolve the instance; fewer answers than the window say nothing (#3709 closing step
    6).

    RED when: a fault resets the window on a pass that reached the directory, an answer short of
    a window re-arms, or the end is silent."""
    store = await MessageStore.open(":memory:")
    try:
        service, ldap = await _outage_service(store)  # the default threshold, 3
        alice = await store.get_user_by_username("alice")
        assert alice is not None
        sink = _InverseSink()
        ldap.unreachable = {"alice"}
        for _ in range(2):
            await _pass(service, sink)
        ldap.unreachable = set()
        ldap.broken = {"alice": ValueError("synthetic: unreadable entry")}
        assert (await _pass(service, sink)).faulted == (alice.id,)  # bob answered
        assert service._reconcile_unreached_windows == {alice.id: (True, True)}
        ldap.broken = {}
        ldap.unreachable = {"alice"}
        assert (await _pass(service, sink)).unreached == ((alice.id, "alice", 3),)
        ldap.unreachable = set()
        with caplog.at_level(logging.WARNING, logger="messagefoundry.auth.service"):
            for _ in range(4):
                await _pass(service, sink)
            assert not [r for r in caplog.records if "answered for again" in r.getMessage()]
            await _pass(service, sink)  # the fifth answer leaves no failure in the window
        said = [r.getMessage() for r in caplog.records if "answered for again" in r.getMessage()]
        assert len(said) == 1 and "on each of its last 5 probes" in said[0]
    finally:
        await store.close()


# --- BACKLOG #3709 closing step 6: an account whose probes alternate pages ----------------------
#
# The directory layer has no server pool, but one host name can stand for several domain
# controllers behind at least DNS round-robin or a VIP, so one account's probes can alternate
# between a controller that answers and one that does not. A run that one answer ends never reached
# K; a window of the last 2K - 1 probes does.


async def _drive(
    service: AuthService,
    ldap: _FakeLdap,
    sink: _InverseSink,
    pattern: str,
    who: Iterable[str] = ("alice",),
) -> list[reconcile.ReconcilePlan]:
    """One pass per letter: ``F`` makes ``who`` unreachable, ``A`` lets the directory answer."""
    plans: list[reconcile.ReconcilePlan] = []
    for letter in pattern:
        ldap.unreachable = set(who) if letter == "F" else set()
        plans.append(await _pass(service, sink))
    return plans


@pytest.mark.parametrize(
    ("pattern", "pages_on"),
    [
        ("FAFAF", 5),  # three of the last five
        ("FAFA", None),  # two of four: the control one probe short
        ("FAAFAAFAAFAAFAA", None),  # a one-in-three flake never reaches three of five
        ("FFF", 3),  # in a row still pages on the third probe
        ("FFAAAF", None),  # three in six: a window one wider would page
    ],
)
async def test_an_account_whose_probes_alternate_pages_on_k_of_the_last_2k_minus_1(
    pattern: str, pages_on: int | None
) -> None:
    """BACKLOG #3709 closing step 6, at the default K of 3. The account pages on the failing probe
    that makes three failures among its last five, whether those failures ran or alternated with
    answers, and never otherwise.

    RED when: an answer ends the count (FAFAF never pages), the window is wider than ``2K - 1``
    (the one-in-three flake or FFAAAF pages), or a run no longer pages on its K-th probe."""
    store = await MessageStore.open(":memory:")
    try:
        service, ldap = await _outage_service(store)
        alice = await store.get_user_by_username("alice")
        assert alice is not None
        sink = _InverseSink()
        plans = await _drive(service, ldap, sink, pattern)
        paged = [n for n, plan in enumerate(plans, 1) if plan.unreached]
        assert paged == ([] if pages_on is None else [pages_on])
        if pages_on is not None:
            assert plans[pages_on - 1].unreached == ((alice.id, "alice", 3),)
            [(_kind, source, payload)] = _unreached_events(sink)
            assert source == f"{_UNREACHED_PREFIX}alice"
            assert (
                "3 of up to its last 5 directory probes, faults aside, failed" in payload["detail"]
            )
        assert all(not plan.directory_outage for plan in plans)
        assert await store.list_sessions(alice.id), "the account's sessions were revoked"
    finally:
        await store.close()


@pytest.mark.parametrize(
    ("outcome", "detail", "adds"),
    [
        (reconcile.ProbeOutcome.UNAVAILABLE, None, (True,)),
        (reconcile.ProbeOutcome.UNAVAILABLE, reconcile.PAGING_DEADLINE, (False,)),
        (reconcile.ProbeOutcome.UNAVAILABLE, reconcile.PAGING_CAP, (False,)),
        (reconcile.ProbeOutcome.REFERRED, "synthetic: referred to dc2", (False,)),
        (reconcile.ProbeOutcome.MISCONFIGURED, "synthetic: search noSuchObject", (False,)),
        (reconcile.ProbeOutcome.PRESENT, None, (False,)),
        (reconcile.ProbeOutcome.ABSENT, None, (False,)),
        (reconcile.ProbeOutcome.DISABLED, None, (False,)),
        (reconcile.ProbeOutcome.UNDETERMINED, None, (False,)),
        (reconcile.ProbeOutcome.FAULT, "ValueError", ()),
        (reconcile.ProbeOutcome.UNKEYED, None, ()),
    ],
)
async def test_only_an_unavailable_probe_with_no_detail_adds_a_failure_to_the_window(
    outcome: reconcile.ProbeOutcome, detail: str | None, adds: tuple[bool, ...]
) -> None:
    """BACKLOG #3709 closing step 6. Only UNAVAILABLE with no detail failed to reach the
    directory. A group search refused for its bound, a referral and a configuration refusal are
    answers, each paging on its own; a fault or an unkeyed row adds nothing. The window starts
    with one failure, so an answer shows as an appended False and nothing as no change.

    RED when: a paging refusal, a referral or a configuration refusal counts as a failure, so it
    pages ``account_unreachable`` for a directory that answered."""
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, _ad_settings(), ldap=_FakeLdap({}))  # type: ignore[arg-type]
        await service.initialize()
        seed = reconcile.Probe("u1", "alice", reconcile.ProbeOutcome.UNAVAILABLE)
        probe = reconcile.Probe("u1", "alice", outcome, detail=detail)
        plan = service._note_unreached_accounts(reconcile.ReconcilePlan(), [seed])
        assert plan.unreached_window == 5
        service._note_unreached_accounts(plan, [probe])
        assert service._reconcile_unreached_windows == {"u1": (True, *adds)}
    finally:
        await store.close()


async def test_an_alternating_account_re_arms_only_on_a_window_of_answers(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """BACKLOG #3709 closing step 6. Once paged, the account stays latched while any failure is in
    its window, so an alternating account does not page again on each third failure, and four
    answers then one failure neither re-arm nor re-page. Five answers in a row re-arm it, with the
    WARNING, and it can page again.

    RED when: the latch ends on an answer that leaves a failure in the window."""
    store = await MessageStore.open(":memory:")
    try:
        service, ldap = await _outage_service(store)
        alice = await store.get_user_by_username("alice")
        assert alice is not None
        sink = _InverseSink()
        with caplog.at_level(logging.WARNING, logger="messagefoundry.auth.service"):
            await _drive(service, ldap, sink, "FAFAFAFAFAAAAF")
            assert len(_unreached_events(sink)) == 1
            assert alice.id in service._reconcile_unreached_paged
            assert not [r for r in caplog.records if "answered for again" in r.getMessage()]
            await _drive(service, ldap, sink, "AAAAA")
        assert service._reconcile_unreached_paged == set()
        assert service._reconcile_unreached_windows == {}
        said = [r.getMessage() for r in caplog.records if "answered for again" in r.getMessage()]
        assert len(said) == 1 and "on each of its last 5 probes" in said[0]
        plans = await _drive(service, ldap, sink, "FAFAF")
        assert [bool(plan.unreached) for plan in plans] == [False] * 4 + [True]
        assert len(_unreached_events(sink)) == 2
    finally:
        await store.close()


async def test_a_window_met_under_the_outage_cover_pages_on_the_first_failure_after() -> None:
    """BACKLOG #3709 closing step 6, the documented quirk. No account pages while the lasting
    outage page covers it, but its window still fills. Once a pass reaches the directory and ends
    the cover, an account whose window already holds K failures pages on its first failing probe,
    even after an answer in between, and an answer alone pages nothing.

    RED when: the account pages under the cover, pages on an answer, or the window is reset by
    the outage."""
    store = await MessageStore.open(":memory:")
    try:
        service, ldap = await _outage_service(store)
        alice = await store.get_user_by_username("alice")
        assert alice is not None
        sink = _InverseSink()
        outage = await _drive(service, ldap, sink, "FFFF", who=("alice", "bob"))
        assert [plan.outage_page for plan in outage] == [False, False, True, False]
        assert all(plan.unreached == () for plan in outage)
        assert service._reconcile_unreached_windows[alice.id] == (True,) * 4
        ldap.unreachable = set()
        back = await _pass(service, sink)  # the directory answers both: the cover ends
        assert back.outage_clear and back.unreached == ()
        blip = await _drive(service, ldap, sink, "F")
        assert blip[0].unreached == ((alice.id, "alice", 4),)
        assert len(_unreached_events(sink)) == 1
        assert [k for k, _s, _p in _outage_events(sink) if k == "ad_reconcile_aborted"] == [
            "ad_reconcile_aborted"
        ]
    finally:
        await store.close()


async def test_alternating_accounts_past_the_rollup_bound_page_as_one() -> None:
    """BACKLOG #3709 closing step 6. Seven accounts alternating on the same passes enter together
    and, past ``_UNREACHED_ROLLUP_ABOVE``, page once in a rollup, each with its own row.

    RED when: alternating accounts never page, or page one instance each past the bound."""
    store = await MessageStore.open(":memory:")
    try:
        names = ["ok"] + [f"flap{i}" for i in range(7)]
        ldap = _FakeLdap({n: _principal(n) for n in names})
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        for n in names:
            assert await _signed_in_ad_user(service, store, n) is not None
        sink = _InverseSink()
        plans = await _drive(service, ldap, sink, "FAFAF", who=names[1:])
        assert [bool(plan.unreached) for plan in plans] == [False] * 4 + [True]
        assert plans[-1].unreached_rollup and len(plans[-1].unreached) == 7
        rollups = [p for _k, _s, p in _rollup_events(sink)]
        assert len(rollups) == 1 and _unreached_events(sink) == []
        assert rollups[0]["detail"].startswith("Accounts newly unreachable: 7.")
        assert "each failed 3+ of up to its last 5 probes" in rollups[0]["detail"]
        assert len(rollups[0]["detail"]) <= 200
        assert sorted(a for a, _n in await _unreached_rows(store)) == sorted(names[1:])
    finally:
        await store.close()


async def test_a_refused_row_leaves_an_alternating_account_unlatched(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #3709 closing step 6. A refused ``auth.ad_reconcile_unreached`` row leaves the
    account unpaged and unlatched, so its next failing probe that still leaves K failures in the
    window writes the row and pages.

    RED when: a refused row latches the account, so it never pages."""
    store = await MessageStore.open(":memory:")
    try:
        service, ldap = await _outage_service(store)
        sink = _InverseSink()
        real = service._audit_reconciler_row

        async def refusing(action: str, **kwargs: Any) -> bool:
            if action == "auth.ad_reconcile_unreached":
                return False
            return await real(action, **kwargs)

        monkeypatch.setattr(service, "_audit_reconciler_row", refusing)
        refused = await _drive(service, ldap, sink, "FAFAF")
        assert all(plan.unreached == () for plan in refused)
        assert service._reconcile_unreached_paged == set() and _unreached_events(sink) == []
        monkeypatch.setattr(service, "_audit_reconciler_row", real)
        [plan] = await _drive(service, ldap, sink, "F")  # A F A F F: still three of five
        assert [name for _uid, name, _n in plan.unreached] == ["alice"]
        assert await _unreached_rows(store) == [("alice", 3)]
        assert len(_unreached_events(sink)) == 1
    finally:
        await store.close()


# --- ADR 0195, "What a restart does to the hold", direction 1 (BACKLOG #3057, #3689) -------------
#
# The latch and the outcome record are process memory, so a fresh process on the same store holds
# what the ADR note says it holds, and no more. Each test first shows the process that saw the wave
# keeping it held, so the revocations after the restart are the restart's doing.


def _unreachable_for(monkeypatch: pytest.MonkeyPatch, service: AuthService, name: str) -> None:
    """``name``'s probe raises :class:`LdapError` on ``service``, so it reads UNAVAILABLE, while
    every other account is still answered by the real authenticator."""
    auth = service._ldap
    assert auth is not None
    real = auth.probe_principal

    def probe(username: str, *, object_id: str | None = None) -> DirectoryProbe:
        if username == name:
            raise LdapError("synthetic: LDAP socket closed")
        return real(username, object_id=object_id)

    monkeypatch.setattr(auth, "probe_principal", probe)


async def test_a_restart_at_one_strike_revokes_a_held_wave_one_account_at_a_time(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Vault BACKLOG #3057 closing step 3, and #3689 closing step 3's strike-1 test. ADR 0195,
    *What a restart does to the hold*, direction 1: at ``ad_session_recheck_strikes = 1`` with an
    ``ad_session_recheck_max_users`` below the signed-in count, a fresh process could revoke an
    earlier run's held wave one account at a time.

    Four accounts and a budget of two, so the id order fixes the samples. The two undetermined
    accounts sort first and third. The readable ones sign in only after the wave is seen, so the
    process that saw it probes the two together and latches. The control: that process holds them
    through two full rotations and revokes nothing. A fresh process on the same store, with the
    same settings and the same directory, samples each undetermined account beside a readable one,
    holds neither, and revokes one per pass.

    RED when: a held account is revoked before the restart, or the restart keeps the hold, which
    would contradict the ADR note and owe it an edit."""
    names = ["n1", "n2", "n3", "n4"]
    settings: dict[str, Any] = {"ad_session_recheck_strikes": 1, "ad_session_recheck_max_users": 2}
    async with uac._signed_in_estate(monkeypatch, names, **settings) as estate:
        directory, service, store, tokens = estate
        listed = sorted((u.id, u.username) for u in await store.list_users())
        order = [name for _id, name in listed if name in names]
        held, readable = [order[0], order[2]], [order[1], order[3]]
        held_ids = {await uac._id(store, n) for n in held}
        directory.uac.update(dict.fromkeys(held, uac.ABSENT))
        await uac._expire(store, readable)

        first = await uac._pass(service)
        assert first.hold and first.latched and set(first.held) == held_ids
        await uac._sign_in(service, readable)
        for n in range(4):  # two full rotations of the budget
            plan = await uac._pass(service)
            assert plan.hold and plan.revocations == (), f"pass {n + 2} of the process that held"
        assert await uac._alive(service, {n: tokens[n] for n in held}) == set(held)

        fresh = uac._fresh_process(store, **settings)
        await fresh.initialize()
        revoked: list[list[tuple[str, str]]] = []
        for _ in range(2):
            plan = await uac._pass(fresh)
            assert not plan.hold and not plan.latched
            revoked.append([(r.username, r.reason) for r in plan.revocations])
        assert revoked == [
            [(held[0], "directory_undetermined")],
            [(held[1], "directory_undetermined")],
        ]
        assert await uac._alive(fresh, {n: tokens[n] for n in held}) == set()


async def test_a_restart_at_default_settings_revokes_a_held_account_beside_an_unreachable_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Vault BACKLOG #3689 closing step 3's second test. ADR 0195, *What a restart does to the
    hold*, direction 1 at default settings: the empty outcome record loses rule item 4's
    protection, so on a pass where one held account's probe is UNAVAILABLE a fresh process counts
    only the other, and strikes and revokes a held account that is not the last.

    The control: the process that held the wave keeps both held while one of them is unreachable,
    because its record still reads that one undetermined. The fresh process, on the same store
    and directory, revokes the reachable one at the default two strikes and leaves the unreachable
    one, which is never judged, signed in.

    RED when: the process that held revokes either account, or the fresh one revokes none, which
    would contradict the ADR note and owe it an edit."""
    names = ["u1", "u2", "ok1"]
    async with uac._signed_in_estate(monkeypatch, names) as estate:
        directory, service, store, tokens = estate
        directory.uac.update({"u1": uac.ABSENT, "u2": uac.ABSENT})
        assert (await uac._pass(service)).hold
        _unreachable_for(monkeypatch, service, "u1")
        for n in range(3):
            plan = await uac._pass(service)
            assert plan.hold and plan.undetermined == 2 and plan.unavailable == 1, f"pass {n + 2}"
            assert plan.revocations == ()

        fresh = uac._fresh_process(store)
        await fresh.initialize()
        _unreachable_for(monkeypatch, fresh, "u1")
        struck = await uac._pass(fresh)
        assert not struck.hold and struck.undetermined == 1 and struck.revocations == ()
        revoked = await uac._pass(fresh)
        assert [(r.username, r.reason) for r in revoked.revocations] == [
            ("u2", "directory_undetermined")
        ]
        assert await uac._alive(fresh, tokens) == {"u1", "ok1"}


async def test_ac5_a_federated_binding_only_lands_on_a_row_the_probe_keys_by_id() -> None:
    """ADR 0184 AC-5, held by construction (BACKLOG #1143 slice C).

    A bound row must never be re-resolved from its username, or a reissued name would hand the
    pair's holder the new person's groups. The name-keyed probe above is still there for a row with
    no id, so AC-5 holds only if no such row can be bound. One row is made by a real directory
    sign-in through a directory answering with objectGUID. The other is id-less, which no sign-in
    makes since BACKLOG #2027, so the fixture plants it. The id-less row refuses the bind. Then one pass: the bound row is probed by
    its id, and the only name-keyed probe is the unbound row's.

    The pass assertion is the one that discriminates: without the refusal the second bind lands,
    and the pass then probes a BOUND row by name. So the refusal is caught rather than asserted
    first, which lets that assertion be reached either way.
    """
    store = await MessageStore.open(":memory:")
    try:
        ldap = _FakeLdap(
            {
                "jdoe": _principal("jdoe"),
                "nobody": replace(_principal("nobody"), directory_object_id=None),
            }
        )
        settings = _ad_settings(oidc_issuer="https://idp.test.invalid")
        service = AuthService(store, settings, ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        await _signed_in_ad_user(service, store, "jdoe")
        await _signed_in_ad_user(service, store, "nobody")
        jdoe = await store.get_user_by_username("jdoe")
        nobody = await store.get_user_by_username("nobody")
        assert jdoe is not None and jdoe.directory_object_id == _object_id_for("jdoe")
        assert nobody is not None and nobody.directory_object_id is None

        await service.bind_federated_subject(
            jdoe.id, "S-1-jdoe", expected_issuer=None, expected_subject=None, actor="admin"
        )
        refused = False
        try:
            await service.bind_federated_subject(
                nobody.id, "S-1-nobody", expected_issuer=None, expected_subject=None, actor="admin"
            )
        except DirectoryObjectIdMissing:
            refused = True
        # The bind ended jdoe's session, and the pass asks only about accounts that hold one.
        assert await _signed_in_ad_user(service, store, "jdoe") is not None

        ldap.probe_keys.clear()
        await service.reconcile_directory_sessions()

        bound = {u.username for u in await store.list_users() if u.oidc_subject is not None}
        # AC-5 ITSELF, and since BACKLOG #2434 more: no row at all was asked about by name. The
        # unbound id-less row is read as unkeyed unasked, and the bound row by its id.
        assert [key for key in ldap.probe_keys if key[0] == "username"] == []
        assert ldap.probe_keys == [("object_id", _object_id_for("jdoe"))]
        assert refused and bound == {"jdoe"}
    finally:
        await store.close()


async def test_ac5_a_bound_row_with_no_id_is_skipped_not_probed_by_name() -> None:
    """ADR 0184 AC-5 for the binding slice C does not reach (BACKLOG #2027).

    ``legacy`` is bound while carrying no id, the state a binding made before slice C is in; it is
    planted through the store, because the bind now refuses it. Its only directory key is its
    name, so the pass must not ask about it at all. It is skipped the way an account the pass cannot
    ask about is skipped: its session is left alone, not revoked, and the skip is audited once.

    Two controls share the pass. An id-bearing bound row is still probed by its id. An UNBOUND
    id-less row is not probed either, but unlike the bound one it is judged: it reads as
    unkeyed, strikes and is revoked (BACKLOG #2434), so the skip is the binding's alone.
    """
    store = await MessageStore.open(":memory:")
    try:
        ldap = _FakeLdap(
            {
                "jdoe": _principal("jdoe"),
                "nobody": replace(_principal("nobody"), directory_object_id=None),
                "legacy": replace(_principal("legacy"), directory_object_id=None),
            }
        )
        settings = _ad_settings(oidc_issuer="https://idp.test.invalid")
        service = AuthService(store, settings, ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        await _signed_in_ad_user(service, store, "jdoe")
        await _signed_in_ad_user(service, store, "nobody")
        await _signed_in_ad_user(service, store, "legacy")
        jdoe = await store.get_user_by_username("jdoe")
        legacy = await store.get_user_by_username("legacy")
        assert jdoe is not None and legacy is not None and legacy.directory_object_id is None
        await service.bind_federated_subject(
            jdoe.id, "S-1-jdoe", expected_issuer=None, expected_subject=None, actor="admin"
        )
        with pytest.raises(DirectoryObjectIdMissing):
            await service.bind_federated_subject(
                legacy.id, "S-1-legacy", expected_issuer=None, expected_subject=None, actor="admin"
            )
        assert (
            await store.set_user_federated_subject(
                legacy.id, "https://idp.test.invalid", "S-1-legacy"
            )
            is not None
        )
        # Each bind ended its account's session, so both sign in again, as bound accounts do.
        assert await _signed_in_ad_user(service, store, "jdoe") is not None
        token = await _signed_in_ad_user(service, store, "legacy")
        ldap.present.pop("legacy")  # gone from the directory: a name probe would strike it

        ldap.probe_keys.clear()
        nobody = await store.get_user_by_username("nobody")
        assert nobody is not None
        revoked: list[str] = []
        for _ in range(3):  # past the strike threshold, so a name probe would have revoked
            plan = await service.reconcile_directory_sessions()
            assert plan.aborted is None
            revoked += [r.user_id for r in plan.revocations]

        assert revoked == [nobody.id], "the bound id-less row was revoked, or the unbound one not"
        assert ("username", "legacy") not in ldap.probe_keys
        assert sorted(set(ldap.probe_keys)) == [("object_id", _object_id_for("jdoe"))]
        assert token is not None and await service.identity_for_token(token) is not None
        skipped = [
            json.loads(a["detail"])
            for a in await store.list_audit()
            if a["action"] == "auth.ad_reconcile_binding_unkeyed"
        ]
        assert skipped == [
            {"reason": "directory_object_id_missing", "user_id": legacy.id, "username": "legacy"}
        ], "the skip was not audited, or was audited on every pass"
    finally:
        await store.close()


async def test_a_pass_whose_only_candidate_is_a_bound_id_less_row_is_not_an_outage() -> None:
    """The skipped row is filtered before probing, not answered as UNAVAILABLE (BACKLOG #2027).

    As an UNAVAILABLE probe it would be the pass's only probe, and a pass whose every probe failed
    aborts as ``directory_unavailable`` and audits an outage the directory is not having.
    """
    store = await MessageStore.open(":memory:")
    try:
        ldap = _FakeLdap({"legacy": replace(_principal("legacy"), directory_object_id=None)})
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        await _signed_in_ad_user(service, store, "legacy")
        legacy = await store.get_user_by_username("legacy")
        assert legacy is not None
        assert (
            await store.set_user_federated_subject(
                legacy.id, "https://idp.test.invalid", "S-1-legacy"
            )
            is not None
        )
        # The bind ended the session above, so the bound row signs in again.
        assert await _signed_in_ad_user(service, store, "legacy") is not None
        ldap.probe_keys.clear()

        plan = await service.reconcile_directory_sessions()

        assert plan.aborted is None and plan.probed == 0
        assert ldap.probe_keys == []
        details = [
            json.loads(a["detail"])
            for a in await store.list_audit()
            if a["action"] == "auth.ad_reconcile_binding_unkeyed"
        ]
        assert [d["reason"] for d in details] == ["directory_object_id_missing"]
        assert not any(a["action"] == "auth.ad_reconcile_skipped" for a in await store.list_audit())
    finally:
        await store.close()


async def test_an_unkeyed_binding_is_reported_once_per_process_across_sign_ins() -> None:
    """The once-per-process mark survives a gap with no session, and ends with the binding.

    A mark kept only for signed-in rows would drop whenever the sessions lapse, and the account
    would be reported again on its next sign-in. After the unbind the row is ordinary again, so its
    mark goes, and the pass reads it as unkeyed unasked like any unbound id-less row (BACKLOG
    #2434).
    """
    store = await MessageStore.open(":memory:")
    try:
        ldap = _FakeLdap({"legacy": replace(_principal("legacy"), directory_object_id=None)})
        settings = _ad_settings(oidc_issuer="https://idp.test.invalid")
        service = AuthService(store, settings, ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        await _signed_in_ad_user(service, store, "legacy")
        legacy = await store.get_user_by_username("legacy")
        assert legacy is not None
        assert (
            await store.set_user_federated_subject(
                legacy.id, "https://idp.test.invalid", "S-1-legacy"
            )
            is not None
        )
        # The bind ended the session above, so the bound row signs in again.
        assert await _signed_in_ad_user(service, store, "legacy") is not None

        async def reported() -> int:
            return sum(
                a["action"] == "auth.ad_reconcile_binding_unkeyed" for a in await store.list_audit()
            )

        await service.reconcile_directory_sessions()
        await store.revoke_user_sessions(legacy.id, audit=no_audit_row)
        await service.reconcile_directory_sessions()  # no session: not a candidate at all
        assert await _signed_in_ad_user(service, store, "legacy") is not None
        await service.reconcile_directory_sessions()
        assert await reported() == 1, "the account was reported again after a sign-in"

        await service.unbind_federated_subject(
            legacy.id,
            expected_issuer="https://idp.test.invalid",
            expected_subject="S-1-legacy",
            actor="admin",
        )
        await _signed_in_ad_user(service, store, "legacy")
        ldap.probe_keys.clear()
        plan = await service.reconcile_directory_sessions()
        assert ldap.probe_keys == []
        assert plan.outcomes == {legacy.id: reconcile.ProbeOutcome.UNKEYED} and not plan.hold
        assert await reported() == 1
    finally:
        await store.close()


async def test_a_failed_skip_report_neither_stops_the_pass_nor_is_forgotten(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """The skip report runs after the pass's work, and is marked only once written (BACKLOG #2027).

    One failed audit write must not stop the probes of every other account, which is what a report
    made before probing would do on every pass while the write kept failing. And the failed report
    must be retried, not recorded as done.

    **Changed on purpose by BACKLOG #2137.** This test used to assert that the pass RAISED on the
    failed write. A pass that raises returns no plan, so the lifespan task raised no alert for the
    revocations it had already applied. The failure is now logged at ERROR, naming the action, and
    the pass returns. The retry half is unchanged.
    """
    store = await MessageStore.open(":memory:")
    try:
        ldap = _FakeLdap(
            {
                "jdoe": _principal("jdoe"),
                "legacy": replace(_principal("legacy"), directory_object_id=None),
            }
        )
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        await _signed_in_ad_user(service, store, "jdoe")
        await _signed_in_ad_user(service, store, "legacy")
        legacy = await store.get_user_by_username("legacy")
        assert legacy is not None
        assert (
            await store.set_user_federated_subject(
                legacy.id, "https://idp.test.invalid", "S-1-legacy"
            )
            is not None
        )
        # The bind ended the session above, so the bound row signs in again.
        assert await _signed_in_ad_user(service, store, "legacy") is not None
        real_record = store.record_audit

        async def failing(action: str, **kwargs: Any) -> None:
            if action == "auth.ad_reconcile_binding_unkeyed":
                raise sqlite3.OperationalError("synthetic: disk I/O error")
            await real_record(action, **kwargs)

        monkeypatch.setattr(store, "record_audit", failing)
        ldap.probe_keys.clear()
        with caplog.at_level(logging.ERROR, logger="messagefoundry.auth.service"):
            plan = await service.reconcile_directory_sessions()
        assert plan.aborted is None, "the failed report ended the pass"
        assert ldap.probe_keys == [("object_id", _object_id_for("jdoe"))], "the pass never probed"
        assert any(
            r.levelno == logging.ERROR and "auth.ad_reconcile_binding_unkeyed" in r.getMessage()
            for r in caplog.records
        ), "the failed write was not logged at ERROR with its action name"

        monkeypatch.setattr(store, "record_audit", real_record)
        await service.reconcile_directory_sessions()
        assert [
            a
            for a in await store.list_audit()
            if a["action"] == "auth.ad_reconcile_binding_unkeyed"
        ], "the failed report was marked done and never retried"
    finally:
        await store.close()


async def _two_unkeyed_bindings(store: MessageStore) -> AuthService:
    """Two signed-in accounts bound to a federated subject with no directory object id, beside one
    ordinary account, so a pass has two skip reports to write."""
    ldap = _FakeLdap(
        {
            "jdoe": _principal("jdoe"),
            "legacy1": replace(_principal("legacy1"), directory_object_id=None),
            "legacy2": replace(_principal("legacy2"), directory_object_id=None),
        }
    )
    service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
    await service.initialize()
    await _signed_in_ad_user(service, store, "jdoe")
    for name in ("legacy1", "legacy2"):
        await _signed_in_ad_user(service, store, name)
        user = await store.get_user_by_username(name)
        assert user is not None
        bound = await store.set_user_federated_subject(
            user.id, "https://idp.test.invalid", f"S-1-{name}"
        )
        assert bound is not None
        # The bind ended the session above, so the bound row signs in again.
        assert await _signed_in_ad_user(service, store, name) is not None
    return service


async def _reported(store: MessageStore) -> list[str]:
    return sorted(
        json.loads(a["detail"])["username"]
        for a in await store.list_audit()
        if a["action"] == "auth.ad_reconcile_binding_unkeyed"
    )


@pytest.mark.parametrize(
    "refusal",
    [
        sqlite3.OperationalError("synthetic: disk I/O error"),
        CipherError("synthetic: Transit down"),
        # aiosqlite's closed connection, raised before sqlite3 is reached (BACKLOG #3145 carry-over).
        ValueError("no active connection"),
    ],
    ids=["driver", "transit-mac", "closed-connection"],
)
async def test_a_refused_skip_report_logs_once_per_pass_and_tries_the_next_account_next(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, refusal: Exception
) -> None:
    """While the store refuses every write, the pass logs one ERROR per pass. Before BACKLOG #2137
    the first failure ended the pass; now the report stops at the first refusal, which also keeps
    a pool that times out each write to one timeout per pass. The
    account it refused goes last next pass, so the next account is tried. Both are reported once the
    store accepts the write. A Transit outage refuses like a driver error (ADR 0138), and so does a
    closed aiosqlite connection."""
    store = await MessageStore.open(":memory:")
    try:
        service = await _two_unkeyed_bindings(store)
        real_record = store.record_audit
        attempts: list[str] = []

        async def failing(action: str, **kwargs: Any) -> None:
            if action == "auth.ad_reconcile_binding_unkeyed":
                attempts.append(json.loads(kwargs["detail"])["username"])
                raise refusal
            await real_record(action, **kwargs)

        monkeypatch.setattr(store, "record_audit", failing)
        for _ in range(2):
            caplog.clear()
            with caplog.at_level(logging.WARNING, logger="messagefoundry.auth.service"):
                assert (await service.reconcile_directory_sessions()).aborted is None
            messages = [r.getMessage() for r in caplog.records]
            assert sum("auth.ad_reconcile_binding_unkeyed" in m for m in messages) == 1
            assert sum("carries a federated binding" in m for m in messages) == 1
        assert sorted(attempts) == ["legacy1", "legacy2"], "the refused account was tried first"

        monkeypatch.setattr(store, "record_audit", real_record)
        await service.reconcile_directory_sessions()
        assert await _reported(store) == ["legacy1", "legacy2"]
    finally:
        await store.close()


async def test_one_skip_report_the_store_keeps_refusing_does_not_starve_the_rest(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A refusal tied to one row: the account behind it goes last, so the others are reported on
    the next pass and only it is retried after them."""
    store = await MessageStore.open(":memory:")
    try:
        service = await _two_unkeyed_bindings(store)
        real_record = store.record_audit
        attempts: list[str] = []

        async def failing(action: str, **kwargs: Any) -> None:
            if action == "auth.ad_reconcile_binding_unkeyed":
                name = json.loads(kwargs["detail"])["username"]
                attempts.append(name)
                if name == attempts[0]:
                    raise sqlite3.OperationalError("synthetic: this row is refused")
            await real_record(action, **kwargs)

        monkeypatch.setattr(store, "record_audit", failing)
        await service.reconcile_directory_sessions()
        await service.reconcile_directory_sessions()
        refused = attempts[0]
        assert await _reported(store) == sorted({"legacy1", "legacy2"} - {refused})
        assert attempts == [refused, *sorted({"legacy1", "legacy2"} - {refused}), refused]
    finally:
        await store.close()


async def test_two_skip_reports_the_store_keeps_refusing_take_turns(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Both accounts stay refused. Once both have been refused, the one refused longest ago goes
    first, so neither is starved: list order alone would retry the same account every pass."""
    store = await MessageStore.open(":memory:")
    try:
        service = await _two_unkeyed_bindings(store)
        real_record = store.record_audit
        attempts: list[str] = []

        async def failing(action: str, **kwargs: Any) -> None:
            if action == "auth.ad_reconcile_binding_unkeyed":
                attempts.append(json.loads(kwargs["detail"])["username"])
                raise sqlite3.OperationalError("synthetic: these rows are refused")
            await real_record(action, **kwargs)

        monkeypatch.setattr(store, "record_audit", failing)
        for _ in range(6):
            await service.reconcile_directory_sessions()
        first, second = attempts[:2]
        assert {first, second} == {"legacy1", "legacy2"}
        assert attempts == [first, second] * 3, "one refused account starved the other"
    finally:
        await store.close()


@pytest.mark.parametrize("defect", [NotImplementedError, RecursionError, sqlite3.ProgrammingError])
async def test_a_defect_in_a_reconciler_audit_write_is_raised_not_passed_over(
    monkeypatch: pytest.MonkeyPatch, defect: type[Exception]
) -> None:
    """BACKLOG #2137. The catch keeps ``RuntimeError`` because the store raises
    it for its own refusals. Its two subclasses that mean a defect in the code, not a refused write,
    still end the pass, and so does a bad statement on SQLite."""
    store = await MessageStore.open(":memory:")
    try:
        service = await _two_unkeyed_bindings(store)
        real_record = store.record_audit

        async def broken(action: str, **kwargs: Any) -> None:
            if action == "auth.ad_reconcile_binding_unkeyed":
                raise defect("synthetic defect")
            await real_record(action, **kwargs)

        monkeypatch.setattr(store, "record_audit", broken)
        with pytest.raises(defect):
            await service.reconcile_directory_sessions()
    finally:
        await store.close()


async def test_a_genuinely_absent_account_is_still_revoked_under_the_id_keyed_probe() -> None:
    """THE CONTROL ON THE FIX. Re-keying the probe must not disarm the security control it sits in.

    A fix that made every probe resolve -- by falling back to the name, or by treating a miss as
    PRESENT -- would pass every rename assertion above and quietly end ADR 0079 mechanism 2, so an AD
    disable would no longer terminate a live session inside one interval. This is the arm that fails
    if that happens, and it is the same shape as
    ``test_disabled_account_is_revoked_after_the_configured_strikes`` with the id-keyed probe named.
    """
    store = await MessageStore.open(":memory:")
    try:
        ldap = _FakeLdap({"jdoe": _principal("jdoe")})
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        token = await _signed_in_ad_user(service, store, "jdoe")
        assert token is not None

        ldap.present.clear()  # disabled in AD: the id resolves to nothing either

        assert (await service.reconcile_directory_sessions()).revocations == ()  # strike 1
        plan = await service.reconcile_directory_sessions()
        assert [r.username for r in plan.revocations] == ["jdoe"]
        assert await service.identity_for_token(token) is None
    finally:
        await store.close()


async def test_an_aborted_pass_applies_no_rename() -> None:
    """The plan-then-apply invariant covers renames too: an aborted pass writes nothing at all.

    The breaker exists because a mass ABSENT reading is indistinguishable from a bad search base. A
    pass that aborted its revocations but still wrote its renames would be applying half a plan built
    from evidence it had just decided not to trust.

    ``ad_session_recheck_strikes = 1`` so the abort and the rename land on the SAME pass. At the
    default of 2 the first pass revokes nothing, does not abort, and legitimately applies the rename --
    which is correct behaviour and tests nothing about the abort.
    """
    store = await MessageStore.open(":memory:")
    try:
        names = [f"u{i}" for i in range(8)]
        ldap = _FakeLdap({n: _principal(n) for n in names})
        settings = _ad_settings(ad_session_recheck_strikes=1)
        service = AuthService(store, settings, ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        for n in names:
            await _signed_in_ad_user(service, store, n)

        # One account is renamed; every other account vanishes, which trips the breaker.
        ldap.present = {"u0-married": _principal("u0-married", object_id=_object_id_for("u0"))}
        plan = await service.reconcile_directory_sessions()
        assert plan.aborted == "mass_revoke_breaker"
        assert plan.renames == ()

        assert await store.get_user_by_username("u0") is not None, "an aborted pass wrote a rename"
        assert await store.get_user_by_username("u0-married") is None
    finally:
        await store.close()


async def test_a_rename_onto_a_name_another_row_holds_leaves_both_rows_alone() -> None:
    """``username`` is NOT NULL UNIQUE, so the reconciler cannot force a rename onto a taken name.

    This is BACKLOG #1471's recycle case arriving through the reconciler: a **departed** operator's
    MessageFoundry row was never deleted and still holds the name, and the directory has since given
    that name to somebody else, who is now renamed into it. The stale row holds no live session, so it
    is not even a candidate this pass -- the collision is with the store, not with the probe set.

    The refusal is audited and costs the renamed person nothing: they were identified by their
    immutable id, so the probe found them PRESENT and their sessions and roles are untouched. Only the
    display label stays stale, which is a display defect rather than a lockout.

    **The login path never reaches this branch**, because ``_complete_ad_login``'s #1471 conflict guard
    refuses first -- see the matching test in ``tests/test_ad_directory_identity.py``. The reconciler
    has no such guard, because it probes an account it has already identified, which is why the branch
    exists and is covered here.
    """
    store = await MessageStore.open(":memory:")
    try:
        ldap = _FakeLdap({"jdoe": _principal("jdoe")})
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        token = await _signed_in_ad_user(service, store, "jdoe")
        jdoe = await store.get_user_by_username("jdoe")
        assert jdoe is not None
        # The departed operator's row: still in the store, holding the name, with no live session.
        await store.create_user(
            user_id="departed-row",
            username="jbloggs",
            auth_provider="ad",
            password_generated=False,
            audits=(),
        )

        # The directory renames jdoe onto the departed operator's name.
        ldap.present = {"jbloggs": _principal("jbloggs", object_id=_object_id_for("jdoe"))}
        plan = await service.reconcile_directory_sessions()
        assert plan.aborted is None
        assert plan.revocations == (), "a name collision must not revoke anybody"
        assert [(r.old_username, r.new_username) for r in plan.renames] == [("jdoe", "jbloggs")]

        # jdoe keeps its row, its id and its session; only the label stayed behind.
        still_jdoe = await store.get_user_by_directory_object_id(_object_id_for("jdoe"))
        assert still_jdoe is not None and still_jdoe.id == jdoe.id
        assert still_jdoe.username == "jdoe", "the refresh forced a name another row holds"
        assert await service.identity_for_token(token) is not None
        # The departed row is untouched.
        departed = await store.get_user_by_username("jbloggs")
        assert departed is not None and departed.id == "departed-row"
        audit = await store.list_audit()
        assert any(a["action"] == "auth.ad_username_refresh_conflict" for a in audit)
    finally:
        await store.close()


class _CapturingNotifier:
    """Collects the out-of-band security notices a pass sends, so a test can read WHO they named.

    The engine's notifier is ``None`` unless alerts are configured, and a swallowed notification is
    indistinguishable from one that named the wrong account -- which is exactly the failure under
    test here.
    """

    def __init__(self) -> None:
        self.sent: list[Any] = []

    async def notify(self, event: Any) -> bool:
        self.sent.append(event)
        return True


async def test_a_rename_and_a_role_change_in_one_pass_record_one_consistent_name() -> None:
    """The apply ORDER, pinned: revocations run before renames, so one pass names an account once.

    ``_apply_reconcile_revocation`` audits with the name the PLAN captured and notifies with the name
    it RE-READS from the row. Those are the same string only while nothing has renamed the row in
    between -- so applying renames first would put the OLD name in the audit row and the NEW one in
    the security notice, for the same account, in the same pass.

    It is reachable whenever a directory renames an account and changes its group membership together,
    which is one administrative action at many sites (a marriage, a transfer between departments).
    Both records are read by a human reconstructing what happened to one person, and two names is
    exactly the evidence that makes that reconstruction wrong.

    The rename still lands on this pass -- only its position moved.
    """
    store = await MessageStore.open(":memory:")
    try:
        ldap = _FakeLdap({"jdoe": _principal("jdoe", "cn=mf-admins,dc=test,dc=invalid")})
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        notifier = _CapturingNotifier()
        service._security_notifier = notifier
        await service.initialize()
        await service.set_ad_group_map([("cn=mf-admins,dc=test,dc=invalid", "operator")], actor="t")
        token = await _signed_in_ad_user(service, store, "jdoe")
        assert token is not None
        before = await store.get_user_by_username("jdoe")
        assert before is not None and await store.get_user_role_ids(before.id) != []

        # One directory action: renamed AND dropped out of the role-granting group.
        ldap.present = {
            "jdoe-married": _principal("jdoe-married", object_id=_object_id_for("jdoe"))
        }
        plan = await service.reconcile_directory_sessions()
        assert [(r.username, r.reason) for r in plan.revocations] == [("jdoe", "roles_changed")]
        assert [(r.old_username, r.new_username) for r in plan.renames] == [
            ("jdoe", "jdoe-married")
        ]

        revoked = [a for a in await store.list_audit() if a["action"] == "auth.ad_session_revoked"]
        assert len(revoked) == 1
        # THE ASSERTION THIS TEST EXISTS FOR: the audit row and the notice agree. Both say the name
        # the account had when the pass began, because the rename had not been applied yet.
        assert revoked[0]["actor"] == "jdoe"
        # Every notice this pass sent names the SAME account the audit row named. A count is the
        # wrong instrument here -- the login and the group-map change send their own notices, and
        # asserting "exactly one" would fail for a reason that has nothing to do with the ordering.
        #
        # The rename's own notice (BACKLOG #2017) is paired with the rename's own audit row, not with
        # the revocation's, so it is checked against that row below rather than excluded silently.
        renames = [e for e in notifier.sent if e.event_type == USERNAME_CHANGED]
        assert {e.username for e in notifier.sent if e not in renames} == {"jdoe"}, (
            "a security notice named a different account than the audit row"
        )
        refreshed = [
            a for a in await store.list_audit() if a["action"] == "auth.ad_username_refreshed"
        ]
        assert [e.username for e in renames] == [a["actor"] for a in refreshed] == ["jdoe-married"]

        # And the rename still landed on this same pass.
        after = await store.get_user(before.id)
        assert after is not None and after.username == "jdoe-married"
    finally:
        await store.close()


# --- BACKLOG #1532: the residual race the store's in-statement guard cannot close ------------------


def _driver_integrity_errors() -> list[tuple[str, Exception]]:
    """One real integrity exception per installed backend driver, for the absorb's MRO predicate.

    **Constructed from the ACTUAL driver classes, never a stand-in.** The predicate is a string test
    over the MRO, so a hand-rolled `class FakeIntegrityError(Exception)` would pass it by virtue of
    its own name and prove nothing about asyncpg or pyodbc. Missing extras are skipped rather than
    faked -- a skipped arm is honest, a faked one is a green that means nothing.
    """
    out: list[tuple[str, Exception]] = [("sqlite3", sqlite3.IntegrityError("dup"))]
    try:
        import asyncpg

        # THE ONE THAT MATTERS. asyncpg's hierarchy contains NO class named `IntegrityError` -- it is
        # UniqueViolationError -> IntegrityConstraintViolationError -> PostgresError. A predicate
        # tightened from "Integrity" to "IntegrityError" would miss PostgreSQL, which is the backend
        # where the race was measured firing 60% of contended pairs.
        out.append(("asyncpg", asyncpg.UniqueViolationError("dup")))
    except ImportError:  # pragma: no cover - the postgres extra is not installed
        pass
    try:
        import pyodbc

        out.append(("pyodbc", pyodbc.IntegrityError("23000", "dup")))
    except ImportError:  # pragma: no cover - the sqlserver extra is not installed
        pass
    return out


@pytest.mark.parametrize(
    ("driver", "error"), _driver_integrity_errors(), ids=lambda v: v if isinstance(v, str) else ""
)
async def test_every_backend_integrity_class_is_absorbed(driver: str, error: Exception) -> None:
    """The absorb's predicate, against EVERY installed driver's real integrity class.

    The handler tests `"Integrity" in mro or "UniqueViolation" in mro`. Those two strings were chosen
    from measurement, not taste, and the choice is invisible in the code: `"IntegrityError"` reads
    like the obvious tightening and would silently drop PostgreSQL. This is the arm that reddens if
    anyone makes it.

    It matters beyond this method: the same two strings are the predicate at the ADR 0068 section 4
    duplicate-label race and the BACKLOG #1256 federated-subject bind, so a tightening "fix" applied
    across all three would break PostgreSQL coverage at every one of them.
    """
    store = await MessageStore.open(":memory:")
    try:
        ldap = _FakeLdap({"jdoe": _principal("jdoe")})
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        token = await _signed_in_ad_user(service, store, "jdoe")
        assert token is not None

        async def _raise_driver_error(*a: object, **kw: object) -> bool:
            await store.create_user(
                user_id="winner",
                username="jbloggs",
                auth_provider="ad",
                password_generated=False,
                audits=(),
            )
            raise error

        store.set_user_username = _raise_driver_error  # type: ignore[method-assign]

        ldap.present = {"jbloggs": _principal("jbloggs", object_id=_object_id_for("jdoe"))}
        plan = await service.reconcile_directory_sessions()

        assert plan.aborted is None, f"{driver}'s integrity class was not absorbed"
        assert await service.identity_for_token(token) is not None
        rows = [
            a
            for a in await store.list_audit()
            if a["action"] == "auth.ad_username_refresh_conflict"
        ]
        assert len(rows) == 1 and json.loads(rows[0]["detail"])["detected"] == "write_race"
    finally:
        await store.close()


async def test_a_lost_username_race_is_absorbed_and_does_not_kill_the_pass() -> None:
    """The store guard NARROWS the check-then-act window; it does not close it, so this absorbs it.

    **Measured on live PostgreSQL 16 by another session, not reasoned about here.** Under READ
    COMMITTED the guard's ``NOT EXISTS`` subquery evaluates against the snapshot at its own statement
    start, so it cannot see a concurrent UNCOMMITTED claim on the same name: the guard passes, the
    write blocks on ``UNIQUE(username)``, and it raises the moment the other transaction commits. An
    earlier version of this code claimed a single statement made that impossible, in five separate
    comments. It does not -- a statement is atomic against COMMITTED data, which is weaker.

    **Why absorbing it matters more here than at the two sibling sites.** ADR 0068 section 4's
    duplicate-label race and BACKLOG #1256's federated-subject bind each cost ONE request a 500. This
    caller is the reconciler's apply loop, so an unabsorbed integrity error aborts the whole pass --
    and every OTHER account's revocation in it. A cosmetic label collision would become a missed
    directory disable, which is the security control this subsystem exists to provide.

    The raise is a REAL ``sqlite3.IntegrityError``, so the MRO-by-name test in the handler is
    exercised against a genuine integrity class rather than a stand-in that happens to match.
    """
    store = await MessageStore.open(":memory:")
    try:
        ldap = _FakeLdap({"jdoe": _principal("jdoe")})
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        token = await _signed_in_ad_user(service, store, "jdoe")
        assert token is not None
        jdoe = await store.get_user_by_username("jdoe")
        assert jdoe is not None

        # THE INTERLEAVE, modelled where it actually happens: the holder must NOT exist when the
        # caller's pre-check runs, and must exist by the time the write lands. Creating it up front
        # instead makes the pre-check fire and the write path is never reached -- which is how the
        # first draft of this test passed for the wrong reason.
        async def _raise_integrity(*a: object, **kw: object) -> bool:
            await store.create_user(
                user_id="winner",
                username="jbloggs",
                auth_provider="ad",
                password_generated=False,
                audits=(),
            )
            raise sqlite3.IntegrityError("UNIQUE constraint failed: users.username")

        store.set_user_username = _raise_integrity  # type: ignore[method-assign]

        ldap.present = {"jbloggs": _principal("jbloggs", object_id=_object_id_for("jdoe"))}
        plan = await service.reconcile_directory_sessions()

        # THE PASS SURVIVED. This is the assertion the whole absorb exists for.
        assert plan.aborted is None
        assert plan.revocations == ()
        assert [(r.old_username, r.new_username) for r in plan.renames] == [("jdoe", "jbloggs")]

        # The renamed account is untouched: same row, same session, stale label only.
        still = await store.get_user(jdoe.id)
        assert still is not None and still.username == "jdoe"
        assert await service.identity_for_token(token) is not None

        # Audited as the SAME outcome the pre-check produces, with the discriminator recorded.
        rows = [
            a
            for a in await store.list_audit()
            if a["action"] == "auth.ad_username_refresh_conflict"
        ]
        assert len(rows) == 1
        detail = json.loads(rows[0]["detail"])
        assert detail["detected"] == "write_race"
        assert detail["held_by_user_id"] == "winner", "the audit did not name the race winner"
    finally:
        await store.close()


async def test_a_store_fault_that_is_not_an_integrity_violation_still_propagates() -> None:
    """THE NEGATIVE CONTROL on the absorb, and without it the handler is a bare except.

    Swallowing every exception from the write would turn a real store fault -- a closed connection, a
    disk error, a driver bug -- into a silent no-op that audits `refresh_conflict` and reports a
    healthy pass. The MRO test is what keeps the absorb narrow, and this is the arm that fails if
    someone widens it.
    """
    store = await MessageStore.open(":memory:")
    try:
        ldap = _FakeLdap({"jdoe": _principal("jdoe")})
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        await _signed_in_ad_user(service, store, "jdoe")

        async def _raise_other(*a: object, **kw: object) -> bool:
            raise RuntimeError("synthetic: the store connection died")

        store.set_user_username = _raise_other  # type: ignore[method-assign]

        ldap.present = {
            "jdoe-married": _principal("jdoe-married", object_id=_object_id_for("jdoe"))
        }
        with pytest.raises(RuntimeError, match="the store connection died"):
            await service.reconcile_directory_sessions()
    finally:
        await store.close()


async def test_a_name_keyed_probe_never_plans_a_rename() -> None:
    """A NAME-keyed probe must not report a rename, because its question can name another principal.

    **This is a takeover, not a tidiness rule.** On the residual path -- a directory whose
    ``objectGUID`` the bind account cannot read, so every row is unbound -- ``_find_user`` searches
    ``(|(sAMAccountName=<name>)(userPrincipalName=<name>@<domain>))`` and takes ``entries[0]``. An
    account that can set its own ``userPrincipalName`` to the victim's ``<name>@<domain>`` matches the
    same filter, so on a pass where the directory returns that entry first the probe reports the
    ATTACKER's ``sAMAccountName`` as this row's new name.

    Without this gate the refresh would write that name onto the victim's row -- moving the only key
    an unbound login path has onto the attacker's label. The attacker's next sign-in then resolves to
    the victim's ``user_id``: both ids are NULL, so BACKLOG #1471's conflict guard compares ``None``
    to ``None``, passes, and hands over the victim's uploaded files, quota and saved presets. That is
    the privilege transfer #1471 exists to close, arriving on the rows #1471 could not bind.

    The UPN ambiguity is older than #1532 and is not fixed here. What #1532 must not do is make the
    wrong answer PERSISTENT, so an unbound row is left on genuinely unchanged behaviour.
    """
    store = await MessageStore.open(":memory:")
    try:
        # Unbound: the directory returns no readable objectGUID, so the row carries none.
        ldap = _FakeLdap({"jdoe": replace(_principal("jdoe"), directory_object_id=None)})
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        token = await _signed_in_ad_user(service, store, "jdoe")
        assert token is not None
        victim = await store.get_user_by_username("jdoe")
        assert victim is not None and victim.directory_object_id is None

        # The name-keyed probe now resolves to a DIFFERENT principal -- what a UPN collision does.
        ldap.present = {"jdoe": replace(_principal("mallory"), directory_object_id=None)}
        plan = await service.reconcile_directory_sessions()

        assert plan.renames == (), "a name-keyed probe planned a rename"
        still = await store.get_user(victim.id)
        assert still is not None and still.username == "jdoe", (
            "the victim's row took the name the ambiguous probe reported"
        )
    finally:
        await store.close()


async def test_an_unchanged_name_plans_no_rename() -> None:
    """THE MUST-NOT-FIRE ARM. Every other rename test asserts a refresh HAPPENED.

    Without this, an implementation that planned a `UsernameRefresh` on every PRESENT probe -- whether
    or not the name moved -- would pass all of them, and would write to `users.username` once per
    account per pass forever, audit `auth.ad_username_refreshed` every 300 seconds per signed-in user,
    and bury any real rename in the noise. A control that fires on everything reports nothing.
    """
    store = await MessageStore.open(":memory:")
    try:
        ldap = _FakeLdap({"jdoe": _principal("jdoe")})
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        await _signed_in_ad_user(service, store, "jdoe")

        for _ in range(3):  # the directory says the same name every pass
            plan = await service.reconcile_directory_sessions()
            assert plan.renames == (), "an unchanged name planned a refresh"

        assert not [
            a for a in await store.list_audit() if a["action"] == "auth.ad_username_refreshed"
        ], "an unchanged name audited a refresh"
    finally:
        await store.close()


# --- BACKLOG #2017: the holder is told of a directory rename (ASVS 6.3.7) --------------------------


async def _renamed_service(
    keyed_path: Path | None = None,
) -> tuple[MessageStore, _FakeLdap, AuthService, _CapturingNotifier, str]:
    """A signed-in ``jdoe`` with a known notification address and a capturing notifier, and the
    directory already renaming it to ``jdoe-married`` for the next pass. Returns the row's id.
    With ``keyed_path`` the store is a keyed file there, so every user read checks its seal."""
    if keyed_path is None:
        store = await MessageStore.open(":memory:")
    else:
        store = await MessageStore.open(
            keyed_path, cipher=make_cipher(generate_key(), write_v2=True)
        )
    try:
        ldap = _FakeLdap({"jdoe": _principal("jdoe")})
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        notifier = _CapturingNotifier()
        service._security_notifier = notifier
        await service.initialize()
        await _signed_in_ad_user(service, store, "jdoe")
        jdoe = await store.get_user_by_username("jdoe")
        assert jdoe is not None
        # Set explicitly, so the address assertion below cannot pass on whatever the birth chose.
        await store.set_user_notify_email(jdoe.id, email="holder@example.org")
        ldap.present = {
            "jdoe-married": _principal("jdoe-married", object_id=_object_id_for("jdoe"))
        }
    except BaseException:
        await store.close()
        raise
    return store, ldap, service, notifier, jdoe.id


async def test_a_reconciled_rename_sends_the_holder_one_notice_naming_both_names() -> None:
    """ASVS 6.3.7 names username changes. The refresh already audited one; the holder was not told.

    Exactly one notice, to the engine-owned ``notify_email``, carrying the old and the new name. Its
    ``username`` is the NEW name, the same account its ``auth.ad_username_refreshed`` row names.
    """
    store, _ldap, service, notifier, user_id = await _renamed_service()
    try:
        plan = await service.reconcile_directory_sessions()
        assert [(r.old_username, r.new_username) for r in plan.renames] == [
            ("jdoe", "jdoe-married")
        ]
        after = await store.get_user(user_id)
        assert after is not None and after.username == "jdoe-married"

        [notice] = [e for e in notifier.sent if e.event_type == USERNAME_CHANGED]
        assert notice.email == "holder@example.org"
        assert notice.username == "jdoe-married"
        assert notice.detail == {
            "old_username": "jdoe",
            "new_username": "jdoe-married",
            "source": "directory",
        }
    finally:
        await store.close()


@pytest.mark.parametrize("shape", ["pre_check", "write_race", "write_noop", "row_gone"])
async def test_a_rename_that_writes_nothing_sends_no_notice(shape: str) -> None:
    """THE MUST-NOT-FIRE ARM. A refresh that loses to another row writes nothing, so it must not
    tell the holder their name changed: that would be a false statement in a security notice.

    One case per way the refresh refuses. ``pre_check``: the name is already held. ``write_race``:
    another writer claims it between the check and the write, which raises. ``write_noop``: the
    store's guard holds and the write matches no row, which raises nothing and is caught only by the
    re-read after the write returns ``False``. ``row_gone``: the row is deleted before the write
    lands. Each is asserted to have refused, so none passes by never reaching the branch.
    """
    store, _ldap, service, notifier, user_id = await _renamed_service()
    try:
        if shape == "pre_check":
            await store.create_user(
                user_id="holder-row",
                username="jdoe-married",
                auth_provider="ad",
                password_generated=False,
                audits=(),
            )
        elif shape == "write_race":

            async def _lose(*a: object, **kw: object) -> bool:
                await store.create_user(
                    user_id="winner",
                    username="jdoe-married",
                    auth_provider="ad",
                    password_generated=False,
                    audits=(),
                )
                raise sqlite3.IntegrityError("UNIQUE constraint failed: users.username")

            store.set_user_username = _lose  # type: ignore[method-assign]
        elif shape == "write_noop":

            async def _match_nothing(*a: object, **kw: object) -> bool:
                # Another row took the name after the pre-check, and the store's guard held.
                await store.create_user(
                    user_id="squatter",
                    username="jdoe-married",
                    auth_provider="ad",
                    password_generated=False,
                    audits=(),
                )
                return False

            store.set_user_username = _match_nothing  # type: ignore[method-assign]
        else:
            delete_user = store.delete_user

            async def _row_deleted(*a: object, **kw: object) -> bool:
                await delete_user(user_id)
                return False

            store.set_user_username = _row_deleted  # type: ignore[method-assign]

        plan = await service.reconcile_directory_sessions()
        assert plan.aborted is None

        still = await store.get_user(user_id)
        if shape == "row_gone":
            assert still is None
        else:
            assert still is not None and still.username == "jdoe"
        [conflict] = [
            a
            for a in await store.list_audit()
            if a["action"] == "auth.ad_username_refresh_conflict"
        ]
        assert json.loads(conflict["detail"])["detected"] == shape
        if shape == "write_noop":
            # The operator has to remove the holder, so the audit names it (BACKLOG #2290).
            assert json.loads(conflict["detail"])["held_by_user_id"] == "squatter"
        assert not [e for e in notifier.sent if e.event_type == USERNAME_CHANGED], (
            f"a {shape} refresh wrote nothing and still told the holder their name changed"
        )
    finally:
        await store.close()


async def test_a_rename_already_applied_by_another_caller_is_not_told_twice(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The reconciler plans a rename, a directory sign-in applies it first, then the plan applies.

    The pre-read finds the new name already in place and returns before any write, so the holder
    gets no second notice and the audit no second ``auth.ad_username_refreshed`` row. This is the
    case in sequence. When both refreshes read the old name at once, the store's compare-and-set
    stops the second one instead (BACKLOG #2290,
    ``test_two_refreshes_of_one_rename_at_once_write_audit_and_notify_once``).
    Driven on the method directly, with ``held`` set as the reconciler reads it, so the sign-in
    lands exactly between the plan and the apply.
    """
    store, _ldap, service, notifier, user_id = await _renamed_service()
    try:
        await store.set_user_username(
            user_id, "jdoe-married", expected_username="jdoe", audits=()
        )  # the sign-in got there first
        held = await store.get_user_by_username("jdoe-married")
        assert held is not None and held.id == user_id

        caplog.set_level(logging.INFO, logger="messagefoundry.auth.service")
        await service._refresh_cached_username(
            user_id=user_id,
            old_username="jdoe",
            new_username="jdoe-married",
            held=held,
            from_plan=True,
            audit_soft=True,
        )

        assert not [e for e in notifier.sent if e.event_type == USERNAME_CHANGED]
        assert not [
            a for a in await store.list_audit() if a["action"] == "auth.ad_username_refreshed"
        ]
        # BACKLOG #2291: the skip says why at INFO, so it is visible without reading as a fault.
        skipped = [
            r
            for r in caplog.records
            if r.name == "messagefoundry.auth.service" and "BACKLOG #2291" in r.getMessage()
        ]
        assert [r.levelno for r in skipped] == [logging.INFO], "the skipped rename was silent"
    finally:
        await store.close()


async def _rename_audits(store: MessageStore) -> list[aiosqlite.Row]:
    """Every audit row a rename refresh writes, success or refusal."""
    return [
        a
        for action in ("auth.ad_username_refreshed", "auth.ad_username_refresh_conflict")
        for a in await store.list_audit(action=action, limit=10_000)
    ]


async def test_a_stale_plan_does_not_overwrite_a_newer_sign_in_rename(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """BACKLOG #3069. The reconciler plans ``jdoe`` -> ``jdoe-married``; before the plan applies, a
    directory sign-in renames the row to the newer ``jdoe-remarried``; then the plan applies.

    The newer name stays. The stale plan writes nothing, audits nothing and tells nobody, and says
    why at INFO. Driven through the real pass: the hook is the ``held`` read the pass makes just
    before it applies each rename, which is the last point between its plan and its apply. Before
    #3069 the compare-and-set compared on the name just read, so it matched ``jdoe-remarried`` and
    wrote the plan's older name over it.
    """
    store, _ldap, service, notifier, user_id = await _renamed_service()
    try:
        load_by_name = service._load_user_by_username
        signed_in: list[str] = []

        async def _sign_in_renames_first(username: str) -> VerifiedUser | None:
            if username == "jdoe-married" and not signed_in:
                signed_in.append(username)
                assert await store.set_user_username(
                    user_id, "jdoe-remarried", expected_username="jdoe", audits=()
                )
            return await load_by_name(username)

        service._load_user_by_username = _sign_in_renames_first  # type: ignore[method-assign]
        caplog.set_level(logging.INFO, logger="messagefoundry.auth.service")
        caplog.clear()  # only the pass's own records, not the sign-in setup's

        plan = await service.reconcile_directory_sessions()

        assert [(r.old_username, r.new_username) for r in plan.renames] == [
            ("jdoe", "jdoe-married")
        ]
        assert signed_in, "the sign-in rename never ran between the plan and the apply"
        after = await store.get_user(user_id)
        assert after is not None and after.username == "jdoe-remarried", (
            "a stale reconciler plan overwrote a newer sign-in rename"
        )
        assert not await _rename_audits(store), "a stale plan that wrote nothing still audited"
        assert not [e for e in notifier.sent if e.event_type == USERNAME_CHANGED]
        skipped = [
            r
            for r in caplog.records
            if r.name == "messagefoundry.auth.service" and "BACKLOG #3069" in r.getMessage()
        ]
        assert [r.levelno for r in skipped] == [logging.INFO], "the skipped stale plan was silent"
    finally:
        await store.close()


async def test_a_sign_in_rename_is_not_skipped_when_a_pass_wrote_an_older_name_first() -> None:
    """BACKLOG #3069, the other caller. A pass applies its plan ``jdoe`` -> ``jdoe-married`` between
    a sign-in's read of the row (still ``jdoe``) and its refresh, which carries the directory's
    newer ``jdoe-remarried``. The sign-in's name comes from the bind it just made, so it wins: the
    stale-plan skip is the reconciler's alone, and the login writes, audits and notifies once."""
    store, _ldap, service, notifier, user_id = await _renamed_service()
    try:
        assert await store.set_user_username(
            user_id, "jdoe-married", expected_username="jdoe", audits=()
        )

        await service._refresh_cached_username(
            user_id=user_id,
            old_username="jdoe",
            new_username="jdoe-remarried",
            held=None,
            from_plan=False,
            audit_soft=False,
        )

        after = await store.get_user(user_id)
        assert after is not None and after.username == "jdoe-remarried", (
            "a sign-in's current directory name lost to an older name a pass wrote"
        )
        [refreshed] = [
            a for a in await _rename_audits(store) if a["action"] == "auth.ad_username_refreshed"
        ]
        assert refreshed["actor"] == "jdoe-remarried"
        [notice] = [e for e in notifier.sent if e.event_type == USERNAME_CHANGED]
        assert notice.detail["old_username"] == "jdoe-married"
    finally:
        await store.close()


async def test_a_stale_plan_is_skipped_not_filed_as_a_conflict_when_another_row_holds_the_name(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """BACKLOG #3069, the ordering half: the stale-plan skip runs BEFORE the ``held`` pre-check.

    The row was renamed to ``jdoe-remarried`` after the plan, and another row now holds the plan's
    ``jdoe-married``. The plan has no current claim on the row, so a conflict audit and a lockout
    warning would both be false. Driven on the method directly, so ``held`` can name the other row.
    """
    store, _ldap, service, notifier, user_id = await _renamed_service()
    try:
        assert await store.set_user_username(
            user_id, "jdoe-remarried", expected_username="jdoe", audits=()
        )
        await store.create_user(
            user_id="holder-row",
            username="jdoe-married",
            auth_provider="ad",
            password_generated=False,
            audits=(),
        )
        held = await store.get_user_by_username("jdoe-married")
        assert held is not None and held.id == "holder-row"
        caplog.set_level(logging.INFO, logger="messagefoundry.auth.service")
        caplog.clear()

        await service._refresh_cached_username(
            user_id=user_id,
            old_username="jdoe",
            new_username="jdoe-married",
            held=held,
            from_plan=True,
            audit_soft=True,
        )

        after = await store.get_user(user_id)
        assert after is not None and after.username == "jdoe-remarried"
        assert not await _rename_audits(store), "a stale plan was audited"
        assert not [e for e in notifier.sent if e.event_type == USERNAME_CHANGED]
        assert_capture_sees(caplog, "messagefoundry.auth.service")
        assert not [r for r in caplog.records if r.levelno >= logging.WARNING], (
            "a stale plan warned of a lockout"
        )
    finally:
        await store.close()


async def test_a_row_deleted_before_the_apply_is_refused_without_a_write_or_a_notice() -> None:
    """The ``row_gone`` case in the parametrized test deletes the row DURING the write, after the
    pre-read. This one deletes it between the plan and the apply, so the pre-read finds nothing: the
    refresh refuses as ``row_gone``, never calls the write, and tells nobody."""
    store, _ldap, service, notifier, user_id = await _renamed_service()
    try:
        await store.delete_user(user_id)
        writes: list[object] = []

        async def _record_write(*a: object, **kw: object) -> bool:
            writes.append(a)
            return True

        store.set_user_username = _record_write  # type: ignore[method-assign]

        await service._refresh_cached_username(
            user_id=user_id,
            old_username="jdoe",
            new_username="jdoe-married",
            held=None,
            from_plan=True,
            audit_soft=True,
        )

        assert writes == [], "the refresh wrote to a row it had just read as gone"
        [conflict] = [
            a
            for a in await store.list_audit()
            if a["action"] == "auth.ad_username_refresh_conflict"
        ]
        assert json.loads(conflict["detail"])["detected"] == "row_gone"
        # No row is left to hold a name, so the caller's is the last one known (BACKLOG #2291).
        assert conflict["actor"] == "jdoe"
        assert not [e for e in notifier.sent if e.event_type == USERNAME_CHANGED]
    finally:
        await store.close()


@pytest.mark.parametrize("shape", ["pre_check", "write_race", "write_noop", "row_gone"])
async def test_a_refused_rename_is_audited_under_the_name_the_row_holds(shape: str) -> None:
    """BACKLOG #2291. Every refusal is audited under the name the row holds, as the refresh read it,
    so the audit names an account an operator can find.

    The row is renamed to ``jdoe-interim`` first and the refresh is passed the stale ``jdoe``,
    driven with ``from_plan=False``: since BACKLOG #3069 the reconciler skips that shape before
    any refusal, so on its path the two names agree and the actor check could not tell them apart.
    One case per way the refresh refuses after it has read the row; each is asserted to have
    refused, so none passes by never reaching the branch.

    The ``pre_check`` case drives a shape no production caller produces today: a holder passed
    while the row's name differs from ``old_username``. The reconciler reaches the pre-check in
    production, but the skip has returned first unless the two names agree. The login passes
    ``held`` too, but it is always None there (``_complete_ad_login`` refuses a held name first).
    The case is kept because it pins the method's own contract: a refusal names what the row held,
    whichever caller passes a holder."""
    store, _ldap, service, notifier, user_id = await _renamed_service()
    try:
        holds = "jdoe-interim"
        assert await store.set_user_username(user_id, holds, expected_username="jdoe", audits=())
        held: UserRecord | None = None
        if shape == "pre_check":
            await store.create_user(
                user_id="holder-row",
                username="jdoe-married",
                auth_provider="ad",
                password_generated=False,
                audits=(),
            )
            held = await store.get_user_by_username("jdoe-married")
        elif shape == "write_race":

            async def _lose(*a: object, **kw: object) -> bool:
                await store.create_user(
                    user_id="winner",
                    username="jdoe-married",
                    auth_provider="ad",
                    password_generated=False,
                    audits=(),
                )
                raise sqlite3.IntegrityError("UNIQUE constraint failed: users.username")

            store.set_user_username = _lose  # type: ignore[method-assign]
        elif shape == "write_noop":

            async def _match_nothing(*a: object, **kw: object) -> bool:
                await store.create_user(
                    user_id="squatter",
                    username="jdoe-married",
                    auth_provider="ad",
                    password_generated=False,
                    audits=(),
                )
                return False

            store.set_user_username = _match_nothing  # type: ignore[method-assign]
        else:
            delete_user = store.delete_user

            async def _row_deleted(*a: object, **kw: object) -> bool:
                await delete_user(user_id)
                return False

            store.set_user_username = _row_deleted  # type: ignore[method-assign]

        await service._refresh_cached_username(
            user_id=user_id,
            old_username="jdoe",
            new_username="jdoe-married",
            held=held,
            from_plan=False,
            audit_soft=False,
        )

        [conflict] = [
            a
            for a in await store.list_audit()
            if a["action"] == "auth.ad_username_refresh_conflict"
        ]
        assert json.loads(conflict["detail"])["detected"] == shape
        assert conflict["actor"] == holds, (
            f"a {shape} refusal audited the caller's stale name, not the one the row held"
        )
        assert not [e for e in notifier.sent if e.event_type == USERNAME_CHANGED]
    finally:
        await store.close()


async def test_a_stale_held_row_is_not_a_conflict_when_this_row_already_has_the_name(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The reconciler reads ``held`` just before it calls the refresh, so ``held`` is older than
    the refresh's own pre-read, by a short window. If the holder let the name go in that window
    and a sign-in gave it to this row, the pre-read wins: the name is unique, so this row holding
    it means ``held`` is stale. The refresh logs the no-op and files no conflict (BACKLOG #2291)."""
    store, _ldap, service, notifier, user_id = await _renamed_service()
    try:
        row = await store.get_user(user_id)
        assert row is not None
        # A record of another row that held the name when the caller read it, and holds it no more.
        stale_held = replace(row, id="gone-holder", username="jdoe-married")
        assert await store.set_user_username(
            user_id, "jdoe-married", expected_username="jdoe", audits=()
        )

        caplog.set_level(logging.INFO, logger="messagefoundry.auth.service")
        caplog.clear()  # only the refresh's own records, not the sign-in setup's
        await service._refresh_cached_username(
            user_id=user_id,
            old_username="jdoe",
            new_username="jdoe-married",
            held=stale_held,
            from_plan=True,
            audit_soft=True,
        )

        assert not [
            a
            for a in await store.list_audit()
            if a["action"] == "auth.ad_username_refresh_conflict"
        ], "a stale held row filed a conflict for a rename already in place"
        assert not [e for e in notifier.sent if e.event_type == USERNAME_CHANGED]
        assert_capture_sees(caplog, "messagefoundry.auth.service")
        assert not [r for r in caplog.records if r.levelno >= logging.WARNING]
    finally:
        await store.close()


async def _refresh_with_stale_held(service: AuthService, store: MessageStore, user_id: str) -> None:
    """Run the refresh as the reconciler does (``audit_soft`` on, BACKLOG #3018), with a ``held``
    naming ``gone-holder``: a record of
    another row that held the name when the caller read it, and holds it no more (BACKLOG #3070)."""
    row = await store.get_user(user_id)
    assert row is not None
    await service._refresh_cached_username(
        user_id=user_id,
        old_username="jdoe",
        new_username="jdoe-married",
        held=replace(row, id="gone-holder", username="jdoe-married"),
        from_plan=True,
        audit_soft=True,
    )


async def test_a_stale_held_row_that_let_the_name_go_files_no_conflict(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """BACKLOG #3070. The reconciler's ``held`` named another row, and by the refresh no row holds
    the name. The rename writes, audits and notifies once, and nothing warns of a lockout. Before
    #3070 this filed a ``pre_check`` conflict naming ``gone-holder``."""
    store, _ldap, service, notifier, user_id = await _renamed_service()
    try:
        caplog.set_level(logging.INFO, logger="messagefoundry.auth.service")
        caplog.clear()

        await _refresh_with_stale_held(service, store, user_id)

        after = await store.get_user(user_id)
        assert after is not None and after.username == "jdoe-married"
        assert [a["action"] for a in await _rename_audits(store)] == [
            "auth.ad_username_refreshed"
        ], "a stale held row filed a conflict for a name nobody holds"
        assert_capture_sees(caplog, "messagefoundry.auth.service")
        assert not [r for r in caplog.records if r.levelno >= logging.WARNING], (
            "a stale held row warned of a lockout nobody faces"
        )
        assert len([e for e in notifier.sent if e.event_type == USERNAME_CHANGED]) == 1
    finally:
        await store.close()


async def test_a_stale_held_row_refusal_names_the_row_that_holds_the_name_now(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """BACKLOG #3070, the control. The reconciler's ``held`` named ``gone-holder``, and a different
    row holds the name now. The refresh still refuses, and the audit and the warning name the
    current holder, not the stale ``held``."""
    store, _ldap, service, notifier, user_id = await _renamed_service()
    try:
        await store.create_user(
            user_id="holder-row",
            username="jdoe-married",
            auth_provider="ad",
            password_generated=False,
            audits=(),
        )
        caplog.set_level(logging.INFO, logger="messagefoundry.auth.service")
        caplog.clear()

        await _refresh_with_stale_held(service, store, user_id)

        after = await store.get_user(user_id)
        assert after is not None and after.username == "jdoe"
        [conflict] = await _rename_audits(store)
        assert conflict["action"] == "auth.ad_username_refresh_conflict"
        detail = json.loads(conflict["detail"])
        assert detail["detected"] == "pre_check"
        assert detail["held_by_user_id"] == "holder-row", (
            "the conflict audit named the caller's stale holder, not the current one"
        )
        warnings = [r for r in caplog.records if r.levelno >= logging.WARNING]
        assert ["holder-row" in r.getMessage() for r in warnings] == [True]
        assert not [e for e in notifier.sent if e.event_type == USERNAME_CHANGED]
    finally:
        await store.close()


async def test_a_pass_whose_holder_read_went_stale_writes_the_rename(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """BACKLOG #3070, through the real reconciler pass. The pass reads ``held`` and finds
    ``gone-holder`` on ``jdoe-married``; before the refresh reads the row, that holder renames itself
    away. The hook acts on the first by-name read of ``jdoe-married``, which is the pass's ``held``
    read; the second is the refresh's re-read, which sees the store as it is. Counting both pins
    that order. The rename lands once, with no conflict audit and no lockout warning."""
    store, _ldap, service, notifier, user_id = await _renamed_service()
    try:
        lookup_by_name = service._lookup_by_username
        hooked: list[str] = []

        async def _holder_lets_go(username: str) -> _UserLookup:
            if username != "jdoe-married":
                return await lookup_by_name(username)
            hooked.append(username)
            if len(hooked) > 1:
                return await lookup_by_name(username)
            await store.create_user(
                user_id="gone-holder",
                username="jdoe-married",
                auth_provider="ad",
                password_generated=False,
                audits=(),
            )
            seen = await lookup_by_name(username)
            assert seen.user is not None and seen.user.id == "gone-holder"
            assert await store.set_user_username(
                "gone-holder", "jdoe-retired", expected_username="jdoe-married", audits=()
            )
            return seen

        service._lookup_by_username = _holder_lets_go  # type: ignore[method-assign]
        caplog.set_level(logging.INFO, logger="messagefoundry.auth.service")
        caplog.clear()

        plan = await service.reconcile_directory_sessions()

        assert plan.aborted is None
        assert hooked == ["jdoe-married", "jdoe-married"], (
            "expected the pass's held read and then the refresh's re-read, and nothing else"
        )
        after = await store.get_user(user_id)
        assert after is not None and after.username == "jdoe-married"
        assert [a["action"] for a in await _rename_audits(store)] == [
            "auth.ad_username_refreshed"
        ], "a stale held read in the pass filed a conflict"
        assert_capture_sees(caplog, "messagefoundry.auth.service")
        assert not [r for r in caplog.records if r.levelno >= logging.WARNING], (
            "a stale held read in the pass warned"
        )
        assert len([e for e in notifier.sent if e.event_type == USERNAME_CHANGED]) == 1
    finally:
        await store.close()


async def test_a_stale_held_row_is_no_conflict_when_this_row_took_the_name_since(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """BACKLOG #3070. ``held`` is stale, and between the refresh's read of the row and its re-read
    of the holder a sign-in gives the name to this very row. That is not a conflict against itself:
    the compare-and-set on the name read first writes nothing, and the refresh says so at INFO with
    no audit row, notice or warning (BACKLOG #2290)."""
    store, _ldap, service, notifier, user_id = await _renamed_service()
    try:
        lookup_by_name = service._lookup_by_username
        hooked: list[str] = []

        async def _sign_in_renames_first(username: str) -> _UserLookup:
            hooked.append(username)
            if len(hooked) == 1:
                assert await store.set_user_username(
                    user_id, username, expected_username="jdoe", audits=()
                )
            return await lookup_by_name(username)

        service._lookup_by_username = _sign_in_renames_first  # type: ignore[method-assign]
        caplog.set_level(logging.INFO, logger="messagefoundry.auth.service")
        caplog.clear()

        await _refresh_with_stale_held(service, store, user_id)

        assert hooked == ["jdoe-married"], "expected exactly one holder re-read, and nothing else"
        after = await store.get_user(user_id)
        assert after is not None and after.username == "jdoe-married"
        assert not await _rename_audits(store), "this row filed a conflict against itself"
        assert not [e for e in notifier.sent if e.event_type == USERNAME_CHANGED]
        assert_capture_sees(caplog, "messagefoundry.auth.service")
        assert not [r for r in caplog.records if r.levelno >= logging.WARNING]
        assert any("BACKLOG #2290" in r.getMessage() for r in caplog.records)
    finally:
        await store.close()


async def test_a_holder_that_fails_its_seal_by_the_re_read_is_refused_with_the_lockout_warning(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """BACKLOG #3070, on a keyed store, so both reads check the holder's seal. The caller's read
    verifies ``holder-row`` on ``jdoe-married``; its record is then changed outside the store, so
    the refresh's re-read finds the name held by a row that fails its seal. That row still holds
    the name, so the refusal is the ``pre_check`` lockout one naming the verified holder, as before
    #3070, and not the write path's "no row holds the new name, a later pass retries it"."""
    path = tmp_path / "sealed.db"
    store, _ldap, service, notifier, user_id = await _renamed_service(path)
    try:
        await store.create_user(
            user_id="holder-row",
            username="jdoe-married",
            auth_provider="ad",
            password_generated=False,
            audits=(),
        )
        held = await service._load_user_by_username("jdoe-married")
        assert held is not None and held.id == "holder-row", "the caller's read must verify"
        await _raw_for(path)("UPDATE users SET display_name=? WHERE id=?", ("bent", "holder-row"))
        caplog.set_level(logging.INFO, logger="messagefoundry.auth.service")
        caplog.clear()

        await service._refresh_cached_username(
            user_id=user_id,
            old_username="jdoe",
            new_username="jdoe-married",
            held=held,
            from_plan=True,
            audit_soft=True,
        )

        after = await store.get_user(user_id)
        assert after is not None and after.username == "jdoe"
        assert len(await store.list_audit(action=AUTHORITY_SEAL_FAILED_ACTION)) == 1, (
            "the re-read did not check the holder's seal"
        )
        [conflict] = await _rename_audits(store)
        assert conflict["action"] == "auth.ad_username_refresh_conflict"
        detail = json.loads(conflict["detail"])
        assert (detail["detected"], detail["held_by_user_id"]) == ("pre_check", "holder-row")
        messages = [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]
        assert [m for m in messages if "refused at its next sign-in" in m and "holder-row" in m], (
            "a seal-failed holder at the re-read lost the lockout warning"
        )
        assert not [m for m in messages if "retries it" in m]
        assert not [e for e in notifier.sent if e.event_type == USERNAME_CHANGED]
    finally:
        await store.close()


@pytest.mark.parametrize("shape", ["write_noop", "write_race"])
async def test_a_holder_that_fails_its_seal_on_the_write_path_is_refused_with_the_lockout_warning(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, shape: str
) -> None:
    """Vault BACKLOG #3069 note T3, on a keyed store. No ``held`` is passed, so the pre-check is
    skipped and the write finds the new name taken by a row whose record was then changed outside
    the store. That row still holds the name, so the refusal is the lockout one, with no verified
    id to name and ``held_by_refused`` on the audit row. RED when the write path reads the holder
    as absent: the warning then says no row holds the name and a later pass retries it, which is
    false while that holder fails its seal."""
    path = tmp_path / "sealed.db"
    store, _ldap, service, notifier, user_id = await _renamed_service(path)
    try:

        async def _taken(*a: object, **kw: object) -> bool:
            await store.create_user(
                user_id="squatter",
                username="jdoe-married",
                auth_provider="ad",
                password_generated=False,
                audits=(),
            )
            await _raw_for(path)("UPDATE users SET display_name=? WHERE id=?", ("bent", "squatter"))
            if shape == "write_race":
                raise sqlite3.IntegrityError("UNIQUE constraint failed: users.username")
            return False

        store.set_user_username = _taken  # type: ignore[method-assign]
        caplog.set_level(logging.INFO, logger="messagefoundry.auth.service")
        caplog.clear()

        await service._refresh_cached_username(
            user_id=user_id,
            old_username="jdoe",
            new_username="jdoe-married",
            held=None,
            from_plan=True,
            audit_soft=True,
        )

        [conflict] = await _rename_audits(store)
        detail = json.loads(conflict["detail"])
        assert detail["detected"] == shape
        assert detail["held_by_user_id"] is None and detail["held_by_refused"] is True
        messages = [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]
        assert [m for m in messages if "refused at its next sign-in" in m], (
            f"a seal-failed holder on the {shape} path lost the lockout warning"
        )
        assert not [m for m in messages if "no row holds the new name" in m]
        assert not [e for e in notifier.sent if e.event_type == USERNAME_CHANGED]
    finally:
        await store.close()


async def test_a_row_that_fails_its_seal_is_not_refused_as_gone(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Vault BACKLOG #3069 note T3, the renamed row itself. Its record is changed outside the store
    after the plan, so the refresh's pre-read refuses it. The row is still there, so the refresh
    files no ``row_gone`` conflict saying it was removed, writes nothing and tells nobody; the
    loader has already reported the seal failure. RED when a seal failure reads as a gone row."""
    path = tmp_path / "sealed.db"
    store, _ldap, service, notifier, user_id = await _renamed_service(path)
    try:
        await _raw_for(path)("UPDATE users SET display_name=? WHERE id=?", ("bent", user_id))
        caplog.set_level(logging.INFO, logger="messagefoundry.auth.service")
        caplog.clear()

        await service._refresh_cached_username(
            user_id=user_id,
            old_username="jdoe",
            new_username="jdoe-married",
            held=None,
            from_plan=True,
            audit_soft=True,
        )

        assert not await _rename_audits(store), "a seal-failed row was filed as a rename refusal"
        assert len(await store.list_audit(action=AUTHORITY_SEAL_FAILED_ACTION)) == 1
        raw = await store.get_user(user_id)
        assert raw is not None and raw.username == "jdoe"
        messages = [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]
        assert [m for m in messages if "fails its integrity check" in m and "BACKLOG #3069" in m]
        assert not [m for m in messages if "removed" in m]
        assert not [e for e in notifier.sent if e.event_type == USERNAME_CHANGED]
    finally:
        await store.close()


async def test_a_store_fault_on_the_holder_re_read_skips_only_that_rename(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """BACKLOG #3070. Two accounts are renamed in one pass. The first rename the pass applies is
    handed a ``held`` naming another row, and the refresh's re-read of that holder raises a store
    error. That rename is not applied and is logged; the pass goes on and applies the other one.
    The first by-name read of either new name is the pass's ``held`` read for the first rename it
    applies, so the faulting rename is always the earlier of the two."""
    store = await MessageStore.open(":memory:")
    try:
        ldap = _FakeLdap({"jdoe": _principal("jdoe"), "asmith": _principal("asmith")})
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        notifier = _CapturingNotifier()
        service._security_notifier = notifier
        await service.initialize()
        ids: dict[str, str] = {}
        for name in ("jdoe", "asmith"):
            await _signed_in_ad_user(service, store, name)
            row = await store.get_user_by_username(name)
            assert row is not None
            ids[f"{name}-wed"] = row.id
        ldap.present = {
            f"{name}-wed": _principal(f"{name}-wed", object_id=_object_id_for(name))
            for name in ("jdoe", "asmith")
        }
        lookup_by_name = service._lookup_by_username
        faulting: list[str] = []

        async def _first_re_read_faults(username: str) -> _UserLookup:
            if username not in ids:
                return await lookup_by_name(username)
            if not faulting:
                faulting.append(username)
                own = await service._load_user(ids[username])
                assert own is not None
                return _UserLookup(replace(own, id="other-holder", username=username), True)
            if username == faulting[0]:
                raise sqlite3.OperationalError("database is locked")
            return await lookup_by_name(username)

        service._lookup_by_username = _first_re_read_faults  # type: ignore[method-assign]
        caplog.set_level(logging.INFO, logger="messagefoundry.auth.service")
        caplog.clear()

        plan = await service.reconcile_directory_sessions()

        assert plan.aborted is None
        assert len(plan.renames) == 2
        [skipped] = faulting
        [applied] = set(ids) - {skipped}
        still = await store.get_user(ids[skipped])
        assert still is not None and still.username == skipped.removesuffix("-wed")
        moved = await store.get_user(ids[applied])
        assert moved is not None and moved.username == applied, "the pass stopped at the fault"
        [refreshed] = await _rename_audits(store)
        assert refreshed["action"] == "auth.ad_username_refreshed"
        assert json.loads(refreshed["detail"])["user_id"] == ids[applied]
        [logged] = [r.getMessage() for r in caplog.records if "BACKLOG #3070" in r.getMessage()]
        assert ids[skipped] in logged and "OperationalError" in logged
        assert "other-holder" in logged, "the skip line dropped the holder the first read saw"
        assert [e.username for e in notifier.sent if e.event_type == USERNAME_CHANGED] == [applied]
    finally:
        await store.close()


async def test_a_store_fault_on_the_holder_re_read_still_raises_off_the_reconciler_path() -> None:
    """BACKLOG #3070, the control for the skip above. Only the reconciler (``audit_soft``) skips a
    rename on a faulting holder re-read; any other caller, such as a sign-in, gets the error."""
    store, _ldap, service, _notifier, user_id = await _renamed_service()
    try:

        async def _faults(username: str) -> _UserLookup:
            raise sqlite3.OperationalError("database is locked")

        row = await store.get_user(user_id)
        assert row is not None
        service._lookup_by_username = _faults  # type: ignore[method-assign]
        with pytest.raises(sqlite3.OperationalError):
            await service._refresh_cached_username(
                user_id=user_id,
                old_username="jdoe",
                new_username="jdoe-married",
                held=replace(row, id="gone-holder", username="jdoe-married"),
                from_plan=False,
                audit_soft=False,
            )
        after = await store.get_user(user_id)
        assert after is not None and after.username == "jdoe"
    finally:
        await store.close()


async def test_a_row_gone_refusal_does_not_warn_of_a_lockout(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A deleted row is not a taken name: nobody is locked out and there is no stale holder to
    remove. Its warning must not send an operator looking for one (BACKLOG #2291). The audit row
    still records it, as the other refusals are recorded."""
    store, _ldap, service, _notifier, user_id = await _renamed_service()
    try:
        await store.delete_user(user_id)
        caplog.set_level(logging.WARNING, logger="messagefoundry.auth.service")
        caplog.clear()  # only the refresh's own records, not the sign-in setup's
        await service._refresh_cached_username(
            user_id=user_id,
            old_username="jdoe",
            new_username="jdoe-married",
            held=None,
            from_plan=False,
            audit_soft=False,
        )
        [warning] = [r for r in caplog.records if r.name == "messagefoundry.auth.service"]
        assert "removed" in warning.getMessage()
        assert "directory_identity_conflict" not in warning.getMessage()
        assert "already held" not in warning.getMessage()
        [conflict] = [
            a
            for a in await store.list_audit()
            if a["action"] == "auth.ad_username_refresh_conflict"
        ]
        detail = json.loads(conflict["detail"])
        assert detail["detected"] == "row_gone"
        # No other row holds the name, so the audit names no holder (BACKLOG #2291).
        assert detail["held_by_user_id"] is None
    finally:
        await store.close()


async def test_a_lost_write_with_no_holder_left_does_not_warn_of_a_lockout(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The write raises a unique violation, but by the re-read no row holds the name. Nobody is
    locked out and the next sign-in retries, so the warning must not tell an operator to remove a
    stale row that is not there (BACKLOG #2291)."""
    store, _ldap, service, _notifier, user_id = await _renamed_service()
    try:

        async def _lose_to_nobody(*a: object, **kw: object) -> bool:
            raise sqlite3.IntegrityError("UNIQUE constraint failed: users.username")

        store.set_user_username = _lose_to_nobody  # type: ignore[method-assign]
        caplog.set_level(logging.WARNING, logger="messagefoundry.auth.service")
        caplog.clear()  # only the refresh's own records, not the sign-in setup's
        await service._refresh_cached_username(
            user_id=user_id,
            old_username="jdoe",
            new_username="jdoe-married",
            held=None,
            from_plan=False,
            audit_soft=False,
        )
        [warning] = [r for r in caplog.records if r.name == "messagefoundry.auth.service"]
        assert "no row holds the new name" in warning.getMessage()
        assert "directory_identity_conflict" not in warning.getMessage()
        [conflict] = [
            a
            for a in await store.list_audit()
            if a["action"] == "auth.ad_username_refresh_conflict"
        ]
        assert json.loads(conflict["detail"])["detected"] == "write_race"
    finally:
        await store.close()


# --- BACKLOG #2290: two refreshes of one rename at once write, audit and notify once ------------


async def test_two_refreshes_of_one_rename_at_once_write_audit_and_notify_once(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A sign-in and a reconciler pass rename one row at the same moment. One of them wins.

    **The barrier is what makes this test the race.** ``asyncio.gather`` alone can run one refresh
    to completion before the other starts, and then the second one's pre-read sees the new name and
    returns early, so the test would pass with no compare-and-set at all. Here neither refresh may
    write until both have finished their pre-read, so both read the old name and both reach the
    write. Only the write's compare on the old name can then stop the second one.
    """
    store, _ldap, service, notifier, user_id = await _renamed_service()
    try:
        barrier = asyncio.Barrier(2)
        pre_reads = 0
        get_user = store.get_user

        async def _pre_read_then_wait(user_id: str) -> UserRecord | None:
            # Only the two pre-reads wait. A later read, such as the loser's re-read after its
            # write matched nothing, must not block on a barrier with one party.
            nonlocal pre_reads
            row = await get_user(user_id)
            pre_reads += 1
            if pre_reads <= 2:
                await barrier.wait()
            return row

        store.get_user = _pre_read_then_wait  # type: ignore[method-assign]
        writes: list[bool] = []
        set_user_username = store.set_user_username

        async def _count_write(*a: Any, **kw: Any) -> bool:
            wrote = await set_user_username(*a, **kw)
            writes.append(wrote)
            return wrote

        store.set_user_username = _count_write  # type: ignore[method-assign]

        caplog.set_level(logging.INFO, logger="messagefoundry.auth.service")
        # A timeout, so a refresh that skips its pre-read fails here instead of leaving the other
        # one waiting on the barrier for ever. A task group, so if one refresh raises the other is
        # cancelled rather than left pending on the barrier.
        async with asyncio.timeout(10), asyncio.TaskGroup() as tg:
            for from_plan in (False, True):  # a sign-in and a pass
                tg.create_task(
                    service._refresh_cached_username(
                        user_id=user_id,
                        old_username="jdoe",
                        new_username="jdoe-married",
                        held=None,
                        from_plan=from_plan,
                        audit_soft=from_plan,
                    )
                )

        # Both reached the write, which is the proof the barrier made them race.
        assert sorted(writes) == [False, True], f"expected one winning write, got {writes}"
        after = await get_user(user_id)
        assert after is not None and after.username == "jdoe-married"
        refreshed = [
            a for a in await store.list_audit() if a["action"] == "auth.ad_username_refreshed"
        ]
        assert len(refreshed) == 1, f"one rename audited {len(refreshed)} times"
        assert not [
            a
            for a in await store.list_audit()
            if a["action"] == "auth.ad_username_refresh_conflict"
        ], "a lost race to the same rename was audited as a conflict"
        notices = [e for e in notifier.sent if e.event_type == USERNAME_CHANGED]
        assert len(notices) == 1, f"the holder was told of one rename {len(notices)} times"
        assert notices[0].detail["old_username"] == "jdoe"
        # The losing refresh says why it did nothing, at INFO, rather than vanishing.
        assert any(
            r.name == "messagefoundry.auth.service"
            and r.levelno == logging.INFO
            and "BACKLOG #2290" in r.getMessage()
            for r in caplog.records
        ), "the losing refresh logged nothing"
    finally:
        await store.close()


# --- ADR 0198: the scope re-diff ----------------------------------------------
#
# The owner's 2026-09-26 ruling (BACKLOG #1957): the pass ends a principal's sessions when the
# directory would withdraw or narrow its channel scope, and never writes the scope itself. The next
# login writes it, through the SAME decision the planner used.

_GRP_A = "cn=grp-a,dc=test,dc=invalid"
_GRP_B = "cn=grp-b,dc=test,dc=invalid"
_GRP_ALL = "cn=grp-all,dc=test,dc=invalid"


async def _scope_of(store: MessageStore, username: str) -> tuple[str | None, str | None]:
    user = await store.get_user_by_username(username)
    assert user is not None
    return user.channel_scope, user.channel_scope_source


async def _scoped_service(
    *groups: str, names: tuple[str, ...] = ("jdoe",), keyed: bool = False
) -> tuple[MessageStore, _FakeLdap, AuthService, dict[str, str]]:
    """A service whose accounts signed in holding ``groups``, under a map giving grp-a IB_A and
    IB_B, grp-b IB_B, and grp-all every channel. The map is written through the STORE, not the
    service: the service's map edit revokes every session, and these tests model a change made in
    the directory. ``keyed`` opens an encrypted store whose audit chain is HMAC-keyed."""
    if keyed:
        cipher = make_cipher(generate_key())
        store = await MessageStore.open(
            ":memory:", cipher=cipher, audit_mac_key=cipher.audit_mac_key()
        )
    else:
        store = await MessageStore.open(":memory:")
    await store.set_ad_group_scope_map(
        [(_GRP_A, "IB_A"), (_GRP_A, "IB_B"), (_GRP_B, "IB_B"), (_GRP_ALL, "*")]
    )
    try:
        ldap = _FakeLdap({n: _principal(n, *groups) for n in names})
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        tokens: dict[str, str] = {}
        for name in names:
            token = await _signed_in_ad_user(service, store, name)
            assert token is not None
            tokens[name] = token
    except BaseException:
        # The caller's try/finally starts only once this returns, so close here on a failed setup.
        await store.close()
        raise
    return store, ldap, service, tokens


def _scope_input(
    stored: list[str] | None,
    mapped: set[str],
    *,
    source: str | None = "ad",
    administrator: bool = False,
) -> channel_scope.ScopeInput:
    return channel_scope.ScopeInput(
        stored_scope=None if stored is None else json.dumps(stored, sort_keys=True),
        stored_source=source,
        mapped=frozenset(mapped),
        administrator=administrator,
    )


@pytest.mark.parametrize(
    ("stored", "source", "mapped", "administrator", "write", "narrows"),
    [
        (["IB_A"], "ad", set(), False, True, True),  # withdrawn
        (["IB_A", "IB_B"], "ad", {"IB_B"}, False, True, True),  # narrowed
        (["*"], "ad", {"IB_A"}, False, True, True),  # all channels to a list narrows
        (["IB_A"], "ad", {"IB_B"}, False, True, True),  # a swap drops IB_A, so it narrows
        (["IB_A"], "ad", {"IB_A"}, False, False, False),  # unchanged
        (["IB_A"], "ad", {"IB_A", "IB_B"}, False, True, False),  # widened: login writes, no revoke
        (["IB_A"], "ad", {"*"}, False, True, False),  # widened to all
        (["IB_A"], "manual", set(), False, False, False),  # an administrator's scope survives
        (["IB_A"], "manual", {"IB_A"}, False, True, False),  # provenance moves, access does not
        (["IB_A"], None, set(), False, True, True),  # unvouched: withdrawn (BACKLOG #1927)
        (None, "ad", set(), False, False, False),  # already denies
        ([], "ad", set(), False, False, False),  # already denies
        (["IB_A"], "ad", set(), True, False, False),  # an Administrator keeps what is stored
    ],
)
def test_login_and_the_planner_share_one_scope_decision(
    stored: list[str] | None,
    source: str | None,
    mapped: set[str],
    administrator: bool,
    write: bool,
    narrows: bool,
) -> None:
    """AC-9. ONE rule decides login's write and the pass's revocation, and ``narrows`` implies a
    write that changes the value. That implication is the #1532 loop guard in one line: whatever the
    pass revokes for, the next login writes, so the pass after it has nothing left to revoke."""
    scope = _scope_input(stored, mapped, source=source, administrator=administrator)
    decision = channel_scope.decide_ad_channel_scope(scope)
    assert (decision.write, decision.narrows) == (write, narrows)
    if decision.narrows:
        assert decision.write and decision.changes
    # The planner reads the very same answer.
    plan = reconcile.plan_pass(
        [reconcile.Probe("u1", "jdoe", P)],
        prior_strikes={},
        current_roles={},
        target_roles={},
        strike_threshold=2,
        max_absolute=5,
        max_fraction=0.34,
        scopes={"u1": scope},
    )
    expected = [("jdoe", reconcile.SCOPE_CHANGED)] if narrows else []
    assert [(r.username, r.reason) for r in plan.revocations] == expected


async def test_requests_parse_a_stored_scope_with_the_planners_parser() -> None:
    """The planner decides "narrowed" by parsing the stored value, and every request's scope comes
    from ``_allowed_channels``. One parser, so a malformed value cannot read as a deny to one and a
    grant to the other."""
    from messagefoundry.auth.service import _allowed_channels

    store = await MessageStore.open(":memory:")
    try:
        await store.create_user(
            user_id="u", username="u", auth_provider="ad", password_generated=False, audits=()
        )
        user = await store.get_user("u")
        assert user is not None
        cases: list[tuple[str | None, frozenset[str] | None]] = [
            (None, frozenset()),  # absent denies (BACKLOG #1152)
            ("not json", frozenset()),  # malformed denies
            ('{"a": 1}', frozenset()),  # not a list denies
            ("[]", frozenset()),
            ('["*"]', None),  # the deliberate all-channels grant
            ('["IB_A","IB_B"]', frozenset({"IB_A", "IB_B"})),
        ]
        for raw, expected in cases:
            assert channel_scope.scope_channels(raw) == expected, raw
            got = _allowed_channels(replace(user, channel_scope=raw), frozenset())
            assert got == expected, raw
    finally:
        await store.close()


async def _login_writes(
    stored: list[str] | None,
    source: str,
    mapped: set[str],
    administrator: bool,
) -> tuple[str | None, str | None, str | None, str | None]:
    """Seed one account's scope, run the LOGIN sync against groups mapping to ``mapped``, and return
    (scope before, source before, scope after, source after).

    ``source`` is ``"ad"`` or ``"manual"``. An unvouched (NULL-source) scope cannot be written
    through the store's API, which requires a source; ``tests/test_ad_group_scope.py`` drives that
    login case, and the pure test above covers its decision."""
    assert source in (SCOPE_SOURCE_AD, SCOPE_SOURCE_MANUAL)
    store = await MessageStore.open(":memory:")
    try:
        # One group per channel, so any ``mapped`` set is reachable from a group set.
        await store.set_ad_group_scope_map([(f"cn=ch-{c}", c) for c in ("IB_A", "IB_B", "*")])
        await store.create_user(
            user_id="u", username="u", auth_provider="ad", password_generated=False, audits=()
        )
        if stored is not None:
            await store.set_user_channel_scope(
                "u",
                None if stored is None else json.dumps(stored, sort_keys=True),
                source=SCOPE_SOURCE_MANUAL if source == "manual" else SCOPE_SOURCE_AD,
            )
        service = AuthService(store, _ad_settings(), ldap=_FakeLdap())  # type: ignore[arg-type]
        await service.initialize()
        user = await service._load_user("u")  # the checked record (BACKLOG #2592)
        assert user is not None
        roles = frozenset({Role.ADMINISTRATOR}) if administrator else frozenset()
        after = await service._sync_ad_channel_scope(user, roles, [f"cn=ch-{c}" for c in mapped])
        return (
            user.channel_scope,
            user.channel_scope_source,
            after.channel_scope,
            (after.channel_scope_source),
        )
    finally:
        await store.close()


@pytest.mark.parametrize(
    ("stored", "source", "mapped", "administrator"),
    [
        (["IB_A"], "ad", set(), False),
        (["IB_A", "IB_B"], "ad", {"IB_B"}, False),
        (["*"], "ad", {"IB_A"}, False),
        (["IB_A"], "ad", {"IB_B"}, False),
        (["IB_A"], "ad", {"IB_A"}, False),
        (["IB_A"], "ad", {"IB_A", "IB_B"}, False),
        (["IB_A"], "ad", {"*"}, False),
        (["IB_A"], "manual", set(), False),
        (["IB_A"], "manual", {"IB_A"}, False),
        ([], "ad", set(), False),
        (["IB_A"], "ad", set(), True),
    ],
)
async def test_login_writes_exactly_what_the_shared_decision_says(
    stored: list[str] | None, source: str, mapped: set[str], administrator: bool
) -> None:
    """AC-9, from the LOGIN side. The pure test above cannot see login drift from the rule, since it
    never runs login. This one does, for each case: login writes the decision's value or nothing,
    and the decision on what login left is KEEP. That last step is the #1532 loop guard for every
    case, not only the two the service-level loop test drives."""
    before, source_before, after, source_after = await _login_writes(
        stored, source, mapped, administrator
    )
    decision = channel_scope.decide_ad_channel_scope(
        channel_scope.ScopeInput(before, source_before, frozenset(mapped), administrator)
    )
    if decision.write:
        assert (after, source_after) == (decision.scope_json, "ad")
    else:
        assert (after, source_after) == (before, source_before)
    settled = channel_scope.decide_ad_channel_scope(
        channel_scope.ScopeInput(after, source_after, frozenset(mapped), administrator)
    )
    assert settled == channel_scope.KEEP_SCOPE, "login left a scope the decision would change again"


def test_a_role_and_scope_delta_count_once_against_the_breaker() -> None:
    """AC-5. Four of twelve principals lose a role AND a scope channel. One count each is four,
    under the floor of five, so the pass applies. Two counts each would be eight, past both the
    floor and 0.34 of twelve, and would abort a pass the owner ruled must apply."""
    probes = [reconcile.Probe(f"u{i:02d}", f"user{i:02d}", P) for i in range(12)]
    changed = {f"u{i:02d}" for i in range(4)}
    plan = reconcile.plan_pass(
        probes,
        prior_strikes={},
        current_roles={p.user_id: frozenset({"operator"}) for p in probes},
        target_roles={
            p.user_id: frozenset() if p.user_id in changed else frozenset({"operator"})
            for p in probes
        },
        strike_threshold=2,
        max_absolute=5,
        max_fraction=0.34,
        scopes={
            p.user_id: _scope_input(
                ["IB_A", "IB_B"], {"IB_B"} if p.user_id in changed else {"IB_A", "IB_B"}
            )
            for p in probes
        },
    )
    assert plan.aborted is None
    assert sorted((r.user_id, r.reason, r.scope_changed) for r in plan.revocations) == [
        (uid, "roles_changed", True) for uid in sorted(changed)
    ]


def test_an_aborted_pass_drops_scope_revocations_and_writes_nothing() -> None:
    """AC-6. A pass whose scope revocations trip the breaker plans no write at all, so ADR 0079's
    byte-identical abort holds with the scope re-diff in it."""
    probes = [reconcile.Probe(f"u{i:02d}", f"user{i:02d}", P) for i in range(12)]
    plan = reconcile.plan_pass(
        probes,
        prior_strikes={},
        current_roles={},
        target_roles={},
        strike_threshold=2,
        max_absolute=5,
        max_fraction=0.34,
        scopes={p.user_id: _scope_input(["IB_A"], set()) for p in probes},
    )
    assert plan.aborted == "mass_revoke_breaker"
    assert plan.revocations == () and plan.renames == ()


async def test_a_withdrawn_directory_scope_revokes_on_the_next_pass() -> None:
    """AC-1. The user leaves their last scope-mapped group in the directory. The pass revokes, with
    ``scope_changed``, and leaves the scope exactly as it was: the reconciler is not a scope writer."""
    store, ldap, service, tokens = await _scoped_service(_GRP_A)
    try:
        before = await _scope_of(store, "jdoe")
        assert before == (json.dumps(["IB_A", "IB_B"]), "ad")

        ldap.present["jdoe"] = _principal("jdoe")  # removed from grp-a
        plan = await service.reconcile_directory_sessions()

        assert [(r.username, r.reason) for r in plan.revocations] == [
            ("jdoe", reconcile.SCOPE_CHANGED)
        ]
        assert await service.identity_for_token(tokens["jdoe"]) is None
        assert await _scope_of(store, "jdoe") == before, "the reconciler wrote channel_scope"
        rows = [a for a in await store.list_audit() if a["action"] == "auth.ad_session_revoked"]
        assert [json.loads(r["detail"])["reason"] for r in rows] == [reconcile.SCOPE_CHANGED]
    finally:
        await store.close()


async def test_a_narrowed_directory_scope_revokes() -> None:
    """AC-2. grp-a (IB_A and IB_B) is swapped for grp-b (IB_B alone): IB_A is taken away."""
    store, ldap, service, tokens = await _scoped_service(_GRP_A)
    try:
        ldap.present["jdoe"] = _principal("jdoe", _GRP_B)
        plan = await service.reconcile_directory_sessions()
        assert [(r.username, r.reason) for r in plan.revocations] == [
            ("jdoe", reconcile.SCOPE_CHANGED)
        ]
        assert await service.identity_for_token(tokens["jdoe"]) is None
    finally:
        await store.close()


@pytest.mark.parametrize(
    ("start", "now"),
    [((_GRP_A,), (_GRP_A,)), ((_GRP_B,), (_GRP_A,)), ((_GRP_B,), (_GRP_ALL,))],
    ids=["unchanged", "widened", "widened-to-all"],
)
async def test_an_unchanged_or_wider_directory_scope_does_not_revoke(
    start: tuple[str, ...], now: tuple[str, ...]
) -> None:
    """AC-3. THE MUST-NOT-FIRE ARM. A pass that revoked on every PRESENT probe would pass every
    revoking test above; this is what catches it. A wider scope leaves the live token
    under-privileged, which is safe, and waits for the next login."""
    store, ldap, service, tokens = await _scoped_service(*start)
    try:
        ldap.present["jdoe"] = _principal("jdoe", *now)
        for _ in range(3):
            plan = await service.reconcile_directory_sessions()
            assert plan.revocations == ()
        assert await service.identity_for_token(tokens["jdoe"]) is not None
    finally:
        await store.close()


async def test_a_manual_scope_with_no_mapped_group_survives() -> None:
    """AC-4. An administrator's scope on a user in no scope-mapped group is kept by login, so the
    pass must not revoke for it either. Otherwise it would revoke on every pass: login never
    withdraws a manual scope, which is exactly the #1532 loop."""
    store, _ldap, service, _ = await _scoped_service()
    try:
        user = await store.get_user_by_username("jdoe")
        assert user is not None
        await service.set_channel_scope(user.id, ["MANUAL"], actor="admin")
        token = await _signed_in_ad_user(service, store, "jdoe")
        assert token is not None
        for _ in range(3):
            plan = await service.reconcile_directory_sessions()
            assert plan.revocations == ()
        assert await service.identity_for_token(token) is not None
        assert await _scope_of(store, "jdoe") == (json.dumps(["MANUAL"]), "manual")
    finally:
        await store.close()


async def test_a_lost_memberof_read_trips_the_breaker_rather_than_revoking_everyone() -> None:
    """AC-7, the hazard the owner's ruling names. A bind account that loses read on ``memberOf``
    returns every principal PRESENT with no groups, so each one's scope reads as withdrawn on the
    same pass. The breaker is the brake: the pass aborts, nobody is signed out, nothing is written."""
    names = tuple(f"user{i:02d}" for i in range(12))
    store, ldap, service, tokens = await _scoped_service(_GRP_A, names=names)
    try:
        users_before = [
            (u.id, u.channel_scope, u.channel_scope_source) for u in await store.list_users()
        ]
        for name in names:
            ldap.present[name] = _principal(name)  # PRESENT, but every group is gone
        plan = await service.reconcile_directory_sessions()

        assert plan.aborted == "mass_revoke_breaker"
        assert plan.revocations == ()
        for token in tokens.values():
            assert await service.identity_for_token(token) is not None
        users_after = [
            (u.id, u.channel_scope, u.channel_scope_source) for u in await store.list_users()
        ]
        assert users_after == users_before
        assert not [a for a in await store.list_audit() if a["action"] == "auth.ad_session_revoked"]
    finally:
        await store.close()


def test_a_lost_memberof_read_below_the_breakers_fraction_still_revokes() -> None:
    """The breaker is only a PARTIAL brake on a memberOf read loss, and this pins the part it does
    not cover so the documents cannot claim more. It aborts only past BOTH its floor (5) and its
    fraction (0.34 of the judged probes). Here 9 of 30 principals hold a directory scope; the rest
    hold an administrator's scope, which a group loss does not touch. 9 is past the floor but under
    0.34 x 30 = 10.2, so the pass applies all 9. Their next logins read the same empty groups and
    withdraw the scope, which is what login would have done without this ADR."""
    probes = [reconcile.Probe(f"u{i:02d}", f"user{i:02d}", P) for i in range(30)]
    plan = reconcile.plan_pass(
        probes,
        prior_strikes={},
        current_roles={},
        target_roles={},
        strike_threshold=2,
        max_absolute=5,
        max_fraction=0.34,
        scopes={
            p.user_id: _scope_input(["IB_A"], set(), source="ad" if i < 9 else "manual")
            for i, p in enumerate(probes)
        },
    )
    assert plan.aborted is None
    assert len(plan.revocations) == 9


async def test_a_scope_revocation_audits_what_the_directory_took_away() -> None:
    """The reconciler writes no scope, so the audit row is the only record of the withdrawn grant
    until the next login. It carries the stored scope and the directory's, on a scope-only
    revocation and on a role revocation that carried a scope delta too."""
    store, ldap, service, _ = await _scoped_service(_GRP_A, names=("jdoe", "asmith"))
    try:
        await store.set_ad_group_role_map([(_GRP_A, "operator")])
        await _signed_in_ad_user(service, store, "asmith")  # picks up the operator role
        ldap.present["jdoe"] = _principal("jdoe")  # scope only: jdoe held no mapped role
        ldap.present["asmith"] = _principal("asmith")  # role AND scope
        plan = await service.reconcile_directory_sessions()
        assert sorted((r.username, r.reason) for r in plan.revocations) == [
            ("asmith", "roles_changed"),
            ("jdoe", reconcile.SCOPE_CHANGED),
        ]
        rows = {
            r["actor"]: json.loads(r["detail"])
            for r in await store.list_audit()
            if r["action"] == "auth.ad_session_revoked"
        }
        wide = json.dumps(["IB_A", "IB_B"])
        for name in ("jdoe", "asmith"):
            assert rows[name]["scope_changed"] is True
            assert (rows[name]["scope_from"], rows[name]["scope_to"]) == (wide, None)
        assert rows["asmith"]["roles"] == []
    finally:
        await store.close()


async def test_a_principal_becoming_an_administrator_is_not_revoked_for_scope() -> None:
    """The Administrator short-circuit reads the TARGET roles, as login does. jdoe held grp-a's scope,
    then moves in the directory to an administrator-mapped group and out of grp-a. Read from the
    CURRENT roles, the scope would look withdrawn; read from the target, as login will, the
    Administrator keeps what is stored. So the one revocation is the role change, with no scope
    delta on it."""
    store, ldap, service, _ = await _scoped_service(_GRP_A)
    try:
        admins = "cn=mf-admins,dc=test,dc=invalid"
        await store.set_ad_group_role_map([(admins, "administrator")])
        ldap.present["jdoe"] = _principal("jdoe", admins)
        plan = await service.reconcile_directory_sessions()
        assert [(r.reason, r.scope_changed) for r in plan.revocations] == [("roles_changed", False)]
    finally:
        await store.close()


async def test_the_pass_judges_the_scope_stored_after_its_probes() -> None:
    """ADR 0198 Decision item 6. A login that lands while the pass is probing has already written
    the new scope. Judging the row listed before the probes would revoke the session that login just
    minted. The pass re-reads the row after probing, so it finds nothing to revoke."""
    store, ldap, service, _ = await _scoped_service(_GRP_A)
    try:
        ldap.present["jdoe"] = _principal("jdoe", _GRP_B)
        probe = service._probe_principal

        async def probe_then_login(user: Any) -> reconcile.Probe:
            result = await probe(user)
            # The login's own write, landing between the candidate listing and the re-read.
            await store.set_user_channel_scope(
                user.id, json.dumps(["IB_B"]), source=SCOPE_SOURCE_AD
            )
            return result

        service._probe_principal = probe_then_login  # type: ignore[method-assign]
        # The apply-time check would also stop this revocation, so watch the PLAN, not the result:
        # a revocation planned from the stale row reaches the apply step, and none may.
        planned: list[reconcile.SessionRevocation] = []
        apply = service._apply_reconcile_revocation

        async def spy(
            revocation: reconcile.SessionRevocation,
            *,
            watermark: _AuditWatermark | None,
            maps_held: bool = True,
            not_attempted: int = 0,
        ) -> _RevocationApplied:
            planned.append(revocation)
            return await apply(
                revocation, watermark=watermark, maps_held=maps_held, not_attempted=not_attempted
            )

        service._apply_reconcile_revocation = spy  # type: ignore[method-assign]
        plan = await service.reconcile_directory_sessions()
        assert planned == [], "the pass planned from the row listed before its probes"
        assert plan.revocations == ()
    finally:
        await store.close()


async def test_a_scope_revocation_is_skipped_when_the_scope_moved_before_it_applied() -> None:
    """ADR 0198 Decision item 6, the apply half. A login can also land after the re-read, while
    earlier revocations in the pass await their audit writes. The apply step re-reads the row and
    skips a scope revocation whose stored scope has moved. The returned plan says what the pass did,
    so the skipped revocation is not alerted either. A role revocation is never skipped."""
    store, ldap, service, _ = await _scoped_service(_GRP_A)
    try:
        ldap.present["jdoe"] = _principal("jdoe", _GRP_B)
        apply = service._apply_reconcile_revocation

        async def login_then_apply(
            revocation: reconcile.SessionRevocation,
            *,
            watermark: _AuditWatermark | None,
            maps_held: bool = True,
            not_attempted: int = 0,
        ) -> _RevocationApplied:
            await store.set_user_channel_scope(
                revocation.user_id, json.dumps(["IB_B"]), source=SCOPE_SOURCE_AD
            )
            return await apply(
                revocation, watermark=watermark, maps_held=maps_held, not_attempted=not_attempted
            )

        service._apply_reconcile_revocation = login_then_apply  # type: ignore[method-assign]
        plan = await service.reconcile_directory_sessions()
        assert plan.revocations == ()
        assert not [a for a in await store.list_audit() if a["action"] == "auth.ad_session_revoked"]
    finally:
        await store.close()


@pytest.mark.parametrize("now", [(), (_GRP_B,)], ids=["withdrawn", "narrowed"])
async def test_after_the_next_login_writes_the_new_scope_the_pass_does_not_revoke_again(
    now: tuple[str, ...],
) -> None:
    """AC-8, the #1532 loop guard. The pass revokes once; the user signs in again and login writes
    the scope the pass revoked for; every later pass finds nothing to revoke."""
    store, ldap, service, _ = await _scoped_service(_GRP_A)
    try:
        ldap.present["jdoe"] = _principal("jdoe", *now)
        first = await service.reconcile_directory_sessions()
        assert [r.reason for r in first.revocations] == [reconcile.SCOPE_CHANGED]

        token = await _signed_in_ad_user(service, store, "jdoe")
        assert token is not None
        expected = (json.dumps(["IB_B"]), "ad") if now else (None, "ad")
        assert await _scope_of(store, "jdoe") == expected
        for _ in range(3):
            plan = await service.reconcile_directory_sessions()
            assert plan.revocations == (), "the pass revoked again after login wrote the scope"
        assert await service.identity_for_token(token) is not None
    finally:
        await store.close()


async def test_a_scope_revocation_sends_no_account_disabled_notice() -> None:
    """The account is not disabled, so the notice that says it is would be false. Login's own scope
    re-sync sends no notice either; the audit row and the alert carry the event."""
    store, ldap, service, _ = await _scoped_service(_GRP_A)
    try:
        notifier = _CapturingNotifier()
        service._security_notifier = notifier
        ldap.present["jdoe"] = _principal("jdoe")
        plan = await service.reconcile_directory_sessions()
        assert [r.reason for r in plan.revocations] == [reconcile.SCOPE_CHANGED]
        assert notifier.sent == []
    finally:
        await store.close()


#: vault BACKLOG #2140. The notice each revocation reason sends, decided once. ``None`` is no notice.
#: ACCOUNT_DISABLED says the directory reports the account disabled, so only the reason that READ
#: the disabled bit may send it.
_NOTICE_FOR_REASON: dict[str, str | None] = {
    "directory_disabled": ACCOUNT_DISABLED,
    "directory_absent": DIRECTORY_SESSIONS_ENDED,
    "directory_undetermined": DIRECTORY_SESSIONS_ENDED,
    # BACKLOG #2434. The row was never probed, so nothing read the disabled bit.
    "directory_object_id_missing": DIRECTORY_SESSIONS_ENDED,
    "roles_changed": ROLES_CHANGED,
    reconcile.SCOPE_CHANGED: None,
}

#: Every revocation reason the reconciler can plan, read from the code rather than listed here, so a
#: new reason fails the test below until its notice is decided in the table above.
_ALL_REVOCATION_REASONS = sorted(
    {*reconcile.REVOKE_REASONS.values(), "roles_changed", reconcile.SCOPE_CHANGED}
)


@pytest.mark.parametrize("reason", _ALL_REVOCATION_REASONS)
async def test_each_revocation_reason_sends_its_decided_notice(reason: str) -> None:
    """vault BACKLOG #2140. ``directory_absent`` and ``directory_undetermined`` never read the
    disabled bit, so they must not send ACCOUNT_DISABLED. Applied directly, so each reason is
    exercised whether or not a fixture directory can produce it."""
    assert reason in _NOTICE_FOR_REASON, f"no notice decided for revocation reason {reason!r}"
    store, _, service, _ = await _scoped_service(_GRP_A)
    try:
        notifier = _CapturingNotifier()
        service._security_notifier = notifier
        user = await store.get_user_by_username("jdoe")
        assert user is not None
        extra: dict[str, Any] = {}
        if reason == "roles_changed":
            # A target the account does not hold, so the write counts a change: a role revocation
            # that writes none sends the neutral notice instead (BACKLOG #6034).
            held = await store.get_user_role_ids(user.id)
            extra["role_ids"] = () if held else (Role.OPERATOR.value,)
        if reason == reconcile.SCOPE_CHANGED:
            extra.update(scope_changed=True, scope_from=user.channel_scope, scope_to=None)
        revocation = reconcile.SessionRevocation(user.id, user.username, reason=reason, **extra)
        assert (
            await service._apply_reconcile_revocation(
                revocation, watermark=await service._audit_watermark(), maps_held=True
            )
            == "reported"
        )
        expected = _NOTICE_FOR_REASON[reason]
        assert [e.event_type for e in notifier.sent] == ([] if expected is None else [expected])
        if expected is not None:
            # ``source`` words ROLES_CHANGED and ACCOUNT_DISABLED for the directory (vault
            # BACKLOG #3121); every reconciler notice carries it, and the revoke's count, which
            # is what lets a notice say the sessions ended (BACKLOG #6034).
            written = {"roles_written": True} if reason == "roles_changed" else {}
            assert notifier.sent[0].detail == {
                "reason": reason,
                "source": "directory",
                "sessions_revoked": 1,
                **written,
            }
    finally:
        await store.close()


async def test_an_undecided_whole_account_reason_falls_to_the_neutral_notice() -> None:
    """vault BACKLOG #2140. Only a READ disabled bit may say "disabled", so a whole-account reason
    the apply step does not name gets the neutral notice, never ACCOUNT_DISABLED."""
    store, _, service, _ = await _scoped_service(_GRP_A)
    try:
        notifier = _CapturingNotifier()
        service._security_notifier = notifier
        user = await store.get_user_by_username("jdoe")
        assert user is not None
        revocation = reconcile.SessionRevocation(
            user.id, user.username, reason="directory_synthetic_new_reason"
        )
        assert (
            await service._apply_reconcile_revocation(
                revocation, watermark=await service._audit_watermark(), maps_held=True
            )
            == "reported"
        )
        assert [e.event_type for e in notifier.sent] == [DIRECTORY_SESSIONS_ENDED]
    finally:
        await store.close()


# --- BACKLOG #3018: a refused audit write inside one account's apply does not end the pass ----------


def _refuse_first(
    monkeypatch: pytest.MonkeyPatch,
    store: MessageStore,
    action: str,
    refusal: Exception,
    *,
    via: str = "record_audit",
) -> list[str]:
    """Make the store refuse the first ``action`` row it sees. Returns the refused row's actor,
    once there is one, so a test can tell which account lost its row.

    ``via`` names the store method refused. ``_append_audit_row`` is the chain append inside a
    write, which a rename's ``auth.ad_username_refreshed`` row goes through since it commits with
    the rename (BACKLOG #3018 step 7); it never reaches ``record_audit``."""
    real = getattr(store, via)
    refused: list[str] = []

    async def failing(name: str, **kwargs: Any) -> Any:
        if name == action and not refused:
            refused.append(kwargs["actor"])
            raise refusal
        return await real(name, **kwargs)

    monkeypatch.setattr(store, via, failing)
    return refused


def _refuse_every_append(
    monkeypatch: pytest.MonkeyPatch, store: MessageStore, action: str
) -> list[str]:
    """Make the store refuse every ``action`` row, in a write's transaction and through
    ``record_audit`` alike, since both append through ``_append_audit_row``. Returns the actor of
    each refused append, in order."""
    real = store._append_audit_row
    refused: list[str] = []

    async def failing(name: str, **kwargs: Any) -> Any:
        if name == action:
            refused.append(kwargs["actor"])
            raise sqlite3.OperationalError("synthetic: disk I/O error")
        return await real(name, **kwargs)

    monkeypatch.setattr(store, "_append_audit_row", failing)
    return refused


def _logged_at_error(caplog: pytest.LogCaptureFixture, *needles: str) -> bool:
    return any(
        r.levelno == logging.ERROR and all(n in r.getMessage() for n in needles)
        for r in caplog.records
    )


async def _actors(store: MessageStore, action: str) -> list[str]:
    return sorted(a["actor"] for a in await store.list_audit() if a["action"] == action)


@pytest.mark.parametrize(
    "refusal",
    [sqlite3.OperationalError("synthetic: disk I/O error"), CipherError("synthetic: Transit down")],
    ids=["driver", "transit-mac"],
)
async def test_a_refused_revocation_audit_row_still_ends_the_sessions_and_tells_everyone(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, refusal: Exception
) -> None:
    """BACKLOG #3018 steps 1, 3, 4, 5 and 6. The store refuses the FIRST account's
    ``auth.ad_session_revoked`` row in the revoke's own transaction, so that revoke rolls back with
    it. Its sessions still end, without the row, and the row is then written on its own. Its user is
    still told, the pass goes on to the second account, and the returned plan still carries both, so
    the lifespan task still raises both alerts. The refusal is logged at ERROR naming the action
    and the account, and nothing pages, since no row was lost. Before #3018 the refusal raised out
    of the pass, after the sessions were already gone."""
    store = await MessageStore.open(":memory:")
    try:
        ldap = _FakeLdap({"jdoe": _principal("jdoe"), "asmith": _principal("asmith")})
        settings = _ad_settings(ad_session_recheck_strikes=1)
        service = AuthService(store, settings, ldap=ldap)  # type: ignore[arg-type]
        notifier = _CapturingNotifier()
        service._security_notifier = notifier
        await service.initialize()
        tokens = [await _signed_in_ad_user(service, store, n) for n in ("jdoe", "asmith")]
        notifier.sent.clear()
        refused = _refuse_first(
            monkeypatch, store, "auth.ad_session_revoked", refusal, via="_append_audit_row"
        )
        ldap.present.clear()  # both accounts leave the directory
        with caplog.at_level(logging.ERROR, logger="messagefoundry.auth.service"):
            plan = await service.reconcile_directory_sessions()
        assert len(refused) == 1, "no revocation audit write was refused"
        assert plan.aborted is None
        assert sorted(r.username for r in plan.revocations) == ["asmith", "jdoe"]
        for token in tokens:
            assert token is not None and await service.identity_for_token(token) is None
        rows = await _actors(store, "auth.ad_session_revoked")
        assert rows == ["asmith", "jdoe"], "the row was not written on its own after the refusal"
        assert sorted(e.username for e in notifier.sent) == ["asmith", "jdoe"], (
            "the refused account's user was not told"
        )
        assert _logged_at_error(caplog, "auth.ad_session_revoked", refused[0]), (
            "the refused write was not logged at ERROR naming the action and the account"
        )
        assert plan.audit_refused == (), "a row written on the second try was reported lost"
        sink = _Sink()
        _alert_reconcile_plan(plan, service, sink)
        revoked = sorted(e[1] for e in sink.events if e[0] == "ad_session_revoked")
        assert revoked == ["asmith", "jdoe"]
        assert not [e for e in sink.events if e[0] == "audit_write_failed"]
    finally:
        await store.close()


async def test_a_revocation_row_refused_twice_still_ends_the_sessions_and_pages(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """BACKLOG #3018 steps 2 and 4. The store refuses every ``auth.ad_session_revoked`` row, in the
    revoke's transaction and on its own. The sessions still end, so a refused record never keeps
    an account signed in; each user is still told and each revocation still alerts. The rows are
    lost, and the plan says so, so the lifespan task pages ``audit_write_failed`` once for the
    action. The control: a pass whose rows land pages no ``audit_write_failed``."""
    store = await MessageStore.open(":memory:")
    try:
        ldap = _FakeLdap({"jdoe": _principal("jdoe"), "asmith": _principal("asmith")})
        settings = _ad_settings(ad_session_recheck_strikes=1)
        service = AuthService(store, settings, ldap=ldap)  # type: ignore[arg-type]
        notifier = _CapturingNotifier()
        service._security_notifier = notifier
        await service.initialize()
        tokens = [await _signed_in_ad_user(service, store, n) for n in ("jdoe", "asmith")]
        notifier.sent.clear()
        refused = _refuse_every_append(monkeypatch, store, "auth.ad_session_revoked")
        ldap.present.clear()
        with caplog.at_level(logging.ERROR, logger="messagefoundry.auth.service"):
            plan = await service.reconcile_directory_sessions()
        assert sorted(refused) == ["asmith", "asmith", "jdoe", "jdoe"], (
            "each row was not tried twice"
        )
        for token in tokens:
            assert token is not None and await service.identity_for_token(token) is None
        assert await _actors(store, "auth.ad_session_revoked") == []
        assert sorted(e.username for e in notifier.sent) == ["asmith", "jdoe"]
        assert plan.audit_refused == ("auth.ad_session_revoked",) * 2
        sink = _Sink()
        _alert_reconcile_plan(plan, service, sink)
        assert sorted(e[1] for e in sink.events if e[0] == "ad_session_revoked") == [
            "asmith",
            "jdoe",
        ]
        assert [e for e in sink.events if e[0] == "audit_write_failed"] == [
            (
                "audit_write_failed",
                "directory-reconciler:auth.ad_session_revoked",
                {"action": "auth.ad_session_revoked"},
            )
        ]
        # Control: with the store taking rows again, a pass pages none.
        monkeypatch.undo()
        ldap.present["jdoe"] = _principal("jdoe")
        await _signed_in_ad_user(service, store, "jdoe")
        ldap.present.clear()
        control = await service.reconcile_directory_sessions()
        assert [r.username for r in control.revocations] == ["jdoe"]
        assert control.audit_refused == ()
    finally:
        await store.close()


@pytest.mark.parametrize("defect", [NotImplementedError, RecursionError, sqlite3.ProgrammingError])
async def test_a_defect_in_a_revocation_audit_write_is_still_raised(
    monkeypatch: pytest.MonkeyPatch, defect: type[Exception]
) -> None:
    """BACKLOG #3018. The soft write passes a store refusal and nothing else: a defect in the code
    still ends the pass, as it does for the pass's own rows (BACKLOG #2137). The defect is in the
    revoke's own append, so the revoke rolls back with it; the sessions are still ended, without
    the row, and the row is written on its own, before the defect is raised (BACKLOG #3018 step
    4)."""
    store = await MessageStore.open(":memory:")
    try:
        ldap = _FakeLdap({"jdoe": _principal("jdoe")})
        settings = _ad_settings(ad_session_recheck_strikes=1)
        service = AuthService(store, settings, ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        token = await _signed_in_ad_user(service, store, "jdoe")
        refused = _refuse_first(
            monkeypatch,
            store,
            "auth.ad_session_revoked",
            defect("synthetic"),
            via="_append_audit_row",
        )
        ldap.present.clear()
        with pytest.raises(defect):
            await service.reconcile_directory_sessions()
        assert refused == ["jdoe"]
        assert token is not None and await service.identity_for_token(token) is None
        assert await _actors(store, "auth.ad_session_revoked") == ["jdoe"], (
            "the row was not tried on its own before the defect was raised"
        )
    finally:
        await store.close()


async def _two_renamed_accounts(
    names: tuple[str, ...] = ("jdoe", "asmith"),
) -> tuple[MessageStore, AuthService, _CapturingNotifier]:
    """``names`` signed in, then renamed in the directory to ``<name>-new``."""
    store = await MessageStore.open(":memory:")
    try:
        ldap = _FakeLdap({n: _principal(n) for n in names})
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        notifier = _CapturingNotifier()
        service._security_notifier = notifier
        await service.initialize()
        for name in names:
            await _signed_in_ad_user(service, store, name)
        notifier.sent.clear()
        ldap.present = {
            f"{n}-new": _principal(f"{n}-new", object_id=_object_id_for(n)) for n in names
        }
    except BaseException:
        await store.close()
        raise
    return store, service, notifier


@pytest.mark.parametrize(
    "refusal",
    [
        sqlite3.OperationalError("synthetic: disk I/O error"),
        # The integrity class too: the append can raise it, and the store's wrapping is what keeps
        # it from the write-race arm (UsernameAuditAppendError, BACKLOG #3018 step 7).
        sqlite3.IntegrityError("synthetic: UNIQUE constraint failed: audit_log.seq"),
        CipherError("synthetic: Transit down"),
    ],
    ids=["driver", "integrity", "transit-mac"],
)
async def test_a_refused_rename_audit_row_rolls_the_rename_back_and_a_later_pass_writes_it(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, refusal: Exception
) -> None:
    """BACKLOG #3018 step 7: a directory rename is never applied without its audit row. The store
    refuses the first rename's ``auth.ad_username_refreshed`` row, which commits in the rename's own
    transaction, so that rename rolls back and its user is not told. The second rename is still
    applied, audited and told, and the pass returns its plan (step 1). The refusal is logged at
    ERROR, and is not read as a name conflict. A later pass then writes the rename, its row and its
    notice. Before step 7 the name moved, the row was lost, and no later pass ever wrote it."""
    store, service, notifier = await _two_renamed_accounts()
    try:
        refused = _refuse_first(
            monkeypatch, store, "auth.ad_username_refreshed", refusal, via="_append_audit_row"
        )
        with caplog.at_level(logging.WARNING, logger="messagefoundry.auth.service"):
            plan = await service.reconcile_directory_sessions()
        assert len(refused) == 1, "no rename audit row was refused"
        [lost] = refused
        [kept] = {"jdoe-new", "asmith-new"} - {lost}
        assert plan.aborted is None and len(plan.renames) == 2
        assert await store.get_user_by_username(lost) is None, "a rename stood without its row"
        assert await store.get_user_by_username(kept) is not None, "the next rename was skipped"
        assert await _actors(store, "auth.ad_username_refreshed") == [kept]
        told = [e.username for e in notifier.sent if e.event_type == USERNAME_CHANGED]
        assert told == [kept], "a rename that rolled back was told"
        # The line names the account by its id and by the name its row still holds (BACKLOG #2291's
        # rule), since no row holds the new name after the rollback.
        held = lost.removesuffix("-new")
        unrenamed = await store.get_user_by_username(held)
        assert unrenamed is not None
        assert _logged_at_error(
            caplog,
            "auth.ad_username_refreshed",
            f"account {unrenamed.id} ({held}, renaming to {lost})",
            "rolled back",
        ), "the refused rename was not logged at ERROR naming the account's id and both names"
        assert not await _actors(store, "auth.ad_username_refresh_conflict"), (
            "a refused audit append was audited as a name conflict"
        )
        assert not any("already held by another account" in r.getMessage() for r in caplog.records)
        assert not any("lost to another writer" in r.getMessage() for r in caplog.records)

        monkeypatch.undo()
        notifier.sent.clear()
        await service.reconcile_directory_sessions()
        assert await store.get_user_by_username(lost) is not None, "the later pass did not rename"
        assert await _actors(store, "auth.ad_username_refreshed") == sorted([kept, lost])
        told = [e.username for e in notifier.sent if e.event_type == USERNAME_CHANGED]
        assert told == [lost], "the later pass did not tell the renamed account"
    finally:
        await store.close()


@pytest.mark.parametrize("defect", [NotImplementedError, RecursionError, sqlite3.ProgrammingError])
async def test_a_defect_in_a_rename_audit_append_is_still_raised(
    monkeypatch: pytest.MonkeyPatch, defect: type[Exception]
) -> None:
    """BACKLOG #3018. The reconciler passes a store refusal of the rename's row and nothing else:
    a defect still ends the pass, as it does for the pass's own rows. The rename rolled back."""
    store, service, _notifier = await _two_renamed_accounts()
    try:
        refused = _refuse_first(
            monkeypatch,
            store,
            "auth.ad_username_refreshed",
            defect("synthetic"),
            via="_append_audit_row",
        )
        with pytest.raises(defect):
            await service.reconcile_directory_sessions()
        assert len(refused) == 1
        assert await store.get_user_by_username(refused[0]) is None
    finally:
        await store.close()


async def test_a_refused_rename_conflict_audit_row_does_not_end_the_pass(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """BACKLOG #3018, the third bare write: ``auth.ad_username_refresh_conflict`` in the nested
    refusal helper. Refused on the reconciler, it is logged at ERROR, the lockout warning still
    reaches the log, and the pass returns its plan."""
    store = await MessageStore.open(":memory:")
    try:
        ldap = _FakeLdap({"jdoe": _principal("jdoe")})
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        await _signed_in_ad_user(service, store, "jdoe")
        await store.create_user(
            user_id="departed-row",
            username="jbloggs",
            auth_provider="ad",
            password_generated=False,
            audits=(),
        )
        refusal = sqlite3.OperationalError("synthetic: disk I/O error")
        refused = _refuse_first(monkeypatch, store, "auth.ad_username_refresh_conflict", refusal)
        ldap.present = {"jbloggs": _principal("jbloggs", object_id=_object_id_for("jdoe"))}
        with caplog.at_level(logging.WARNING, logger="messagefoundry.auth.service"):
            plan = await service.reconcile_directory_sessions()
        assert refused == ["jdoe"], "the conflict audit write was not refused"
        assert plan.aborted is None
        assert _logged_at_error(caplog, "auth.ad_username_refresh_conflict", "jdoe")
        assert any("already held by another account" in r.getMessage() for r in caplog.records)
    finally:
        await store.close()


@pytest.mark.parametrize(
    "refusal",
    [
        sqlite3.OperationalError("synthetic: disk I/O error"),
        sqlite3.IntegrityError("synthetic: UNIQUE constraint failed: audit_log.seq"),
    ],
    ids=["driver", "integrity"],
)
async def test_the_login_path_rename_still_fails_on_a_refused_audit_write(
    monkeypatch: pytest.MonkeyPatch, refusal: Exception
) -> None:
    """BACKLOG #3018 leaves sign-in alone: only the reconciler passes ``audit_soft``. Called the way
    the login path calls it, a refused ``auth.ad_username_refreshed`` row still raises its own
    error, and since step 7 the rename rolls back with it, so the name never moves without its row.
    An integrity error from the append raises too, rather than being read as a lost race."""
    store, service, notifier = await _two_renamed_accounts(("jdoe",))
    try:
        jdoe = await store.get_user_by_username("jdoe")
        assert jdoe is not None
        refused = _refuse_first(
            monkeypatch, store, "auth.ad_username_refreshed", refusal, via="_append_audit_row"
        )
        with pytest.raises(type(refusal), match="synthetic"):
            await service._refresh_cached_username(
                user_id=jdoe.id,
                old_username="jdoe",
                new_username="jdoe-new",
                held=None,
                from_plan=False,
                audit_soft=False,
            )
        assert refused == ["jdoe-new"]
        after = await store.get_user(jdoe.id)
        assert after is not None and after.username == "jdoe", "the rename stood without its row"
        assert not await _actors(store, "auth.ad_username_refreshed")
        assert not await _actors(store, "auth.ad_username_refresh_conflict")
        assert not [e for e in notifier.sent if e.event_type == USERNAME_CHANGED]
    finally:
        await store.close()


def _seal_refusing_rename(
    store: MessageStore, refused_id: str, refusal: Callable[[str], Exception]
) -> list[str]:
    """Make ``set_user_username`` raise ``refusal(user_id)`` for ``refused_id`` alone, as the
    store's write helper does for a row whose seal does not hold at the write. Returns the ids it
    refused."""
    real = store.set_user_username
    refused: list[str] = []

    async def renaming(
        user_id: str,
        username: str,
        *,
        expected_username: str,
        now: float | None = None,
        audits: Sequence[AuditAppend],
    ) -> bool:
        if user_id == refused_id:
            refused.append(user_id)
            raise refusal(user_id)
        return await real(
            user_id, username, expected_username=expected_username, now=now, audits=audits
        )

    store.set_user_username = renaming  # type: ignore[method-assign]
    return refused


#: Two of the answers the store's write helper refuses a rename's write with (ADR 0217 (c) step 1),
#: the phrase the ERROR line names it by, and the audit row its report writes. The third, an
#: Outage, is raised to the reconcile loop, which stops the renames (vault BACKLOG #3069 item 1;
#: test_an_outage_at_a_rename_stops_the_renames_and_keeps_the_revocation_alerts).
_SEAL_REFUSALS = [
    pytest.param(
        lambda uid: RowSealError("user", uid),
        "its record failed its integrity check",
        AUTHORITY_SEAL_FAILED_ACTION,
        id="forged",
    ),
    pytest.param(
        lambda uid: RowSealUnverifiableError("user", uid),
        "could not verify",
        AUTHORITY_SEAL_UNVERIFIABLE_ACTION,
        id="unverifiable",
    ),
]


@pytest.mark.parametrize(("refusal", "phrase", "reported"), _SEAL_REFUSALS)
async def test_a_rename_whose_seal_is_refused_at_the_write_does_not_end_the_pass(
    caplog: pytest.LogCaptureFixture,
    refusal: Callable[[str], Exception],
    phrase: str,
    reported: str | None,
) -> None:
    """Vault BACKLOG #3069 note T2. The store refuses the first rename's write over its seal:
    Forged or Unverifiable. The reconciler logs it at ERROR, reports it as an admin read reports
    the same answer, and goes on, so the second account's rename still applies. No audit write was
    refused, so the pass pages no ``audit_write_failed``. Forged pages ``integrity_drift`` through
    the integrity alert; Unverifiable pages through the store's seal pager. Called the way the
    login path calls it, each refusal is raised."""
    store, service, notifier = await _two_renamed_accounts()
    try:
        alerts: list[str] = []
        service._integrity_alert = alerts.append
        pages: list[str] = []
        store.seal_pager().arm(lambda subject, reason: pages.append(subject))
        jdoe = await store.get_user_by_username("jdoe")
        assert jdoe is not None
        refused = _seal_refusing_rename(store, jdoe.id, refusal)
        with caplog.at_level(logging.WARNING, logger="messagefoundry.auth.service"):
            plan = await service.reconcile_directory_sessions()
        assert refused == [jdoe.id], "the seal refusal was not reached"
        assert plan.aborted is None and len(plan.renames) == 2
        assert await store.get_user_by_username("asmith-new") is not None, (
            "the rename after the refused one was skipped"
        )
        still = await store.get_user(jdoe.id)
        assert still is not None and still.username == "jdoe"
        assert plan.audit_refused == (), "a refusal no audit write met paged audit_write_failed"
        assert _logged_at_error(caplog, f"account {jdoe.id} (jdoe, renaming to jdoe-new)", phrase)
        if reported is None:
            assert pages and not alerts, "the Outage did not page through the seal pager"
        else:
            assert len(await store.list_audit(action=reported)) == 1
            assert alerts if reported == AUTHORITY_SEAL_FAILED_ACTION else pages, (
                "the seal refusal did not page"
            )
        told = [e.username for e in notifier.sent if e.event_type == USERNAME_CHANGED]
        assert told == ["asmith-new"]

        with pytest.raises(type(refusal(jdoe.id))):
            await service._refresh_cached_username(
                user_id=jdoe.id,
                old_username="jdoe",
                new_username="jdoe-new",
                held=None,
                from_plan=False,
                audit_soft=False,
            )
    finally:
        await store.close()


# --- vault BACKLOG #3069 item 1: a Vault transit answer at the rename's reads ---------------------

#: The two answers a checked read raises (a Forged record reads as ``refused`` instead). An
#: Unverifiable answer skips that one rename; an Outage is paged once and stops the renames, and
#: the pass still returns its plan.
_READ_ANSWERS = [
    pytest.param(lambda: TransitSealUnverifiableError("user", 1, 2), id="unv"),
    pytest.param(TransitSealUnavailableError, id="outage"),
]

#: At least these checked reads of one rename: the loop's read of the new name's holder, the
#: refresh's pre-read of the account's own record, the pre-check's re-read of the holder, and the
#: re-read by id after a write that wrote nothing.
_RENAME_READS = ["holder", "pre-read", "re-read", "after-write"]


def _seal_answer_at_next_check(service: AuthService, answer: Callable[[], Exception]) -> list[bool]:
    """Make the next ``_verified`` call on a record raise ``answer()`` once the returned list is
    armed (``armed.append(True)``); it disarms itself as it raises."""
    real = service._verified
    armed: list[bool] = []

    async def verified(user: UserRecord | None) -> Any:
        if armed and user is not None:
            armed.clear()
            raise answer()
        return await real(user)

    service._verified = verified  # type: ignore[method-assign]
    return armed


@pytest.mark.parametrize("read", _RENAME_READS)
@pytest.mark.parametrize("answer", _READ_ANSWERS)
async def test_a_transit_answer_at_a_rename_read(
    caplog: pytest.LogCaptureFixture,
    read: str,
    answer: Callable[[], Exception],
) -> None:
    """Vault BACKLOG #3069 item 1. Vault transit could not verify, or did not answer for, the
    record one of ``jdoe``'s rename reads checked.

    Unverifiable: the loop logs it at ERROR, pages nothing, skips that rename, and the pass returns
    its plan with ``asmith``'s rename applied (the plan's order is not fixed, so that rename may
    run first). RED when: the answer escapes the pass, or it pages.

    Outage (Manager decisions, 2026-11-22): the key service is down, so the loop pages it once and
    stops the renames, and the pass still returns its plan (on main it raised out of the pass,
    unpaged). RED when: the answer escapes the pass, or the Outage is not paged once.

    Called the way the login path calls it, either answer is raised."""
    store, service, notifier = await _two_renamed_accounts()
    try:
        pages: list[str] = []
        store.seal_pager().arm(lambda subject, reason: pages.append(subject))
        jdoe = await store.get_user_by_username("jdoe")
        asmith = await store.get_user_by_username("asmith")
        assert jdoe is not None and asmith is not None
        armed = _seal_answer_at_next_check(service, answer)
        reached: list[str] = []
        real_by_id = store.get_user
        real_by_name = store.get_user_by_username
        real_rename = store.set_user_username
        real_refresh = service._refresh_cached_username
        renaming: list[str] = []
        wrote: list[bool] = []

        def arm(here: str) -> None:
            if read == here and not reached:
                reached.append(read)
                armed.append(True)

        async def by_id(user_id: str) -> UserRecord | None:
            if renaming == [jdoe.id] and user_id == jdoe.id:
                arm("after-write" if wrote else "pre-read")
            return await real_by_id(user_id)

        async def by_name(username: str) -> UserRecord | None:
            if read in ("holder", "re-read") and username == "jdoe-new":
                # A row holds the new name, so a read of it checks a record.
                arm("re-read" if renaming else "holder")
                return await real_by_id(asmith.id)
            return await real_by_name(username)

        async def rename(user_id: str, username: str, **kwargs: Any) -> bool:
            if read == "after-write" and user_id == jdoe.id:
                wrote.append(True)
                return False  # the write wrote nothing, so the refresh reads the row again
            return await real_rename(user_id, username, **kwargs)

        async def refresh(**kwargs: Any) -> None:
            renaming.append(kwargs["user_id"])
            try:
                await real_refresh(**kwargs)
            finally:
                renaming.clear()

        store.get_user = by_id  # type: ignore[method-assign]
        store.get_user_by_username = by_name  # type: ignore[method-assign]
        store.set_user_username = rename  # type: ignore[method-assign]
        service._refresh_cached_username = refresh  # type: ignore[method-assign]
        outage = answer is TransitSealUnavailableError
        with caplog.at_level(logging.WARNING, logger="messagefoundry.auth.service"):
            plan = await service.reconcile_directory_sessions()
        assert reached == [read], "the read was not reached"
        still = await real_by_id(jdoe.id)
        assert still is not None and still.username == "jdoe"
        assert plan.aborted is None and len(plan.renames) == 2
        if outage:
            assert len(pages) == 1, "the Outage was not paged exactly once"
            assert _logged_at_error(caplog, f"account {jdoe.id} (renaming to jdoe-new)", "not")
        else:
            assert await real_by_name("asmith-new") is not None, "the other rename was skipped"
            assert _logged_at_error(
                caplog, f"account {jdoe.id} (renaming to jdoe-new)", "could not verify"
            )
            assert pages == [], "an Unverifiable read answer paged"
            told = [e.username for e in notifier.sent if e.event_type == USERNAME_CHANGED]
            assert told == ["asmith-new"]

        if read == "pre-read":
            armed.append(True)
            with pytest.raises(type(answer())):
                await real_refresh(
                    user_id=jdoe.id,
                    old_username="jdoe",
                    new_username="jdoe-new",
                    held=None,
                    from_plan=False,
                    audit_soft=False,
                )
    finally:
        await store.close()


async def _renames_beside_a_revocation() -> tuple[MessageStore, AuthService, list[str]]:
    """``jdoe`` and ``asmith`` signed in and renamed in the directory, and ``bob`` signed in and
    gone from it, so one pass at one strike plans two renames and one revocation."""
    store = await MessageStore.open(":memory:")
    try:
        names = ("jdoe", "asmith", "bob")
        ldap = _FakeLdap({n: _principal(n) for n in names})
        service = AuthService(
            store,
            _ad_settings(ad_session_recheck_strikes=1),
            ldap=ldap,  # type: ignore[arg-type]
        )
        await service.initialize()
        for name in names:
            assert await _signed_in_ad_user(service, store, name) is not None
        ldap.present = {
            f"{n}-new": _principal(f"{n}-new", object_id=_object_id_for(n))
            for n in ("jdoe", "asmith")
        }
        pages: list[str] = []
        store.seal_pager().arm(lambda subject, reason: pages.append(subject))
    except BaseException:
        await store.close()
        raise
    return store, service, pages


class _RevokedSink(LoggingAlertSink):
    def __init__(self) -> None:
        self.revoked: list[str] = []

    def ad_session_revoked(self, name: str, *, reason: str) -> None:
        self.revoked.append(name)


@pytest.mark.parametrize("where", ["read", "write"])
async def test_an_outage_at_a_rename_stops_the_renames_and_keeps_the_revocation_alerts(
    where: str,
) -> None:
    """Vault BACKLOG #3069 item 1, Manager decisions 2026-11-22. An Outage at the first rename's
    read stops the rename loop, but the pass returns its plan, so ``bob``'s applied revocation
    still raises its ``ad_session_revoked`` alert, and the Outage is paged exactly once. With
    ``write`` the first rename's write meets the Outage instead, and the loop stops the same way.
    RED when: the Outage raises out of the pass (no plan, no alert), a rename after it is applied,
    or it pages more than once."""
    from messagefoundry.api.app import _alert_reconcile_plan

    store, service, pages = await _renames_beside_a_revocation()
    try:
        real_verified = service._verified
        real_rename = store.set_user_username
        renamed: list[str] = []

        async def rename(user_id: str, username: str, **kwargs: Any) -> bool:
            renamed.append(username)
            if where == "write" and len(renamed) == 1:
                raise TransitSealUnavailableError()
            return await real_rename(user_id, username, **kwargs)

        async def verified(user: UserRecord | None) -> Any:
            # With ``read``, the first checked read once the renames begin is refused.
            if where == "read" and renaming and user is not None and not refused:
                refused.append(user.id)
                raise TransitSealUnavailableError()
            return await real_verified(user)

        refused: list[str] = []
        renaming: list[bool] = []
        real_load_by_name = service._load_user_by_username

        async def load_by_name(username: str) -> VerifiedUser | None:
            if username.endswith("-new"):
                renaming.append(True)
            return await real_load_by_name(username)

        service._load_user_by_username = load_by_name  # type: ignore[method-assign]
        service._verified = verified  # type: ignore[method-assign]
        store.set_user_username = rename  # type: ignore[method-assign]

        plan = await service.reconcile_directory_sessions()

        assert refused or where == "write", "no checked read met the outage"
        assert len(renamed) == (1 if where == "write" else 0), "a rename ran past the outage"
        assert plan.aborted is None
        assert [r.username for r in plan.revocations] == ["bob"]
        assert len(pages) == 1, f"one outage paged {len(pages)} times"
        for name in ("jdoe-new", "asmith-new"):
            assert await store.get_user_by_username(name) is None, name
        sink = _RevokedSink()
        _alert_reconcile_plan(plan, service, sink)
        assert sink.revoked == ["bob"], "the applied revocation lost its alert"
    finally:
        await store.close()


async def test_a_sign_in_rename_raises_an_outage_at_the_write() -> None:
    """Vault BACKLOG #3069 item 1. Called the way the login path calls it (``audit_soft`` off), an
    Outage at the rename's write is raised, as the other seal answers are. RED when: the write arm
    logs and goes on for a sign-in."""
    store, service, _notifier = await _two_renamed_accounts()
    try:
        jdoe = await store.get_user_by_username("jdoe")
        assert jdoe is not None
        _seal_refusing_rename(store, jdoe.id, lambda _uid: TransitSealUnavailableError())
        with pytest.raises(TransitSealUnavailableError):
            await service._refresh_cached_username(
                user_id=jdoe.id,
                old_username="jdoe",
                new_username="jdoe-new",
                held=None,
                from_plan=False,
                audit_soft=False,
            )
    finally:
        await store.close()


# --- vault BACKLOG #3023 residual (1): the reconciler's revoke is the post-commit revoke's ----------


async def _two_absent_accounts() -> tuple[MessageStore, AuthService, list[str]]:
    """``jdoe`` and ``asmith`` signed in, then gone from the directory, so a pass at one strike
    plans a revocation for each. Returns their tokens' hashes."""
    store = await MessageStore.open(":memory:")
    try:
        ldap = _FakeLdap({n: _principal(n) for n in ("jdoe", "asmith")})
        settings = _ad_settings(ad_session_recheck_strikes=1)
        service = AuthService(store, settings, ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        hashes = []
        for name in ("jdoe", "asmith"):
            token = await _signed_in_ad_user(service, store, name)
            assert token is not None
            hashes.append(hash_token(token))
        ldap.present.clear()
    except BaseException:
        await store.close()
        raise
    return store, service, hashes


def _refusing_revokes(store: MessageStore, times: int | None) -> list[str]:
    """Make ``revoke_user_sessions`` raise ``StoreAcquireTimeout`` on its first ``times`` calls
    (``None``: every call). Returns the account id of each call."""
    real = store.revoke_user_sessions
    calls: list[str] = []

    async def revoke(user_id: str, **kwargs: Any) -> RevokeResult:
        calls.append(user_id)
        if times is None or len(calls) <= times:
            raise StoreAcquireTimeout("synthetic pool shortage")
        return await real(user_id, **kwargs)

    store.revoke_user_sessions = revoke  # type: ignore[method-assign]
    return calls


async def _live_sessions(store: MessageStore, hashes: list[str]) -> list[str]:
    live = []
    for h in hashes:
        row = await store.get_session(h)
        if row is not None and row.revoked_at is None:
            live.append(h)
    return live


async def test_a_reconciler_revoke_refused_twice_lands_on_its_third_attempt(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The attempt with the row and the retry without it are both refused; a third attempt, as
    ``_revoke_after_commit`` makes, ends the sessions. Before, the pass raised after the second,
    with the sessions live and no row saying so."""
    monkeypatch.setattr(service_module, "_POST_COMMIT_REVOKE_BACKOFF_SECONDS", 0.0)
    store, service, hashes = await _two_absent_accounts()
    try:
        calls = _refusing_revokes(store, 2)
        plan = await service.reconcile_directory_sessions()
        assert plan.aborted is None and len(plan.revocations) == 2
        assert calls[:3] == [calls[0]] * 3, "the first account's revoke was not run three times"
        assert await _live_sessions(store, hashes) == []
        assert not await store.list_audit(action=SESSIONS_REVOKE_FAILED_ACTION)
        assert await _actors(store, "auth.ad_session_revoked") == ["asmith", "jdoe"], (
            "a revoke that landed without its row did not write the row on its own"
        )
        assert plan.audit_refused == ()
    finally:
        await store.close()


async def test_a_reconciler_revoke_refused_every_time_is_recorded_and_raised(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Refused on every attempt, the revoke is given up on after the attempts the post-commit
    revoke allows, its ``auth.sessions_revoke_failed`` row says the revocation committed nothing
    and counts the revocation it left, and the pass raises, as a failed revoke always did. The
    ERROR line names the account by id and claims no committed change."""
    monkeypatch.setattr(service_module, "_POST_COMMIT_REVOKE_BACKOFF_SECONDS", 0.0)
    store, service, hashes = await _two_absent_accounts()
    try:
        calls = _refusing_revokes(store, None)
        with (
            caplog.at_level(logging.ERROR, logger="messagefoundry.auth.service"),
            pytest.raises(StoreAcquireTimeout),
        ):
            await service.reconcile_directory_sessions()
        assert _logged_at_error(
            caplog, f"account {calls[0]} after", "(it committed no change)", "may stay live"
        )
        assert len(calls) == service_module._POST_COMMIT_REVOKE_ATTEMPTS
        assert set(calls) == {calls[0]}, "the pass went on to the next account"
        assert await _live_sessions(store, hashes) == hashes
        [missed] = await store.list_audit(action=SESSIONS_REVOKE_FAILED_ACTION)
        assert missed["actor"] is None, "the account's own security feed would show the miss"
        assert json.loads(missed["detail"]) == {
            "user_id": calls[0],
            "change": "ad_reconcile_directory_absent",
            "attempts": service_module._POST_COMMIT_REVOKE_ATTEMPTS,
            "error": "StoreAcquireTimeout",
            "committed": "nothing",
            "accounts_not_attempted": 1,
        }
    finally:
        await store.close()


async def test_a_reconciler_revoke_past_the_budget_is_not_run_again(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The budget holds: past it, the retry without the row, which always runs, is the last
    attempt. Budget 0 stands in for a slow refusal."""
    monkeypatch.setattr(service_module, "_POST_COMMIT_REVOKE_BUDGET_SECONDS", 0.0)
    store, service, _hashes = await _two_absent_accounts()
    try:
        calls = _refusing_revokes(store, None)
        with pytest.raises(StoreAcquireTimeout):
            await service.reconcile_directory_sessions()
        assert len(calls) == 2
        [missed] = await store.list_audit(action=SESSIONS_REVOKE_FAILED_ACTION)
        assert json.loads(missed["detail"])["attempts"] == 2
    finally:
        await store.close()


async def test_a_defect_in_the_reconciler_revoke_retry_is_raised_at_once() -> None:
    """A defect is not a store refusal: the retry without the row raises it at once, unretried and
    unrecorded."""
    store, service, _hashes = await _two_absent_accounts()
    try:
        calls: list[str] = []

        async def broken(user_id: str, **kwargs: Any) -> RevokeResult:
            calls.append(user_id)
            raise sqlite3.ProgrammingError("synthetic bad bind")

        store.revoke_user_sessions = broken  # type: ignore[method-assign]
        with pytest.raises(sqlite3.ProgrammingError):
            await service.reconcile_directory_sessions()
        assert len(calls) == 2, "the attempt with the row, then one retry without it"
        assert not await store.list_audit(action=SESSIONS_REVOKE_FAILED_ACTION)
    finally:
        await store.close()


# --- BACKLOG #3085 item 2: the second of two reconcilers revoking one account -----------------------


def _revoked_rows(rows: list[Any]) -> list[dict[str, Any]]:
    return [json.loads(a["detail"]) for a in rows if a["action"] == "auth.ad_session_revoked"]


_Planted = Literal["before_pass", "before_listing", "during_listing"]


async def _absent_pass_with_sessions_gone_first(
    monkeypatch: pytest.MonkeyPatch,
    *,
    other_reconciler_row: bool,
    planted: _Planted | None = None,
    keyed: bool = False,
) -> tuple[reconcile.ReconcilePlan, list[dict[str, Any]], list[str], list[Any]]:
    """Run one pass over ``jdoe``, now absent, whose sessions end between the plan and the apply.

    With ``other_reconciler_row`` the sessions are ended by a second reconciler, which writes its
    own ``auth.ad_session_revoked`` row first. Without it the user signed out mid-pass.
    ``planted`` writes one more matching row through the store's own writer: before the pass
    starts, after it loads the accounts but before it lists their sessions, or while it lists
    them. ``keyed`` opens a store whose audit chain is
    HMAC-keyed. Returns the plan, the revoked rows, the notices and the ``ad_session_revoked``
    alerts."""
    if keyed:
        cipher = make_cipher(generate_key())
        store = await MessageStore.open(
            ":memory:", cipher=cipher, audit_mac_key=cipher.audit_mac_key()
        )
    else:
        store = await MessageStore.open(":memory:")
    try:
        ldap = _FakeLdap({"jdoe": _principal("jdoe")})
        settings = _ad_settings(ad_session_recheck_strikes=1)
        service = AuthService(store, settings, ldap=ldap)  # type: ignore[arg-type]
        notifier = _CapturingNotifier()
        service._security_notifier = notifier
        await service.initialize()
        token = await _signed_in_ad_user(service, store, "jdoe")
        notifier.sent.clear()
        real_elsewhere = service._already_revoked_elsewhere

        # Just before this pass reads its evidence, which since BACKLOG #3018 step 4 is read
        # before its own revoke: that revoke commits this pass's row, which the read would find.
        async def sessions_gone_first(
            revocation: reconcile.SessionRevocation, *, watermark: Any
        ) -> bool:
            # The other reconciler, or the user's sign-out.
            ended = await store.revoke_user_sessions(revocation.user_id, audit=no_audit_row)
            if other_reconciler_row:
                await service._audit(
                    "auth.ad_session_revoked",
                    actor="jdoe",
                    detail=json.dumps({"reason": "directory_absent", "sessions": ended.count}),
                )
            return await real_elsewhere(revocation, watermark=watermark)

        monkeypatch.setattr(service, "_already_revoked_elsewhere", sessions_gone_first)
        absent_row = json.dumps({"reason": "directory_absent", "sessions": 1})
        if planted == "before_pass":
            await store.record_audit(
                "auth.ad_session_revoked", actor="jdoe", detail=absent_row, now=time.time() - 60
            )
        elif planted == "before_listing":
            real_load = service._load_users

            async def row_after_loading() -> Any:
                loaded = await real_load()
                await store.record_audit("auth.ad_session_revoked", actor="jdoe", detail=absent_row)
                return loaded

            monkeypatch.setattr(service, "_load_users", row_after_loading)
        elif planted == "during_listing":
            real_list = store.list_sessions
            written: list[bool] = []

            async def row_while_listing(user_id: str, **kwargs: Any) -> list[Any]:
                if not written:
                    written.append(True)
                    await store.record_audit(
                        "auth.ad_session_revoked", actor="jdoe", detail=absent_row
                    )
                return await real_list(user_id, **kwargs)

            monkeypatch.setattr(store, "list_sessions", row_while_listing)
        ldap.present.clear()
        plan = await service.reconcile_directory_sessions()
        assert plan.aborted is None
        assert token is not None and await service.identity_for_token(token) is None
        rows = _revoked_rows(await store.list_audit())
        sink = _Sink()
        _alert_reconcile_plan(plan, service, sink)
        alerts = [e for e in sink.events if e[0] == "ad_session_revoked"]
        return plan, rows, [e.event_type for e in notifier.sent], alerts
    finally:
        await store.close()


@pytest.mark.parametrize("keyed", [True, False])
async def test_a_second_reconciler_revoking_one_absent_account_audits_zero(
    monkeypatch: pytest.MonkeyPatch, keyed: bool
) -> None:
    """BACKLOG #3085 item 2, owner ruling B258-R7 and vault BACKLOG #3750 item 33, through the
    whole pass. Another reconciler ends the account's sessions, and writes its row, between this
    pass's plan and its apply. This pass still writes its ``auth.ad_session_revoked`` row, with
    ``sessions: 0``. On a keyed chain the other row verifies, so this repeat is quiet: no alert
    and no notice. On a keyless chain no row is evidence, so it alerts and notifies."""
    plan, rows, notices, alerts = await _absent_pass_with_sessions_gone_first(
        monkeypatch, other_reconciler_row=True, keyed=keyed
    )
    assert [r["sessions"] for r in rows] == [0, 1], "the revocation wrote no row"
    if keyed:
        assert plan.revocations == () and notices == [] and alerts == []
    else:
        assert [r.reason for r in plan.revocations] == ["directory_absent"]
        assert notices == [DIRECTORY_SESSIONS_ENDED]
        assert len(alerts) == 1


@pytest.mark.parametrize(
    ("planted", "quiet"),
    [("before_pass", False), ("before_listing", False), ("during_listing", True)],
)
async def test_a_keyed_pass_counts_only_a_row_written_after_the_listing_began(
    monkeypatch: pytest.MonkeyPatch, planted: _Planted, quiet: bool
) -> None:
    """Owner ruling B258-R7 on a keyed chain. The watermark is read per account, just before the
    session listing, so a verified matching row written while the pass lists sessions is a repeat
    and the revocation is quiet. One written before the pass, or after the pass loaded its accounts
    but before that listing, is not. A watermark read once per pass, or after the listing, fails
    one of these placements."""
    plan, _rows, notices, alerts = await _absent_pass_with_sessions_gone_first(
        monkeypatch, other_reconciler_row=False, planted=planted, keyed=True
    )
    if quiet:
        assert plan.revocations == () and notices == [] and alerts == []
    else:
        assert [r.reason for r in plan.revocations] == ["directory_absent"]
        assert notices == [DIRECTORY_SESSIONS_ENDED]
        assert len(alerts) == 1


async def test_an_absent_account_that_signs_out_mid_pass_still_alerts_and_is_told(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Owner ruling 2026-10-17 ("Keep disable notices"). The user signs out between the plan and
    the apply, so the revocation ends no session. An absent account's revocation still alerts and
    still sends its notice, the neutral one an absent account gets (vault BACKLOG #2140)."""
    plan, rows, notices, alerts = await _absent_pass_with_sessions_gone_first(
        monkeypatch, other_reconciler_row=False
    )
    assert [r.reason for r in plan.revocations] == ["directory_absent"]
    assert [r["sessions"] for r in rows] == [0]
    assert notices == [DIRECTORY_SESSIONS_ENDED]
    assert len(alerts) == 1


@pytest.mark.parametrize("planted", get_args(_Planted))
async def test_a_foreign_revocation_row_does_not_silence_the_alert(
    monkeypatch: pytest.MonkeyPatch, planted: _Planted
) -> None:
    """Vault BACKLOG #3750 item 33, on a KEYLESS chain. A matching ``auth.ad_session_revoked`` row
    this pass did not write, wherever it lands, does not silence the revocation's alert or its
    notice, because a keyless row's hash is one anyone who can write the table can recompute. The
    ``during_listing`` placement went quiet under PR 2366's earlier, unverified evidence read. On
    a keyed chain the same row is sealed by the store's writer and is a verified repeat; see
    ``test_a_keyed_pass_counts_only_a_row_written_after_the_listing_began``."""
    plan, rows, notices, alerts = await _absent_pass_with_sessions_gone_first(
        monkeypatch, other_reconciler_row=False, planted=planted
    )
    assert [r.reason for r in plan.revocations] == ["directory_absent"], "a forged row silenced it"
    assert sorted(r["sessions"] for r in rows) == [0, 1]
    assert notices == [DIRECTORY_SESSIONS_ENDED]
    assert len(alerts) == 1


async def _signed_out(store: MessageStore, username: str) -> UserRecord:
    user = await store.get_user_by_username(username)
    assert user is not None
    await store.revoke_user_sessions(
        user.id, audit=no_audit_row
    )  # the user signed out before the apply
    return user


async def test_a_disabled_account_that_signs_out_mid_pass_still_alerts_and_is_told() -> None:
    """Owner ruling 2026-10-17 ("Keep disable notices"). A disabled account's revocation that ends
    no session, because the user signed out mid-pass, still reports and sends ACCOUNT_DISABLED."""
    store, _, service, _ = await _scoped_service(_GRP_A)
    try:
        notifier = _CapturingNotifier()
        service._security_notifier = notifier
        user = await _signed_out(store, "jdoe")
        revocation = reconcile.SessionRevocation(
            user.id, user.username, reason="directory_disabled"
        )
        assert (
            await service._apply_reconcile_revocation(
                revocation, watermark=await service._audit_watermark(), maps_held=True
            )
            == "reported"
        )
        assert [e.event_type for e in notifier.sent] == [ACCOUNT_DISABLED]
        assert [r["sessions"] for r in _revoked_rows(await store.list_audit())] == [0]
    finally:
        await store.close()


@pytest.mark.parametrize("reason", ["directory_disabled", "directory_absent"])
async def test_a_repeat_revocation_on_an_unkeyed_chain_still_reports(reason: str) -> None:
    """Vault BACKLOG #3750 item 33. On a keyless audit chain anyone who can write the table can
    recompute a row's hash, so no row there is evidence: a repeat revocation of a disabled or
    absent account reports, though the first apply's row sits above the watermark."""
    store, _, service, _ = await _scoped_service(_GRP_A)
    try:
        notifier = _CapturingNotifier()
        service._security_notifier = notifier
        user = await _signed_out(store, "jdoe")
        watermark = await service._audit_watermark()
        revocation = reconcile.SessionRevocation(user.id, user.username, reason=reason)
        for _ in range(2):
            assert (
                await service._apply_reconcile_revocation(
                    revocation, watermark=watermark, maps_held=True
                )
                == "reported"
            )
        assert len(notifier.sent) == 2
        assert len(_revoked_rows(await store.list_audit())) == 2
    finally:
        await store.close()


async def _forge_revocation_row(store: MessageStore, reason: str) -> None:
    """Insert an ``auth.ad_session_revoked`` row straight into the table, at the next sequence
    number, as a writer of the database who holds no audit key could: its hash is the keyless
    SHA-256 a forger can compute, not the chain's HMAC."""
    seq, head = await store.audit_anchor()
    detail = json.dumps({"reason": reason, "sessions": 1})
    now = time.time()
    forged = audit_row_hash(
        head,
        seq=seq + 1,
        ts=now,
        actor="jdoe",
        action="auth.ad_session_revoked",
        channel_id=None,
        detail=detail,
        client=None,
    )
    await store._db.execute(
        "INSERT INTO audit_log (seq, ts, actor, action, channel_id, detail, client, row_hash)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (seq + 1, now, "jdoe", "auth.ad_session_revoked", None, detail, None, forged),
    )
    await store._db.commit()


@pytest.mark.parametrize("reason", ["directory_disabled", "directory_absent"])
async def test_a_forged_revocation_row_does_not_silence_a_repeat_on_a_keyed_chain(
    reason: str,
) -> None:
    """Vault BACKLOG #3750 item 33. On a keyed chain a row inserted by a database writer who holds
    no audit key fails its MAC, so it is not evidence that another pass revoked the account: the
    revocation reports and the user is told."""
    store, _, service, _ = await _scoped_service(_GRP_A, keyed=True)
    try:
        notifier = _CapturingNotifier()
        service._security_notifier = notifier
        user = await _signed_out(store, "jdoe")
        watermark = await service._audit_watermark()
        await _forge_revocation_row(store, reason)
        revocation = reconcile.SessionRevocation(user.id, user.username, reason=reason)
        assert (
            await service._apply_reconcile_revocation(
                revocation, watermark=watermark, maps_held=True
            )
            == "reported"
        ), "a forged row silenced the alert"
        assert len(notifier.sent) == 1
    finally:
        await store.close()


@pytest.mark.parametrize("reason", ["directory_disabled", "directory_absent"])
async def test_a_verified_repeat_revocation_on_a_keyed_chain_is_quiet(reason: str) -> None:
    """Owner ruling B258-R7: only a repeat revocation another pass already made stays quiet. The
    first apply's row is sealed under the audit key above the watermark, so the second apply finds
    it verified, writes its own row and is quiet."""
    store, _, service, _ = await _scoped_service(_GRP_A, keyed=True)
    try:
        notifier = _CapturingNotifier()
        service._security_notifier = notifier
        user = await _signed_out(store, "jdoe")
        watermark = await service._audit_watermark()
        revocation = reconcile.SessionRevocation(user.id, user.username, reason=reason)
        assert (
            await service._apply_reconcile_revocation(
                revocation, watermark=watermark, maps_held=True
            )
            == "reported"
        )
        assert (
            await service._apply_reconcile_revocation(
                revocation, watermark=watermark, maps_held=True
            )
            == "quiet"
        )
        assert len(notifier.sent) == 1
        assert len(_revoked_rows(await store.list_audit())) == 2
        # The controls: a verified row at or below the watermark, and a newest row with another
        # reason, do not count.
        later = await service._audit_watermark()
        assert (
            await service._apply_reconcile_revocation(revocation, watermark=later, maps_held=True)
            == "reported"
        )
        newest = await service._audit_watermark()
        await store.record_audit("auth.ad_session_revoked", actor="jdoe", detail='{"reason": "x"}')
        assert (
            await service._apply_reconcile_revocation(revocation, watermark=newest, maps_held=True)
            == "reported"
        )
        assert len(notifier.sent) == 3
        assert (await store.verify_audit_chain())[0]
    finally:
        await store.close()


@pytest.mark.parametrize(("age", "expected"), [(3600.0, "reported"), (0.0, "quiet")])
async def test_a_verified_row_older_than_the_skew_allowance_is_not_a_repeat(
    age: float, expected: str
) -> None:
    """A writer without the key cannot forge a row, but can lower the watermark by deleting the
    newest rows, so an older genuine row sits above it. The ``ts`` bound, inside the MAC, keeps
    such a row from counting. Modelled here by a watermark numbered below a genuine row stamped an
    hour ago. The control: the same row stamped now is a repeat."""
    store, _, service, _ = await _scoped_service(_GRP_A, keyed=True)
    try:
        user = await _signed_out(store, "jdoe")
        seq, _head = await store.audit_anchor()
        await store.record_audit(
            "auth.ad_session_revoked",
            actor="jdoe",
            detail='{"reason": "directory_disabled", "sessions": 1}',
            now=time.time() - age,
        )
        revocation = reconcile.SessionRevocation(
            user.id, user.username, reason="directory_disabled"
        )
        watermark = _AuditWatermark(seq, time.time())
        assert (
            await service._apply_reconcile_revocation(
                revocation, watermark=watermark, maps_held=True
            )
            == expected
        )
    finally:
        await store.close()


async def test_the_watermark_fails_toward_reporting(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A fault reading the newest sequence number, or a number that is not an integer, gives no
    watermark and is logged at ERROR, and with none a repeat reports. The control: an empty trail
    is 0, not a fault."""
    store, _, service, _ = await _scoped_service(_GRP_A, keyed=True)
    try:

        async def refused() -> tuple[int, str]:
            raise sqlite3.OperationalError("synthetic: disk I/O error")

        async def textual() -> tuple[object, str]:
            return "7", ""

        async def empty() -> tuple[int, str]:
            return 0, ""

        with caplog.at_level(logging.ERROR, logger="messagefoundry.auth.service"):
            monkeypatch.setattr(store, "audit_anchor", refused)
            assert await service._audit_watermark() is None
            monkeypatch.setattr(store, "audit_anchor", textual)
            assert await service._audit_watermark() is None
        messages = [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR]
        assert any("could not read the newest audit sequence number" in m for m in messages)
        assert any("is a str, not an integer" in m for m in messages)
        monkeypatch.setattr(store, "audit_anchor", empty)
        empty_mark = await service._audit_watermark()
        assert empty_mark is not None and empty_mark.seq == 0
        # With no watermark a verified repeat reports; with one it is quiet.
        monkeypatch.undo()
        user = await _signed_out(store, "jdoe")
        mark = await service._audit_watermark()
        revocation = reconcile.SessionRevocation(user.id, user.username, reason="directory_absent")
        assert (
            await service._apply_reconcile_revocation(revocation, watermark=mark, maps_held=True)
            == "reported"
        )
        assert (
            await service._apply_reconcile_revocation(revocation, watermark=None, maps_held=True)
            == "reported"
        )
        assert (
            await service._apply_reconcile_revocation(revocation, watermark=mark, maps_held=True)
            == "quiet"
        )
    finally:
        await store.close()


@pytest.mark.parametrize("defect", [sqlite3.OperationalError, NotImplementedError, KeyError])
async def test_a_fault_reading_the_evidence_reports_and_still_writes_the_row(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, defect: type[Exception]
) -> None:
    """A fault in the evidence read, a store refusal or a defect, is logged at ERROR and answers
    no evidence. It is not raised: this revocation's own row is not yet written, so a raise would
    lose it and end the pass. The revocation reports and writes its row."""
    store, _, service, _ = await _scoped_service(_GRP_A, keyed=True)
    try:
        notifier = _CapturingNotifier()
        service._security_notifier = notifier
        user = await _signed_out(store, "jdoe")
        watermark = await service._audit_watermark()
        revocation = reconcile.SessionRevocation(user.id, user.username, reason="directory_absent")
        assert await service._apply_reconcile_revocation(
            revocation, watermark=watermark, maps_held=True
        ) == ("reported")

        async def broken(*_: object, **__: object) -> dict[str, Any] | None:
            raise defect("synthetic")

        monkeypatch.setattr(store, "newest_keyed_audit_row", broken)
        with caplog.at_level(logging.ERROR, logger="messagefoundry.auth.service"):
            assert await service._apply_reconcile_revocation(
                revocation, watermark=watermark, maps_held=True
            ) == ("reported")
        assert len(notifier.sent) == 2
        assert len(_revoked_rows(await store.list_audit())) == 2
        assert any(
            "could not read a verified earlier revocation" in r.getMessage()
            and defect.__name__ in r.getMessage()
            for r in caplog.records
        )
    finally:
        await store.close()


@pytest.mark.parametrize("detail", [0, [], False])
async def test_a_falsy_non_text_evidence_detail_is_logged_not_skipped(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, detail: object
) -> None:
    """Vault BACKLOG #3750 item 20: a verified evidence row whose ``detail`` is a falsy non-text
    value read as ``{}`` and was skipped with no log. It now answers no evidence with an ERROR
    naming the defect, as any other unreadable detail does, and the revocation reports."""
    store, _, service, _ = await _scoped_service(_GRP_A, keyed=True)
    try:
        user = await _signed_out(store, "jdoe")
        watermark = await service._audit_watermark()
        assert watermark is not None
        revocation = reconcile.SessionRevocation(user.id, user.username, reason="directory_absent")

        async def odd_row(*_: object, **__: object) -> dict[str, Any] | None:
            return {"ts": time.time(), "detail": detail}

        monkeypatch.setattr(store, "newest_keyed_audit_row", odd_row)
        with caplog.at_level(logging.ERROR, logger="messagefoundry.auth.service"):
            assert not await service._already_revoked_elsewhere(revocation, watermark=watermark)
        assert any(
            "could not read a verified earlier revocation" in r.getMessage()
            and "TypeError" in r.getMessage()
            for r in caplog.records
        )
    finally:
        await store.close()


@pytest.mark.parametrize("detail", [None, "", b""])
async def test_a_missing_or_empty_text_evidence_detail_reads_as_empty_quietly(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, detail: object
) -> None:
    """Vault BACKLOG #3750 item 20 changed only the falsy NON-text case: a missing or empty text
    detail still reads as no reason, answers no evidence, and logs nothing."""
    store, _, service, _ = await _scoped_service(_GRP_A, keyed=True)
    try:
        user = await _signed_out(store, "jdoe")
        watermark = await service._audit_watermark()
        assert watermark is not None
        revocation = reconcile.SessionRevocation(user.id, user.username, reason="directory_absent")

        async def empty_row(*_: object, **__: object) -> dict[str, Any] | None:
            return {"ts": time.time(), "detail": detail}

        monkeypatch.setattr(store, "newest_keyed_audit_row", empty_row)
        with caplog.at_level(logging.ERROR, logger="messagefoundry.auth.service"):
            assert not await service._already_revoked_elsewhere(revocation, watermark=watermark)
        assert not any(
            "could not read a verified earlier revocation" in r.getMessage() for r in caplog.records
        )
    finally:
        await store.close()


@pytest.mark.parametrize("reason", ["directory_undetermined", DIRECTORY_OBJECT_ID_MISSING])
async def test_an_undetermined_revocation_that_ends_nothing_stays_quiet(reason: str) -> None:
    """The 2026-10-17 ruling names disabled and absent only. An undetermined account's revocation
    that ends no session keeps the 2026-10-16 rule: audited, no notice, no alert. So does one for
    the reason ``directory_object_id_missing`` (vault BACKLOG #3750 item 19). The account driven
    holds a directory id either way; only the revocation's reason differs."""
    store, _, service, _ = await _scoped_service(_GRP_A)
    try:
        notifier = _CapturingNotifier()
        service._security_notifier = notifier
        user = await _signed_out(store, "jdoe")
        revocation = reconcile.SessionRevocation(user.id, user.username, reason=reason)
        assert (
            await service._apply_reconcile_revocation(
                revocation, watermark=await service._audit_watermark(), maps_held=True
            )
            == "quiet"
        )
        assert notifier.sent == []
        rows = _revoked_rows(await store.list_audit())
        assert len(rows) == 1 and rows[0].get("sessions") == 0, rows  # audited, with no session
    finally:
        await store.close()


async def test_a_quiet_revocation_whose_row_is_refused_reports_instead(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A quiet revocation is audited instead of alerted, so it must not lose both. When the store
    refuses its ``auth.ad_session_revoked`` row, it reports, and still sends no notice, since
    nothing happened to the account. The control: the same revocation with its row written is
    quiet."""
    store, _, service, _ = await _scoped_service(_GRP_A)
    try:
        notifier = _CapturingNotifier()
        service._security_notifier = notifier
        user = await _signed_out(store, "jdoe")
        revocation = reconcile.SessionRevocation(
            user.id, user.username, reason="directory_undetermined"
        )
        assert (
            await service._apply_reconcile_revocation(
                revocation, watermark=await service._audit_watermark(), maps_held=True
            )
            == "quiet"
        )
        _refuse_every_append(monkeypatch, store, "auth.ad_session_revoked")
        assert (
            await service._apply_reconcile_revocation(
                revocation, watermark=await service._audit_watermark(), maps_held=True
            )
            == "reported"
        )
        assert notifier.sent == []
        assert len(_revoked_rows(await store.list_audit())) == 1  # the control's row only
    finally:
        await store.close()


async def test_a_verified_repeat_whose_row_is_refused_alerts_without_a_notice(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The refused-row rule holds for a verified repeat too (owner ruling B258-R7): quiet when its
    row is written, and when the store refuses it, an alert with no notice."""
    store, _, service, _ = await _scoped_service(_GRP_A, keyed=True)
    try:
        notifier = _CapturingNotifier()
        service._security_notifier = notifier
        user = await _signed_out(store, "jdoe")
        mark = await service._audit_watermark()
        revocation = reconcile.SessionRevocation(
            user.id, user.username, reason="directory_disabled"
        )
        assert (
            await service._apply_reconcile_revocation(revocation, watermark=mark, maps_held=True)
            == "reported"
        )
        assert (
            await service._apply_reconcile_revocation(revocation, watermark=mark, maps_held=True)
            == "quiet"
        )
        _refuse_every_append(monkeypatch, store, "auth.ad_session_revoked")
        assert (
            await service._apply_reconcile_revocation(revocation, watermark=mark, maps_held=True)
            == "reported"
        )
        assert [e.event_type for e in notifier.sent] == [ACCOUNT_DISABLED]
    finally:
        await store.close()


async def test_the_rowless_revoke_retry_shares_one_deferred_seal_report_scope(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The reconciler's revoke that fails with its row is applied again without it, and both
    attempts run inside one ``deferred_revoke_reports`` scope (ADR 0217 item 4), so a seal refusal
    the committing retry also met is reported once, by the retry, not again as a failed attempt."""
    store, _, service, _ = await _scoped_service(_GRP_A)
    try:
        user = await _signed_out(store, "jdoe")
        real = store.revoke_user_sessions
        carries: list[object] = []

        async def first_refused(user_id: str, **kwargs: Any) -> RevokeResult:
            carries.append(_REVOKE_CARRY.get())
            if len(carries) == 1:
                raise sqlite3.OperationalError("synthetic: disk I/O error")
            return await real(user_id, **kwargs)

        monkeypatch.setattr(store, "revoke_user_sessions", first_refused)
        revocation = reconcile.SessionRevocation(
            user.id, user.username, reason="directory_disabled"
        )
        ended = await service._revoke_with_row(
            revocation, maps_held=True, not_attempted=0, committed="nothing"
        )
        assert ended.retried
        assert len(carries) == 2
        assert carries[0] is not None and carries[0] is carries[1], (
            "the two revoke attempts did not share one deferred report scope"
        )
        assert _REVOKE_CARRY.get() is None, "the scope outlived the revoke"
    finally:
        await store.close()


@pytest.mark.parametrize(
    ("reason", "signed_in", "told"),
    [("directory_disabled", True, [ACCOUNT_DISABLED]), ("roles_changed", False, [])],
    ids=["reported", "quiet"],
)
async def test_a_failed_report_after_a_retried_revoke_is_held_and_then_raised(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    reason: str,
    signed_in: bool,
    told: list[str],
) -> None:
    """Vault BACKLOG #8221 item 3. The revoke with the row is refused, the rowless retry returns,
    and the ``deferred_revoke_reports`` scope's flush then hands back a failure, as it does when
    the report of a held attempt fails; the flush is replaced, so no real report runs. The
    failure is held: logged at ERROR naming the account, then raised after the caller's own
    steps. A reported revocation ends the session, writes its row once and tells the user first,
    with the retry's count; a quiet one, which ended nothing and changed no role, still sends no
    notice. RED on ``main`` for the reported case, which sent none."""
    store, _, service, tokens = await _scoped_service(_GRP_A)
    try:
        notifier = _CapturingNotifier()
        service._security_notifier = notifier
        user = await store.get_user_by_username("jdoe")
        assert user is not None
        if not signed_in:
            await _signed_out(store, "jdoe")
        real = store.revoke_user_sessions
        calls = [0]

        async def first_refused(user_id: str, **kwargs: Any) -> RevokeResult:
            calls[0] += 1
            if calls[0] == 1:
                raise sqlite3.OperationalError("synthetic: disk I/O error")
            return await real(user_id, **kwargs)

        async def flush_fails(self: _RevokeCarry) -> tuple[bool, BaseException | None]:
            self.closed = True
            return False, RuntimeError("synthetic: the held attempt's report failed")

        monkeypatch.setattr(store, "revoke_user_sessions", first_refused)
        monkeypatch.setattr(_RevokeCarry, "flush", flush_fails)
        revocation = reconcile.SessionRevocation(user.id, user.username, reason=reason)
        with (
            caplog.at_level(logging.ERROR, logger="messagefoundry.auth.service"),
            pytest.raises(RuntimeError, match="held attempt's report failed"),
        ):
            await service._apply_reconcile_revocation(
                revocation, watermark=await service._audit_watermark(), maps_held=True
            )
        assert calls[0] == 2, "the rowless retry did not run"
        assert _logged_at_error(caplog, "report", "jdoe"), "the held failure was not logged"
        assert await service.identity_for_token(tokens["jdoe"]) is None
        ended = 1 if signed_in else 0
        assert [r["sessions"] for r in _revoked_rows(await store.list_audit())] == [ended]
        assert [e.event_type for e in notifier.sent] == told
        if told:
            assert notifier.sent[0].detail["sessions_revoked"] == ended
    finally:
        await store.close()


#: Invented markers for the log-contents test: the report error's own text, and its cause's.
_REPORT_MARKER = "synthetic-report-marker-q7v3"
_REPORT_CAUSE_MARKER = "synthetic-report-cause-marker-k2w8"

_REPORT_ERROR_PREFIX = "directory reconcile: the report of the revoke for "
#: The ERROR line :meth:`AuthService._revoke_with_row` writes for jdoe's failed report.
_REPORT_ERROR = (
    f"{_REPORT_ERROR_PREFIX}jdoe raised RuntimeError after the revoke returned; it is held"
)


def _report_errors(caplog: pytest.LogCaptureFixture) -> list[logging.LogRecord]:
    return [
        r
        for r in caplog.records
        if r.levelno == logging.ERROR and r.getMessage().startswith(_REPORT_ERROR_PREFIX)
    ]


def _report_fails(monkeypatch: pytest.MonkeyPatch, failure: Exception) -> None:
    """Make the ``deferred_revoke_reports`` scope's flush hand back ``failure``, as it does when
    the report of a held attempt fails. No real report runs."""

    async def flush_fails(self: _RevokeCarry) -> tuple[bool, BaseException | None]:
        self.closed = True
        return False, failure

    monkeypatch.setattr(_RevokeCarry, "flush", flush_fails)


async def test_a_failed_report_keeps_the_error_the_revoke_held_before_it(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Vault BACKLOG #8221. The revoke's own row meets a defect, which
    :meth:`AuthService._write_with_row` holds; the rowless retry returns and the row lands on its
    own; then the scope's report fails. The defect, held first, is the error raised, with the
    report's failure named on it, as ``_hold`` defines, and the report's failure is logged at
    ERROR. The notice due is still sent. Fails if the report's error replaces the defect."""
    store, _, service, _ = await _scoped_service(_GRP_A)
    try:
        notifier = _CapturingNotifier()
        service._security_notifier = notifier
        user = await store.get_user_by_username("jdoe")
        assert user is not None
        defect = sqlite3.ProgrammingError("synthetic")
        refused = _refuse_first(
            monkeypatch, store, "auth.ad_session_revoked", defect, via="_append_audit_row"
        )
        _report_fails(monkeypatch, RuntimeError("synthetic: the held attempt's report failed"))
        revocation = reconcile.SessionRevocation(
            user.id, user.username, reason="directory_disabled"
        )
        with (
            caplog.at_level(logging.ERROR, logger="messagefoundry.auth.service"),
            pytest.raises(sqlite3.ProgrammingError) as caught,
        ):
            await service._apply_reconcile_revocation(
                revocation, watermark=await service._audit_watermark(), maps_held=True
            )
        assert caught.value is defect, "the report's failure replaced the error held before it"
        assert refused == ["jdoe"], "the revoke's own row was not the one refused"
        assert "also raised, and logged where it was raised: RuntimeError" in (
            caught.value.__notes__
        )
        assert [r.getMessage() for r in _report_errors(caplog)] == [_REPORT_ERROR]
        assert [r["sessions"] for r in _revoked_rows(await store.list_audit())] == [1]
        assert [e.event_type for e in notifier.sent] == [ACCOUNT_DISABLED]
        assert notifier.sent[0].detail["sessions_revoked"] == 1
    finally:
        await store.close()


@pytest.mark.parametrize("case", ["scope_change", "user_gone"])
async def test_a_failed_report_on_a_revocation_with_no_notice_is_logged_and_raised(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, case: str
) -> None:
    """Vault BACKLOG #8221. Two revocations that are reported but send no notice: a scope change,
    which ended a live session, and an absent account whose user record is gone. Each reaches
    the last ``raise pending`` of :meth:`AuthService._apply_reconcile_revocation`. A failed report
    after the retried revoke sends no notice, is logged at ERROR with the text that says it is
    held, and is the error raised. Fails if that ERROR line is missing or says the user is told."""
    store, _, service, _ = await _scoped_service(_GRP_A)
    try:
        notifier = _CapturingNotifier()
        service._security_notifier = notifier
        user = await store.get_user_by_username("jdoe")
        assert user is not None
        if case == "scope_change":
            assert user.channel_scope is not None, "the sign-in wrote no scope to withdraw"
            revocation = reconcile.SessionRevocation(
                user.id,
                user.username,
                reason=reconcile.SCOPE_CHANGED,
                scope_changed=True,
                scope_from=user.channel_scope,
                scope_to=None,
            )
        else:
            reason = reconcile.REVOKE_REASONS[reconcile.ProbeOutcome.ABSENT]
            # Reported even when it ends nothing, so it is not the quiet return.
            assert reason in service_module._ALWAYS_REPORTED_REASONS
            await store.delete_user(user.id)
            assert await service._load_user(user.id) is None
            revocation = reconcile.SessionRevocation(user.id, user.username, reason=reason)
        calls = _refusing_revokes(store, 1)
        report = RuntimeError("synthetic: the held attempt's report failed")
        _report_fails(monkeypatch, report)
        with (
            caplog.at_level(logging.ERROR, logger="messagefoundry.auth.service"),
            pytest.raises(RuntimeError) as caught,
        ):
            await service._apply_reconcile_revocation(
                revocation, watermark=await service._audit_watermark(), maps_held=True
            )
        assert caught.value is report
        assert calls == [user.id, user.id], "the rowless retry did not run once"
        assert [r.getMessage() for r in _report_errors(caplog)] == [_REPORT_ERROR]
        rows = _revoked_rows(await store.list_audit())
        assert len(rows) == 1, "the revocation's row was not written once"
        if case == "scope_change":
            # A live session ended, so the revocation is not quiet.
            assert rows[0]["sessions"] == 1 and rows[0]["scope_changed"] is True
        assert notifier.sent == [], "a revocation that sends no notice sent one"
    finally:
        await store.close()


async def test_a_failed_report_after_a_role_change_still_tells_the_user_with_the_count(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Vault BACKLOG #8221. A role change whose retried revoke ends a live session, then whose
    report fails, sends ROLES_CHANGED with the roles written and the count of ended sessions, then
    raises the report's failure. Fails if the notice loses ``sessions_revoked``, as a failed
    revoke's notice does."""
    store, _, service, _ = await _scoped_service(_GRP_A)
    try:
        notifier = _CapturingNotifier()
        service._security_notifier = notifier
        user = await store.get_user_by_username("jdoe")
        assert user is not None
        target = () if await store.get_user_role_ids(user.id) else (Role.OPERATOR.value,)
        revocation = reconcile.SessionRevocation(
            user.id, user.username, reason="roles_changed", role_ids=target
        )
        calls = _refusing_revokes(store, 1)
        report = RuntimeError("synthetic: the held attempt's report failed")
        _report_fails(monkeypatch, report)
        with (
            caplog.at_level(logging.ERROR, logger="messagefoundry.auth.service"),
            pytest.raises(RuntimeError) as caught,
        ):
            await service._apply_reconcile_revocation(
                revocation, watermark=await service._audit_watermark(), maps_held=True
            )
        assert caught.value is report
        assert calls == [user.id, user.id], "the rowless retry did not run once"
        assert sorted(await store.get_user_role_ids(user.id)) == sorted(target)
        assert [r["sessions"] for r in _revoked_rows(await store.list_audit())] == [1]
        assert [e.event_type for e in notifier.sent] == [ROLES_CHANGED]
        assert notifier.sent[0].detail.get("sessions_revoked") == 1, "the count was not told"
        assert notifier.sent[0].detail["roles_written"] is True
        assert [r.getMessage() for r in _report_errors(caplog)] == [_REPORT_ERROR]
    finally:
        await store.close()


async def test_a_failed_report_after_a_held_role_write_error_raises_the_role_error_first(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Vault BACKLOG #8221. The role write's own row meets a defect, which is held; the revoke's
    retry returns and its report then fails. The user is told, with the count of ended sessions,
    which ``main`` left off; the role write's error is the one raised, with the report's failure
    named on it; and the report's ERROR line carries no traceback, which on ``main`` it did once
    the role write had held an error."""
    store, _, service, _ = await _scoped_service(_GRP_A)
    try:
        notifier = _CapturingNotifier()
        service._security_notifier = notifier
        user = await store.get_user_by_username("jdoe")
        assert user is not None
        target = () if await store.get_user_role_ids(user.id) else (Role.OPERATOR.value,)
        revocation = reconcile.SessionRevocation(
            user.id, user.username, reason="roles_changed", role_ids=target
        )
        defect = sqlite3.ProgrammingError("synthetic")
        refused = _refuse_first(
            monkeypatch, store, "auth.ad_roles_resynced", defect, via="_append_audit_row"
        )
        _refusing_revokes(store, 1)
        _report_fails(monkeypatch, RuntimeError("synthetic: the held attempt's report failed"))
        with (
            caplog.at_level(logging.ERROR, logger="messagefoundry.auth.service"),
            pytest.raises(sqlite3.ProgrammingError) as caught,
        ):
            await service._apply_reconcile_revocation(
                revocation, watermark=await service._audit_watermark(), maps_held=True
            )
        assert caught.value is defect, "the role write's held error was not the one raised"
        assert refused == ["jdoe"], "the role write's own row was not the one refused"
        assert "also raised, and logged where it was raised: RuntimeError" in (
            caught.value.__notes__
        )
        assert [e.event_type for e in notifier.sent] == [ROLES_CHANGED]
        assert notifier.sent[0].detail.get("sessions_revoked") == 1, "the count was not told"
        errors = _report_errors(caplog)
        assert [r.getMessage() for r in errors] == [_REPORT_ERROR]
        assert errors[0].exc_info is None, "the report's traceback is at ERROR"
    finally:
        await store.close()


async def test_a_failed_report_logs_its_class_and_account_at_error_and_its_traceback_at_debug(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Vault BACKLOG #8221. The report's error text, and its cause's, can carry what a report
    met, so the ERROR line names only the error's class and the account, and the traceback is
    logged at DEBUG only. Neither invented marker reaches a record at INFO or above, and both
    reach this failure's DEBUG traceback. The method is called directly, so no caller logs the
    raised error. This checks what the service logs, not production redaction."""
    store, _, service, _ = await _scoped_service(_GRP_A)
    try:
        user = await store.get_user_by_username("jdoe")
        assert user is not None
        _refusing_revokes(store, 1)
        report = RuntimeError(_REPORT_MARKER)
        report.__cause__ = ValueError(_REPORT_CAUSE_MARKER)
        _report_fails(monkeypatch, report)
        revocation = reconcile.SessionRevocation(
            user.id, user.username, reason="directory_disabled"
        )
        with caplog.at_level(logging.DEBUG):
            assert_capture_sees(caplog, "messagefoundry.auth.service", logging.DEBUG)
            with pytest.raises(RuntimeError) as caught:
                await service._apply_reconcile_revocation(
                    revocation, watermark=await service._audit_watermark(), maps_held=True
                )
    finally:
        await store.close()
    # The checks below read only the captured records, so they run at the test's top level, where
    # the guard on ``loud`` is sure to have run before the walk over it.
    assert caught.value is report
    errors = _report_errors(caplog)
    assert [r.getMessage() for r in errors] == [_REPORT_ERROR]
    # Read before any record is formatted, since formatting fills ``exc_text``.
    assert errors[0].exc_info is None and errors[0].exc_text is None
    formatter = logging.Formatter()
    # CONTROL: the formatter renders the chain it is given, so a clean read is not a miss.
    chain = formatter.formatException((type(report), report, report.__traceback__))
    assert _REPORT_MARKER in chain and _REPORT_CAUSE_MARKER in chain
    loud = [r for r in caplog.records if r.levelno >= logging.INFO]
    assert loud, "no record at INFO or above was captured"
    leaked = [
        r.name
        for r in loud
        if any(
            m in t
            for t in (*record_texts(r), formatter.format(r))
            for m in (_REPORT_MARKER, _REPORT_CAUSE_MARKER)
        )
    ]
    assert not leaked, "a marker reached a record at INFO or above"
    traced = [
        r
        for r in caplog.records
        if r.levelno == logging.DEBUG
        and r.getMessage() == "directory reconcile: the traceback of the revoke report for jdoe"
    ]
    assert len(traced) == 1, "the failure's traceback was not logged once at DEBUG"
    assert traced[0].exc_info is not None and traced[0].exc_info[1] is report
    rendered = formatter.format(traced[0])
    assert _REPORT_MARKER in rendered and _REPORT_CAUSE_MARKER in rendered


async def test_a_role_revocation_another_reconciler_applied_first_is_quiet() -> None:
    """BACKLOG #3085 item 2, roles. The second apply of one role revocation finds the roles already
    written and no session left, so it audits and reports nothing."""
    store, _, service, _ = await _scoped_service(_GRP_A)
    try:
        notifier = _CapturingNotifier()
        service._security_notifier = notifier
        user = await store.get_user_by_username("jdoe")
        assert user is not None
        target = () if await store.get_user_role_ids(user.id) else (Role.OPERATOR.value,)
        revocation = reconcile.SessionRevocation(
            user.id, user.username, reason="roles_changed", role_ids=target
        )
        assert (
            await service._apply_reconcile_revocation(
                revocation, watermark=await service._audit_watermark(), maps_held=True
            )
            == "reported"
        )
        assert (
            await service._apply_reconcile_revocation(
                revocation, watermark=await service._audit_watermark(), maps_held=True
            )
            == "quiet"
        )
        assert [e.event_type for e in notifier.sent] == [ROLES_CHANGED]
        assert len(_revoked_rows(await store.list_audit())) == 2
    finally:
        await store.close()


@pytest.mark.parametrize(
    ("outcome", "cleared", "returned"),
    [("quiet", True, False), ("reported", True, True), ("skipped", False, False)],
)
async def test_a_quiet_revocation_reaches_the_clears_as_applied(
    monkeypatch: pytest.MonkeyPatch, outcome: str, cleared: bool, returned: bool
) -> None:
    """Vault BACKLOG #3750 item 3. A quiet revocation's account holds no session now, so the pass
    hands it to ``_mark_reconcile_clears`` with the applied revocations, and leaves it off the
    plan the caller alerts on. RED when the clears are marked over the reported revocations only:
    the quiet one then never reaches them. A reported one reaches both; a skipped one neither."""
    store = await MessageStore.open(":memory:")
    try:
        ldap = _FakeLdap({"jdoe": _principal("jdoe")})
        service = AuthService(store, _ad_settings(), ldap=ldap)  # type: ignore[arg-type]
        await service.initialize()
        assert await _signed_in_ad_user(service, store, "jdoe") is not None
        ldap.present.clear()  # the directory no longer finds the account
        assert (await service.reconcile_directory_sessions()).revocations == ()  # strike 1

        async def applied_as(*_args: Any, **_kwargs: Any) -> str:
            return outcome

        seen: list[tuple[str, ...]] = []
        real_mark = service._mark_reconcile_clears

        def mark(plan: reconcile.ReconcilePlan, users: Any) -> reconcile.ReconcilePlan:
            seen.append(tuple(r.username for r in plan.revocations))
            return real_mark(plan, users)

        monkeypatch.setattr(service, "_apply_reconcile_revocation", applied_as)
        monkeypatch.setattr(service, "_mark_reconcile_clears", mark)
        plan = await service.reconcile_directory_sessions()  # strike 2: jdoe is revoked
        assert seen == [("jdoe",) if cleared else ()], seen
        assert [r.username for r in plan.revocations] == (["jdoe"] if returned else [])
    finally:
        await store.close()


def test_refused_rows_page_once_per_action_and_a_raising_page_costs_no_other_alert() -> None:
    """BACKLOG #3018 step 2, at the lifespan task. Two lost rows of one action page once, keyed by
    the action; a sink whose ``audit_write_failed`` raises still gets the revocation's alert."""
    plan = reconcile.ReconcilePlan(
        revocations=(reconcile.SessionRevocation("u1", "jdoe", reason="directory_absent"),),
        audit_refused=("auth.ad_session_revoked", "auth.ad_reconcile_held")
        + ("auth.ad_session_revoked",),
    )
    auth = cast(AuthService, None)  # read only on an aborted pass
    sink = _Sink()
    _alert_reconcile_plan(plan, auth, sink)
    assert [e for e in sink.events if e[0] == "audit_write_failed"] == [
        (
            "audit_write_failed",
            "directory-reconciler:auth.ad_session_revoked",
            {"action": "auth.ad_session_revoked"},
        ),
        (
            "audit_write_failed",
            "directory-reconciler:auth.ad_reconcile_held",
            {"action": "auth.ad_reconcile_held"},
        ),
    ]

    class _Raising(_Sink):
        def audit_write_failed(self, name: str, *, action: str) -> None:
            raise RuntimeError("synthetic: the sink broke its contract")

    raising = _Raising()
    _alert_reconcile_plan(plan, auth, raising)
    assert [e[0] for e in raising.events] == ["ad_session_revoked"]


async def test_a_defect_in_the_roles_row_still_ends_the_sessions_before_it_is_raised(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #3018 step 4. A defect in the role write's own append rolls that write back; the
    roles are then written without the row, since the directory stays authoritative. The defect is
    raised only after the revoke, so the new roles never ride a stale session."""
    store, _, service, _ = await _scoped_service(_GRP_A)
    try:
        user = await store.get_user_by_username("jdoe")
        assert user is not None
        before = sorted(await store.get_user_role_ids(user.id))
        target = () if before else (Role.OPERATOR.value,)
        real = store._append_audit_row

        async def failing(name: str, **kwargs: Any) -> Any:
            if name == "auth.ad_roles_resynced":
                raise NotImplementedError("synthetic defect")
            return await real(name, **kwargs)

        monkeypatch.setattr(store, "_append_audit_row", failing)
        service._reconcile_refused_rows = []
        revocation = reconcile.SessionRevocation(
            user.id, user.username, reason="roles_changed", role_ids=target
        )
        with pytest.raises(NotImplementedError):
            await service._apply_reconcile_revocation(
                revocation, watermark=await service._audit_watermark(), maps_held=True
            )
        assert sorted(await store.get_user_role_ids(user.id)) == sorted(target)
        assert len(_revoked_rows(await store.list_audit())) == 1, "the revoke did not run"
        assert await store.list_audit(action="auth.ad_roles_resynced") == []
    finally:
        await store.close()


@pytest.mark.parametrize("refused", [0, 1, 2], ids=["lands", "refused-once", "refused-twice"])
async def test_a_role_revocation_commits_its_roles_row_with_the_role_write(
    monkeypatch: pytest.MonkeyPatch, refused: int
) -> None:
    """BACKLOG #3018 step 4. The role write is its own transaction, ahead of the revoke's, and
    carries an ``auth.ad_roles_resynced`` row. Landed, it leaves exactly one. A refused append rolls
    the roles back with it, so they are written again without it, since the directory stays
    authoritative, and the row is then written on its own. Refused there too, the row is lost and
    the pass records the action, so the lifespan task pages ``audit_write_failed``."""
    store, _, service, _ = await _scoped_service(_GRP_A)
    try:
        user = await store.get_user_by_username("jdoe")
        assert user is not None
        before = sorted(await store.get_user_role_ids(user.id))
        target = () if before else (Role.OPERATOR.value,)
        actors: list[str] = []
        if refused:
            real = store._append_audit_row

            async def failing(name: str, **kwargs: Any) -> Any:
                if name == "auth.ad_roles_resynced" and len(actors) < refused:
                    actors.append(kwargs["actor"])
                    raise sqlite3.OperationalError("synthetic: disk I/O error")
                return await real(name, **kwargs)

            monkeypatch.setattr(store, "_append_audit_row", failing)
        service._reconcile_refused_rows = []
        revocation = reconcile.SessionRevocation(
            user.id, user.username, reason="roles_changed", role_ids=target
        )
        assert (
            await service._apply_reconcile_revocation(
                revocation, watermark=await service._audit_watermark(), maps_held=True
            )
            == "reported"
        )
        assert actors == ["jdoe"] * refused
        assert sorted(await store.get_user_role_ids(user.id)) == sorted(target)
        audit = await store.list_audit(limit=1000)
    finally:
        await store.close()
    # The whole trail, so the absence below is read from rows that exist: the revoke's row is in it
    # whatever the role row's fate, and is counted first. At the top level, where the
    # vacuous-absence lint reads a guard.
    assert audit
    assert len(_revoked_rows(audit)) == 1
    rows = [json.loads(r["detail"]) for r in audit if r["action"] == "auth.ad_roles_resynced"]
    if refused == 2:
        assert rows == []
        assert service._reconcile_refused_rows == ["auth.ad_roles_resynced"]
    else:
        assert rows == [{"from": before, "to": sorted(target), "via": "ad-reconcile"}]
        assert service._reconcile_refused_rows == []


async def test_two_reconcilers_that_both_read_the_old_roles_report_the_change_once() -> None:
    """Vault BACKLOG #3085, the role-half race. Two applies of one role revocation both read the
    old roles before either writes. Only the first write counts the change: one apply reports and
    tells the user, the other is quiet, and both still write their row ("audit always").

    **The barrier is what makes this the race.** Without it ``asyncio.gather`` can run one apply
    to its write before the other reads, and the second would read the new roles and skip, which
    passed before the compare-and-set too. Neither apply may go past its first read of the account
    until both have made it. The sessions are ended first, so neither apply's session count can
    decide its report: only the role write can."""
    store, _, service, _ = await _scoped_service(_GRP_A)
    try:
        notifier = _CapturingNotifier()
        service._security_notifier = notifier
        user = await store.get_user_by_username("jdoe")
        assert user is not None
        await store.revoke_user_sessions(user.id, audit=no_audit_row)
        target = () if await store.get_user_role_ids(user.id) else (Role.OPERATOR.value,)
        revocation = reconcile.SessionRevocation(
            user.id, user.username, reason="roles_changed", role_ids=target
        )
        barrier = asyncio.Barrier(2)
        reads = 0
        load_user = service._load_user

        async def _read_then_wait(user_id: str) -> VerifiedUser | None:
            nonlocal reads
            row = await load_user(user_id)
            reads += 1
            if reads <= 2:
                await barrier.wait()
            return row

        service._load_user = _read_then_wait  # type: ignore[method-assign]
        writes: list[bool] = []
        write = store.set_user_roles_if_held

        async def _count_write(*a: Any, **kw: Any) -> bool:
            wrote = await write(*a, **kw)
            writes.append(wrote)
            return wrote

        store.set_user_roles_if_held = _count_write  # type: ignore[method-assign]
        watermark = await service._audit_watermark()
        async with asyncio.timeout(10):
            outcomes = await asyncio.gather(
                service._apply_reconcile_revocation(
                    revocation, watermark=watermark, maps_held=True
                ),
                service._apply_reconcile_revocation(
                    revocation, watermark=watermark, maps_held=True
                ),
            )

        assert sorted(writes) == [False, True], "both applies must reach the write"
        assert sorted(outcomes) == ["quiet", "reported"], outcomes
        assert [e.event_type for e in notifier.sent] == [ROLES_CHANGED]
        assert [r["sessions"] for r in _revoked_rows(await store.list_audit())] == [0, 0]
        assert sorted(await store.get_user_role_ids(user.id)) == sorted(target)
    finally:
        await store.close()


async def test_a_stale_role_plan_does_not_overwrite_a_newer_role_write() -> None:
    """Vault BACKLOG #3085, the compare-and-set's other half. Between the apply's read of the roles
    and its write, another writer (a directory sign-in, here a bare store write standing in for
    one) moves the roles to a third set. The apply writes nothing over it, counts no role change,
    and, ending no session, is quiet. RED when the write compares on the plan's target rather
    than on what the apply read: it would then write the stale set and report it."""
    store, _, service, _ = await _scoped_service(_GRP_A)
    try:
        notifier = _CapturingNotifier()
        service._security_notifier = notifier
        user = await store.get_user_by_username("jdoe")
        assert user is not None
        await store.revoke_user_sessions(user.id, audit=no_audit_row)
        await store.set_user_roles(user.id, [Role.VIEWER.value], audits=())
        revocation = reconcile.SessionRevocation(
            user.id, user.username, reason="roles_changed", role_ids=(Role.OPERATOR.value,)
        )
        load_user = service._load_user

        async def _read_then_sign_in(user_id: str) -> VerifiedUser | None:
            row = await load_user(user_id)
            await store.set_user_roles(user_id, [Role.ADMINISTRATOR.value], audits=())
            return row

        service._load_user = _read_then_sign_in  # type: ignore[method-assign]

        outcome = await service._apply_reconcile_revocation(
            revocation, watermark=await service._audit_watermark(), maps_held=True
        )

        assert outcome == "quiet"
        assert await store.get_user_role_ids(user.id) == [Role.ADMINISTRATOR.value], (
            "a stale reconciler plan overwrote a newer role write"
        )
        assert notifier.sent == []
        assert [r["sessions"] for r in _revoked_rows(await store.list_audit())] == [0]
    finally:
        await store.close()


async def test_a_role_change_that_ends_no_session_still_reports() -> None:
    """The control on the quiet case: a revocation that ends no session but does change the roles
    still alerts and still tells the user, because something did happen to the account."""
    store, _, service, _ = await _scoped_service(_GRP_A)
    try:
        notifier = _CapturingNotifier()
        service._security_notifier = notifier
        user = await store.get_user_by_username("jdoe")
        assert user is not None
        await store.revoke_user_sessions(user.id, audit=no_audit_row)  # no session left to end
        target = () if await store.get_user_role_ids(user.id) else (Role.OPERATOR.value,)
        revocation = reconcile.SessionRevocation(
            user.id, user.username, reason="roles_changed", role_ids=target
        )
        assert (
            await service._apply_reconcile_revocation(
                revocation, watermark=await service._audit_watermark(), maps_held=True
            )
            == "reported"
        )
        assert [e.event_type for e in notifier.sent] == [ROLES_CHANGED]
        assert [r["sessions"] for r in _revoked_rows(await store.list_audit())] == [0]
    finally:
        await store.close()


async def test_a_role_write_whose_commit_reply_was_lost_still_reports_the_change(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #3018 step 4. The first compare-and-set commits, roles and row, and then raises, as
    a lost COMMIT reply would. The retry finds the roles moved, reads them again, finds them as
    this write left them, and counts the change: the Administrator grant still pages, the row is
    written again on its own, and the revocation reports. A duplicate row is the safe direction;
    a silent miss is not."""
    store, _, service, _ = await _scoped_service(_GRP_A)
    try:
        grants: list[tuple[str, str]] = []
        service._admin_grant_alert = lambda name, via: grants.append((name, via))
        user = await store.get_user_by_username("jdoe")
        assert user is not None
        target = (Role.ADMINISTRATOR.value,)
        real = store.set_user_roles_if_held
        calls: list[bool] = []

        async def reply_lost(*args: Any, **kwargs: Any) -> bool:
            written = await real(*args, **kwargs)
            calls.append(written)
            if len(calls) == 1:
                raise sqlite3.OperationalError("synthetic: the COMMIT reply was lost")
            return written

        monkeypatch.setattr(store, "set_user_roles_if_held", reply_lost)
        service._reconcile_refused_rows = []
        revocation = reconcile.SessionRevocation(
            user.id, user.username, reason="roles_changed", role_ids=target
        )
        assert (
            await service._apply_reconcile_revocation(
                revocation, watermark=await service._audit_watermark(), maps_held=True
            )
            == "reported"
        )
        assert calls == [True, False], "the first write did not commit, or the retry wrote"
        assert grants == [("jdoe", "directory_reconcile")]
        assert len(await store.list_audit(action="auth.ad_roles_resynced")) == 2
        assert service._reconcile_refused_rows == []
    finally:
        await store.close()


async def test_held_errors_are_raised_after_the_notice_and_neither_is_dropped(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #3018 step 4. A defect in the role write's row and another in the revoke's row: the
    roles land, the sessions end, both rows are written on their own, and the user is told before
    the first defect is raised. The second is named in its notes, not dropped."""
    store, _, service, tokens = await _scoped_service(_GRP_A)
    try:
        notifier = _CapturingNotifier()
        service._security_notifier = notifier
        user = await store.get_user_by_username("jdoe")
        assert user is not None
        target = () if await store.get_user_role_ids(user.id) else (Role.OPERATOR.value,)
        real = store._append_audit_row
        failed: list[str] = []
        defects: dict[str, Exception] = {
            "auth.ad_roles_resynced": NotImplementedError("synthetic roles defect"),
            "auth.ad_session_revoked": RecursionError("synthetic revoke defect"),
        }

        async def failing(name: str, **kwargs: Any) -> Any:
            if name in defects and name not in failed:
                failed.append(name)
                raise defects[name]
            return await real(name, **kwargs)

        monkeypatch.setattr(store, "_append_audit_row", failing)
        service._reconcile_refused_rows = []
        revocation = reconcile.SessionRevocation(
            user.id, user.username, reason="roles_changed", role_ids=target
        )
        with pytest.raises(NotImplementedError) as raised:
            await service._apply_reconcile_revocation(
                revocation, watermark=await service._audit_watermark(), maps_held=True
            )
        assert any("RecursionError" in note for note in raised.value.__notes__)
        assert [e.username for e in notifier.sent] == ["jdoe"]
        assert sorted(await store.get_user_role_ids(user.id)) == sorted(target)
        assert await service.identity_for_token(tokens["jdoe"]) is None
        assert len(await store.list_audit(action="auth.ad_roles_resynced")) == 1
        assert len(_revoked_rows(await store.list_audit())) == 1
        assert service._reconcile_refused_rows == []
    finally:
        await store.close()


async def test_a_role_defect_whose_row_is_refused_on_its_own_too_is_noted_and_raised(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #3018 steps 2 and 4. On the defect path the row is still tried on its own; refused
    there, it is lost and noted for the pass's ``audit_write_failed`` page, and the defect is still
    raised. A pass that raises returns no plan, so in a whole pass that note pages nothing."""
    store, _, service, _ = await _scoped_service(_GRP_A)
    try:
        user = await store.get_user_by_username("jdoe")
        assert user is not None
        target = () if await store.get_user_role_ids(user.id) else (Role.OPERATOR.value,)
        real = store._append_audit_row
        errors: list[Exception] = [
            NotImplementedError("synthetic defect"),
            sqlite3.OperationalError("synthetic: disk I/O error"),
        ]

        async def failing(name: str, **kwargs: Any) -> Any:
            if name == "auth.ad_roles_resynced" and errors:
                raise errors.pop(0)
            return await real(name, **kwargs)

        monkeypatch.setattr(store, "_append_audit_row", failing)
        service._reconcile_refused_rows = []
        revocation = reconcile.SessionRevocation(
            user.id, user.username, reason="roles_changed", role_ids=target
        )
        with pytest.raises(NotImplementedError):
            await service._apply_reconcile_revocation(
                revocation, watermark=await service._audit_watermark(), maps_held=True
            )
        assert errors == []
        assert service._reconcile_refused_rows == ["auth.ad_roles_resynced"]
        assert await store.list_audit(action="auth.ad_roles_resynced") == []
        assert len(_revoked_rows(await store.list_audit())) == 1
    finally:
        await store.close()


async def _role_revocation(
    store: MessageStore, service: AuthService
) -> tuple[_CapturingNotifier, reconcile.SessionRevocation, tuple[str, ...]]:
    """jdoe's role revocation to a set it does not hold, with a capturing notifier wired."""
    notifier = _CapturingNotifier()
    service._security_notifier = notifier
    service._reconcile_refused_rows = []
    user = await store.get_user_by_username("jdoe")
    assert user is not None
    target = () if await store.get_user_role_ids(user.id) else (Role.OPERATOR.value,)
    revocation = reconcile.SessionRevocation(
        user.id, user.username, reason="roles_changed", role_ids=target
    )
    return notifier, revocation, target


@pytest.mark.parametrize(
    "error",
    [TypeError("synthetic"), KeyError("synthetic"), RowSealError("synthetic")],
    ids=["TypeError", "KeyError", "RowSealError"],
)
async def test_an_unclassified_error_in_the_roles_row_still_ends_the_sessions_and_tells_the_user(
    monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    """BACKLOG #2221, #3018 step 4. An error outside ``audit_write_errors()`` in the role write's
    own append: the write may have committed, so the roles are written again without the row, the
    sessions still end and the user is still told, and only then is the error raised."""
    store, _, service, tokens = await _scoped_service(_GRP_A)
    try:
        notifier, revocation, target = await _role_revocation(store, service)
        real = store._append_audit_row
        failed: list[str] = []

        async def failing(name: str, **kwargs: Any) -> Any:
            if name == "auth.ad_roles_resynced" and not failed:
                failed.append(name)
                raise error
            return await real(name, **kwargs)

        monkeypatch.setattr(store, "_append_audit_row", failing)
        with pytest.raises(type(error)):
            await service._apply_reconcile_revocation(
                revocation, watermark=await service._audit_watermark(), maps_held=True
            )
        assert sorted(await store.get_user_role_ids(revocation.user_id)) == sorted(target)
        assert await service.identity_for_token(tokens["jdoe"]) is None
        assert [e.event_type for e in notifier.sent] == [ROLES_CHANGED]
        assert len(await store.list_audit(action="auth.ad_roles_resynced")) == 1
    finally:
        await store.close()


@pytest.mark.parametrize(
    "error",
    [KeyError("synthetic"), RowSealError("synthetic"), NotImplementedError("synthetic")],
    ids=["KeyError", "RowSealError", "defect"],
)
async def test_a_raising_read_back_after_a_lost_reply_still_ends_the_sessions_and_tells_the_user(
    monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    """BACKLOG #3018 step 4. The first compare-and-set commits and its reply is lost; the retry
    finds the roles moved and its read-back raises an error that is not a store refusal. The role
    change may have committed, so the sessions still end and the user is still told before the
    error is raised."""
    store, _, service, tokens = await _scoped_service(_GRP_A)
    try:
        notifier, revocation, target = await _role_revocation(store, service)
        real_write = store.set_user_roles_if_held
        real_read = store.get_user
        read_raised: list[bool] = []
        calls: list[bool] = []

        async def reply_lost(*args: Any, **kwargs: Any) -> bool:
            written = await real_write(*args, **kwargs)
            calls.append(written)
            if len(calls) == 1:
                raise sqlite3.OperationalError("synthetic: the COMMIT reply was lost")
            return written

        async def read_fails(user_id: str) -> Any:
            if len(calls) == 2 and not read_raised:
                read_raised.append(True)
                raise error
            return await real_read(user_id)

        monkeypatch.setattr(store, "set_user_roles_if_held", reply_lost)
        monkeypatch.setattr(store, "get_user", read_fails)
        with pytest.raises(type(error)):
            await service._apply_reconcile_revocation(
                revocation, watermark=await service._audit_watermark(), maps_held=True
            )
        assert calls == [True, False]
        assert read_raised == [True], "the read-back was not reached"
        monkeypatch.undo()
        assert sorted(await store.get_user_role_ids(revocation.user_id)) == sorted(target)
        assert await service.identity_for_token(tokens["jdoe"]) is None
        assert [e.event_type for e in notifier.sent] == [ROLES_CHANGED]
    finally:
        await store.close()


async def test_a_refused_read_back_counts_as_written_and_its_row_says_so(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #3018 step 4. A store refusal of the read-back after a lost reply counts the change
    as written, so it reports and tells the user, but the row written on its own says the roles
    were not read back, so the record does not assert roles the account may not hold."""
    store, _, service, _ = await _scoped_service(_GRP_A)
    try:
        notifier, revocation, target = await _role_revocation(store, service)
        real_write = store.set_user_roles_if_held
        real_read = store.get_user
        read_raised: list[bool] = []
        calls: list[bool] = []

        async def reply_lost(*args: Any, **kwargs: Any) -> bool:
            written = await real_write(*args, **kwargs)
            calls.append(written)
            if len(calls) == 1:
                raise sqlite3.OperationalError("synthetic: the COMMIT reply was lost")
            return written

        async def read_refused(user_id: str) -> Any:
            if len(calls) == 2 and not read_raised:
                read_raised.append(True)
                raise sqlite3.OperationalError("synthetic: the read was refused")
            return await real_read(user_id)

        monkeypatch.setattr(store, "set_user_roles_if_held", reply_lost)
        monkeypatch.setattr(store, "get_user", read_refused)
        assert (
            await service._apply_reconcile_revocation(
                revocation, watermark=await service._audit_watermark(), maps_held=True
            )
            == "reported"
        )
        assert read_raised == [True], "the read-back was not reached"
        assert [e.event_type for e in notifier.sent] == [ROLES_CHANGED]
        rows = [
            json.loads(r["detail"]) for r in await store.list_audit(action="auth.ad_roles_resynced")
        ]
        # Newest first: the row written on its own, then the first write's own.
        assert len(rows) == 2
        assert rows[0]["read_back"] == "refused"
        assert "read_back" not in rows[1]
        assert rows[0]["to"] == sorted(target)
    finally:
        await store.close()


async def test_a_revoke_given_up_on_after_a_committed_role_change_still_tells_the_user(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #3018 step 4. The roles committed, then every attempt at the revoke raises: the
    user is still told of the role change before the revoke's error is raised, as the sign-in
    does."""
    store, _, service, _ = await _scoped_service(_GRP_A)
    try:
        notifier, revocation, target = await _role_revocation(store, service)

        async def revoke_fails(*_args: Any, **_kwargs: Any) -> Any:
            raise sqlite3.OperationalError("synthetic: the revoke was refused")

        monkeypatch.setattr(store, "revoke_user_sessions", revoke_fails)
        with pytest.raises(sqlite3.OperationalError, match="revoke"):
            await service._apply_reconcile_revocation(
                revocation, watermark=await service._audit_watermark(), maps_held=True
            )
        assert sorted(await store.get_user_role_ids(revocation.user_id)) == sorted(target)
        assert [e.event_type for e in notifier.sent] == [ROLES_CHANGED]
        # Vault BACKLOG #3023: the miss row says the role write committed.
        [missed] = await store.list_audit(action=SESSIONS_REVOKE_FAILED_ACTION)
        assert json.loads(missed["detail"])["committed"] == "roles"
    finally:
        await store.close()


async def test_an_unclassified_error_in_the_revoke_row_still_ends_the_sessions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #3018 step 4. An error outside ``audit_write_errors()`` in the revoke's own append
    rolls the revoke back; the revoke is applied again without the row, so the sessions end, and
    the error is raised after."""
    store, _, service, tokens = await _scoped_service(_GRP_A)
    try:
        user = await store.get_user_by_username("jdoe")
        assert user is not None
        real = store._append_audit_row
        failed: list[str] = []

        async def failing(name: str, **kwargs: Any) -> Any:
            if name == "auth.ad_session_revoked" and not failed:
                failed.append(name)
                raise TypeError("synthetic")
            return await real(name, **kwargs)

        monkeypatch.setattr(store, "_append_audit_row", failing)
        service._reconcile_refused_rows = []
        revocation = reconcile.SessionRevocation(user.id, user.username, reason="directory_absent")
        with pytest.raises(TypeError):
            await service._apply_reconcile_revocation(
                revocation, watermark=await service._audit_watermark(), maps_held=True
            )
        assert await service.identity_for_token(tokens["jdoe"]) is None
        assert len(_revoked_rows(await store.list_audit())) == 1
    finally:
        await store.close()


async def test_a_held_role_error_is_raised_first_when_the_revoke_then_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #3018 step 4. A defect in the role write's row is held, then every attempt at the
    revoke raises: the user is still told, and the held defect is raised first, with the
    revoke's error named in its notes rather than dropped."""
    store, _, service, _ = await _scoped_service(_GRP_A)
    try:
        notifier, revocation, _target = await _role_revocation(store, service)
        real = store._append_audit_row
        failed: list[str] = []

        async def failing(name: str, **kwargs: Any) -> Any:
            if name == "auth.ad_roles_resynced" and not failed:
                failed.append(name)
                raise NotImplementedError("synthetic defect")
            return await real(name, **kwargs)

        async def revoke_fails(*_args: Any, **_kwargs: Any) -> Any:
            raise sqlite3.OperationalError("synthetic: the revoke was refused")

        monkeypatch.setattr(store, "_append_audit_row", failing)
        monkeypatch.setattr(store, "revoke_user_sessions", revoke_fails)
        with pytest.raises(NotImplementedError) as raised:
            await service._apply_reconcile_revocation(
                revocation, watermark=await service._audit_watermark(), maps_held=True
            )
        assert any("OperationalError" in note for note in raised.value.__notes__)
        assert [e.event_type for e in notifier.sent] == [ROLES_CHANGED]
    finally:
        await store.close()


@pytest.mark.parametrize(
    "retry_error",
    [
        UnknownRoleError([Role.ADMINISTRATOR.value]),
        RowSealError("synthetic"),
        sqlite3.OperationalError("synthetic retry"),
    ],
    ids=["unknown-role", "seal", "refused"],
)
async def test_a_reconciled_role_retry_refused_before_it_wrote_still_fails_closed(
    monkeypatch: pytest.MonkeyPatch, retry_error: Exception
) -> None:
    """BACKLOG #2221, #3018 step 4. A role write whose retry its store refuses before it writes
    is taken as a write that may have committed, like any other retry error: the revocation pages
    the grant, notes the row, ends the sessions and tells the user, then raises. Nothing is carved
    out for it."""
    store, _, service, tokens = await _scoped_service(_GRP_A)
    try:
        notifier, revocation, _target = await _role_revocation(store, service)
        revocation = replace(revocation, role_ids=(Role.ADMINISTRATOR.value,))
        grants: list[tuple[str, str]] = []
        service._admin_grant_alert = lambda name, via: grants.append((name, via))
        calls: list[int] = []

        async def failing(*_args: Any, **_kwargs: Any) -> bool:
            calls.append(1)
            if len(calls) == 1:
                raise sqlite3.OperationalError("synthetic first")
            raise retry_error

        monkeypatch.setattr(store, "set_user_roles_if_held", failing)
        watermark = await service._audit_watermark()
        with pytest.raises(type(retry_error)):
            await service._apply_reconcile_revocation(
                revocation, watermark=watermark, maps_held=True
            )
        assert len(calls) == 2
        assert [e.event_type for e in notifier.sent] == [ROLES_CHANGED]
        assert grants == [("jdoe", "directory_reconcile")]
        assert service._reconcile_refused_rows == ["auth.ad_roles_resynced"]
        assert await service.identity_for_token(tokens["jdoe"]) is None
    finally:
        await store.close()


async def test_an_error_building_the_reconciled_role_row_still_ends_the_sessions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #2221. An error building the role row comes before any write, so no role changes,
    but the revocation still ends the sessions before it raises. The notice still goes although no
    role changed: the engine errs loud, never open."""
    store, _, service, tokens = await _scoped_service(_GRP_A)
    try:
        notifier, revocation, _target = await _role_revocation(store, service)
        before = await store.get_user_role_ids(revocation.user_id)
        real = service_module._json

        def failing(value: Any) -> str:
            if isinstance(value, dict) and value.get("via") == "ad-reconcile":
                raise TypeError("synthetic: the row would not build")
            return real(value)

        monkeypatch.setattr(service_module, "_json", failing)
        with pytest.raises(TypeError):
            await service._apply_reconcile_revocation(
                revocation, watermark=await service._audit_watermark(), maps_held=True
            )
        monkeypatch.undo()
        assert await store.get_user_role_ids(revocation.user_id) == before
        assert [e.event_type for e in notifier.sent] == [ROLES_CHANGED]
        assert await service.identity_for_token(tokens["jdoe"]) is None
    finally:
        await store.close()


async def test_a_read_back_that_finds_the_account_gone_counts_as_not_written(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #3018 step 4. A retried compare-and-set finds the roles moved, and the read-back
    finds the account deleted after its row read, which ``_lookup_user`` reads as a seal failure.
    It counts as not written, so the row is not written on its own either."""
    store, _, service, _ = await _scoped_service(_GRP_A)
    try:
        _notifier, revocation, target = await _role_revocation(store, service)
        calls: list[int] = []

        async def moved(*_args: Any, **_kwargs: Any) -> bool:
            calls.append(1)
            if len(calls) == 1:
                raise sqlite3.OperationalError("synthetic: the COMMIT reply was lost")
            return False

        lookups: list[int] = []

        async def refused_then_gone(_user_id: str) -> _UserLookup:
            # The row was read, then deleted before its role read; read again, it is gone.
            lookups.append(1)
            return _UserLookup(None, len(lookups) == 1)

        rows_before = len(await store.list_audit(action="auth.ad_roles_resynced"))
        monkeypatch.setattr(store, "set_user_roles_if_held", moved)
        monkeypatch.setattr(service, "_lookup_user", refused_then_gone)
        roles = await service._write_reconciled_roles(revocation, target, ("viewer",))
        assert calls == [1, 1] and lookups == [1, 1]
        assert roles.result is False and not roles.written and roles.retried
        monkeypatch.undo()
        assert len(await store.list_audit(action="auth.ad_roles_resynced")) == rows_before
    finally:
        await store.close()
