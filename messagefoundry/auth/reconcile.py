# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Directory session reconciliation — the pure decision layer (ADR 0079 mechanism 2).

Disabling an account in Active Directory does **not** terminate its live engine session: once an
opaque token is minted the directory is never re-consulted, so the session keeps working — and keeps
refreshing — up to the flat ``[auth].session_absolute_hours`` cap. This module holds the arithmetic
that decides what a reconciliation pass would do; the I/O (LDAP probes, store writes, audit) lives in
:meth:`~messagefoundry.auth.service.AuthService.reconcile_directory_sessions`, and the timer lives in
the API lifespan. Splitting it this way keeps the two properties that matter — **fail-open** and the
**mass-revoke circuit breaker** — directly testable without a directory or a store.

Four safety properties are built in, in order of importance:

1. **Fail-OPEN on directory unavailability.** An unreachable DC yields
   :attr:`ProbeOutcome.UNAVAILABLE`, which never contributes a strike and never revokes. A
   fail-closed re-check would turn a directory blip into a total console outage during exactly the
   incident when operators need the console.
2. **Two-strike before revoking.** A search that matched nothing cannot tell *deleted* from *moved
   out of the search base* or *a search base that was never right*, so one such result must not
   revoke. A set disabled bit and an unreadable ``userAccountControl`` strike the same way.
3. **A hold on an undetermined wave (ADR 0195).** A bind account that loses read on
   ``userAccountControl`` makes every entry it can no longer read :attr:`ProbeOutcome.UNDETERMINED`
   at once. :func:`hold_engaged` holds those accounts, and only those: none of them is revoked, and
   the rest of the estate is reconciled as usual. The mass-revoke breaker below cannot do this on a
   small estate, because its absolute floor lets five or fewer revocations through.
4. **A mass-revoke circuit breaker.** Users moved out of the search base, a base that exists but
   is the wrong one, or a service account that lost read rights on the user entries but not on
   the base, return "not found" for **every** user, which looks the same as "everyone was
   deleted". :func:`breaker_tripped` aborts such a pass wholesale rather than signing out the
   estate. This is why the pass is planned in full before anything is written: an abort must leave
   the store byte-identical, including the role re-diff. A base that was deleted or moved, or that
   the service account may not read, is not "not found": the search ends with a result code, which
   reads :attr:`ProbeOutcome.MISCONFIGURED` (BACKLOG #3010).

A referral is not an outage, and not a reason to stop the pass either (BACKLOG #2538). A
:attr:`ProbeOutcome.REFERRED` account is left unjudged, like an unreachable one, and every other
probe in the pass is judged as usual. Unlike an outage, a referral alerts. A pass whose every answer
went unjudged, at least one a referral, aborts as ``directory_referral``, which judges no account it
asked about and alerts. Such a pass, like an outage, still strikes an UNKEYED row (BACKLOG #3170).

A probe fault is not an outage either (BACKLOG #3100). A :attr:`ProbeOutcome.FAULT` account, whose
probe raised something that is not an LDAP error, or a response ldap3 could not decode, is left
unjudged like an unreachable one, and unlike one it alerts on every pass that probes it. A pass
whose only answers are faults and failures, at least one a fault, aborts as ``probe_fault``, which
judges no account it asked about and alerts.
A pass where every probe fails and none faults is a plain outage, which pages nobody until a run
of them lasts ``[auth].ad_reconcile_outage_passes`` passes (BACKLOG #3709).
It too still strikes an UNKEYED row (BACKLOG #3170).

A search the directory refused for a reason that points at the configuration is not an outage
either (BACKLOG #3010). A :attr:`ProbeOutcome.MISCONFIGURED` account is left unjudged like an
unreachable one, and unlike one it alerts on every pass that probes it. A pass whose only answers
are those refusals, faults and failures, at least one such refusal and no referral, aborts as
``directory_misconfigured``, which judges no account it asked about, alerts, and still strikes an
UNKEYED row.

A service-account bind the directory refused (:attr:`Probe.refused_bind`) keeps the reading its
code gives it, an outage for invalidCredentials and misconfigured for a configuration code, and
the pass also says it saw one (:attr:`ReconcilePlan.refused_bind`), which pages on every such pass
in addition (BACKLOG #8161).

The pass also re-diffs channel scope (ADR 0198, BACKLOG #1957). It revokes when the directory would
withdraw or narrow a principal's scope, and it never writes the scope: the next login does, through
the same :func:`~messagefoundry.auth.channel_scope.decide_ad_channel_scope` this module plans with.
"""

from __future__ import annotations

import math
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field, replace
from enum import Enum
from typing import Any

from messagefoundry.auth.channel_scope import ScopeDecision, ScopeInput, decide_ad_channel_scope

#: Cap on the strike/last-probed bookkeeping so a long-lived process with heavy user churn cannot
#: grow it without bound (the ``_action_step_up_grants`` / ``_new_ip_seen`` precedent). Entries are
#: pruned to the current candidate set every pass, so this only bites on a pathological estate.
LEDGER_MAX = 10_000


class ProbeOutcome(Enum):
    """What one directory probe of one principal established."""

    #: The principal resolved — the account exists and ``auth.ldap._account_enabled`` passes it.
    #: Carries the current group set, so the role re-diff is free.
    PRESENT = "present"
    #: The entry was found and its ``userAccountControl`` read, with the disabled bit set. Plans
    #: exactly as :attr:`ABSENT` does: it strikes, and revokes at the threshold.
    DISABLED = "disabled"
    #: The entry was found and its ``userAccountControl`` was absent, empty or not an integer
    #: (BACKLOG #1639). A single one beside readable answers strikes and revokes like :attr:`ABSENT`;
    #: a wave of them is held (ADR 0195, :func:`hold_engaged`).
    UNDETERMINED = "undetermined"
    #: The lookup ended with success and matched nothing, or an id-keyed probe held a stored
    #: ``objectGUID`` that could not be parsed, so no search ran, or an id-keyed search's entry did
    #: not read back that id (BACKLOG #2027). **Ambiguous**: deleted, moved out of the search base,
    #: or a search base that exists but was never the right one. A base that does not exist, or that
    #: may not be read, is not this: the search ends with a result code, which is
    #: :attr:`MISCONFIGURED` (BACKLOG #3010). Strikes, never revokes on its own. Since ADR 0195 a disabled entry,
    #: or one whose ``userAccountControl`` is unreadable, is NOT this outcome, with one exception
    #: (BACKLOG #2027): an entry an id-keyed search found that does not read back that id is this
    #: outcome whatever its account state, because it is not this account's entry.
    ABSENT = "absent"
    #: The directory could not be consulted (``LdapError`` — connectivity/bind/config — other than a
    #: referral, a configuration code or a response ldap3 could not decode), or a network-class
    #: ``OSError`` escaped the directory layer (BACKLOG #3100). Contributes nothing: no strike, no
    #: revocation, no strike reset. A service-account bind refused with invalidCredentials is this
    #: outcome, with :attr:`Probe.refused_bind` set (BACKLOG #8161).
    UNAVAILABLE = "unavailable"
    #: The directory answered with a referral, which the engine never follows (``LdapReferralError``,
    #: BACKLOG #2538). Contributes nothing for this account, like :attr:`UNAVAILABLE`: no strike,
    #: no revocation, no strike reset, no recorded outcome. Unlike it, a referral alerts, because it
    #: is a configuration error that recurs on every pass: read as unavailable, it would stop
    #: revocation for the referred accounts without a sound. It never stops the other accounts
    #: being judged. It is not counted as a readable answer for the hold's ``r``, although a
    #: referral on the group search came after the user search read ``userAccountControl``
    #: (BACKLOG #3100 item 9, left open).
    REFERRED = "referred"
    #: The probe raised something that is neither an ``LdapError`` nor a network-class ``OSError``
    #: (:attr:`UNAVAILABLE` takes both), or ``LdapUndecodableError``, which is an ``LdapError``
    #: (vault BACKLOG #3696 item 2): the engine failed to read whatever came back, such as a
    #: malformed entry, a response ldap3 could not decode, or a defect in the directory layer
    #: (BACKLOG #2241, #3100). It says nothing about the account, so it contributes nothing, like
    #: :attr:`UNAVAILABLE`: no strike, no revocation, no strike reset, no recorded outcome, and it
    #: never moves the ADR 0195 hold. Unlike it, it is not an outage and it alerts, because it
    #: recurs on every pass until the entry or the engine is fixed, and read as unavailable it
    #: would leave that account unrevoked without a page. The value is the certificate path's
    #: ``probe_fault`` refusal reason too.
    FAULT = "probe_fault"
    #: The directory refused the search with a result code that points at the configuration rather
    #: than at a passing load: noSuchObject, invalidDNSyntax or insufficientAccessRights
    #: (``LdapUnansweredError.configuration``, BACKLOG #3010). A deleted or moved search base, or one
    #: the service account may not read, answers so for every account. Contributes nothing for this
    #: account, like :attr:`UNAVAILABLE`: no strike, no revocation, no strike reset, no recorded
    #: outcome, and it never moves the ADR 0195 hold. Unlike it, it alerts, because it recurs on
    #: every pass until the configuration is fixed: read as unavailable, it would stop revocation
    #: without a page. Before BACKLOG #3010 such a search read as "not found", so a deleted base
    #: struck every account and could trip the breaker. A service-account bind refused with one of
    #: those codes is this outcome too, with :attr:`Probe.refused_bind` set.
    MISCONFIGURED = "misconfigured"
    #: The row carries no ``directory_object_id``, so it was NOT probed (BACKLOG #2434). A name
    #: probe could read another account's entry. No sign-in or step-up admits such a row, so a
    #: session it holds is anomalous. Plans exactly as :attr:`ABSENT` does: it strikes, and revokes
    #: at the threshold. It is not a userAccountControl answer, so it never moves the ADR 0195 hold,
    #: and it is not a readable answer for the hold's ``r``.
    UNKEYED = "unkeyed"


@dataclass(frozen=True)
class Probe:
    """One principal's probe result. ``groups`` is populated only for :attr:`ProbeOutcome.PRESENT`.

    ``username`` is the name **stored on the row**, which since BACKLOG #1471 is a cached label rather
    than the key the probe was issued on. ``directory_username`` is the name the **directory** reported
    for the same account, populated only for :attr:`ProbeOutcome.PRESENT` -- the two differ exactly
    when the directory renamed the account since the row was last refreshed (BACKLOG #1532).
    """

    user_id: str
    username: str
    outcome: ProbeOutcome
    groups: frozenset[str] = frozenset()
    directory_username: str | None = None
    #: For :attr:`ProbeOutcome.REFERRED`: the refusal's text, which names the referred search and
    #: the referred hosts and nothing else (BACKLOG #2530). The pass logs the first one. For
    #: :attr:`ProbeOutcome.FAULT`: the exception's type name, never its message (BACKLOG #3100).
    #: For :attr:`ProbeOutcome.MISCONFIGURED`: the refusal's text, which names the operation and the
    #: result code and never the directory's diagnostic message (BACKLOG #3010). For
    #: :attr:`ProbeOutcome.UNAVAILABLE`: :data:`PAGING_DEADLINE` or :data:`PAGING_CAP` when the
    #: group search was refused for its bounds rather than unanswered (vault BACKLOG #3696), else
    #: None. None for every other outcome.
    detail: str | None = None
    #: True when the directory refused the service-account bind (``LdapUnansweredError.refused_bind``,
    #: BACKLOG #8161), whatever outcome the code gave: :attr:`ProbeOutcome.UNAVAILABLE` for
    #: invalidCredentials, :attr:`ProbeOutcome.MISCONFIGURED` for a configuration code. The pass
    #: pages it under its own source in addition to what that outcome raises. False otherwise.
    refused_bind: bool = False


@dataclass(frozen=True)
class UsernameRefresh:
    """One planned refresh of a row's cached ``username`` after a directory-side rename (#1532).

    **Not a revocation, and it must never be counted as one.** It leaves the account, its sessions and
    its roles alone; it copies down a label the directory changed. It is counted against no breaker
    budget for that reason -- a site that renames a department's worth of accounts in one afternoon has
    done nothing suspicious, and aborting a pass over it would restore the revocation cycle this exists
    to end.
    """

    user_id: str
    old_username: str
    new_username: str


#: The revocation reason each striking outcome carries once it reaches the threshold.
REVOKE_REASONS: Mapping[ProbeOutcome, str] = {
    ProbeOutcome.ABSENT: "directory_absent",
    ProbeOutcome.DISABLED: "directory_disabled",
    ProbeOutcome.UNDETERMINED: "directory_undetermined",
    # The same slug as ``auth.service.DIRECTORY_OBJECT_ID_MISSING``, which this module cannot import.
    ProbeOutcome.UNKEYED: "directory_object_id_missing",
}

#: The revocation reason for a directory scope that would be withdrawn or narrowed (ADR 0198). A
#: principal whose roles changed too is revoked once, as ``"roles_changed"``, instead.
SCOPE_CHANGED = "scope_changed"

#: The outcomes that count as a READABLE answer for the hold's ``r`` (ADR 0195 rule item 5).
_READABLE = frozenset({ProbeOutcome.PRESENT, ProbeOutcome.DISABLED})

#: The closed-set slug the held audit row and alert carry (ADR 0195 rule item 9).
HOLD_REASON = "user_account_control_undetermined"

#: The ``aborted`` slug of a pass on which every probe it asked failed to reach the directory: a
#: whole-directory outage (:attr:`ReconcilePlan.directory_outage`). Also the reason slug of the
#: lasting outage's alert (BACKLOG #3709).
OUTAGE_ABORT = "directory_unavailable"

#: The ``aborted`` slug of a pass whose every answer went unjudged, at least one a referral (BACKLOG
#: #2538); the others may be failures, configuration refusals or faults (BACKLOG #3010, #3100),
#: which are then recorded under their own alerts as well. Also the reason slug of the referral's
#: own audit row and alert, on any pass with a referral.
REFERRAL_ABORT = "directory_referral"

#: The ``aborted`` slug of a pass whose only answers were probe faults and failures, at least one a
#: fault (BACKLOG #3100). Also the reason slug of the fault's own audit row and alert, on any pass
#: with a fault. The same string as :attr:`ProbeOutcome.FAULT`'s value.
PROBE_FAULT_ABORT = ProbeOutcome.FAULT.value

#: The ``aborted`` slug of a pass whose only answers were configuration refusals, faults and
#: failures, at least one a configuration refusal and none a referral (BACKLOG #3010). Also the
#: reason slug of that refusal's own audit row and alert, on any pass with one.
MISCONFIGURED_ABORT = "directory_misconfigured"

#: The causes of an :attr:`ProbeOutcome.UNAVAILABLE` probe whose group search the engine refused
#: for its own bounds (vault BACKLOG #3696): past ``[auth].ad_group_search_deadline``, or past the
#: cap on groups or its page backstop. It pages, once per account as it enters that state
#: (``AuthService._note_paging_refusals``): unlike an outage it does not pass on its own, and the
#: enabled account's roles and scope are not re-read while it lasts. Also the alert's ``reason``.
PAGING_DEADLINE = "group_search_deadline"
PAGING_CAP = "group_search_cap"

#: The reason slug of an account whose own probe failed to reach the directory, read
#: :attr:`ProbeOutcome.UNAVAILABLE` with no paging cause, on K of its last ``2K - 1`` probes, K
#: being ``[auth].ad_reconcile_outage_passes`` (BACKLOG #3100 closing step 2, #3709 closing step
#: 6). The whole-directory outage has its own page (:data:`OUTAGE_ABORT`); this is the bound on
#: one account the directory keeps failing to answer for, which is never struck or revoked while
#: that lasts. It pages once per account as it enters that state
#: (``AuthService._note_unreached_accounts``).
UNREACHED_ACCOUNT = "account_unreachable"

#: The outcomes that judge nothing about the account: no strike, no recorded outcome (rule item 4).
_UNJUDGED = frozenset(
    {
        ProbeOutcome.UNAVAILABLE,
        ProbeOutcome.REFERRED,
        ProbeOutcome.FAULT,
        ProbeOutcome.MISCONFIGURED,
    }
)


@dataclass(frozen=True)
class SessionRevocation:
    """One planned revocation. ``role_ids`` is set only for a role re-diff, and is the *target* set
    to persist before revoking (mirroring ``_complete_ad_login``'s revoke-on-role-delta)."""

    user_id: str
    username: str
    #: One of the values of :data:`REVOKE_REASONS`, ``"roles_changed"`` or :data:`SCOPE_CHANGED`.
    reason: str
    role_ids: tuple[str, ...] | None = None
    #: True when the directory would withdraw or narrow the principal's scope (ADR 0198): on every
    #: :data:`SCOPE_CHANGED` revocation, and on a ``roles_changed`` one that carries a scope delta
    #: too. Either way the principal is ONE revocation and one breaker count.
    scope_changed: bool = False
    #: The stored scope and the one the directory implies, for the audit row, set with
    #: ``scope_changed``. The reconciler writes neither, so the row is the only record of what the
    #: directory took away until the next login writes it. ``scope_to`` is None for a withdrawal.
    scope_from: str | None = None
    scope_to: str | None = None


@dataclass(frozen=True)
class ReconcilePlan:
    """What a pass decided. As :func:`plan_pass` returns it, nothing here has been applied yet --
    see the module docstring. The plan :meth:`AuthService.reconcile_directory_sessions` returns
    after applying it is not that plan: its ``revocations`` hold only the REPORTED ones, the
    revocations to alert on, so a quiet or skipped revocation it applied or passed over is not in
    it (vault BACKLOG #3085, #3750 item 5)."""

    revocations: tuple[SessionRevocation, ...] = ()
    #: Cached usernames to copy down from the directory (BACKLOG #1532). Empty on an aborted pass,
    #: like every other write this plan carries -- an abort leaves the store byte-identical.
    renames: tuple[UsernameRefresh, ...] = ()
    #: Strikes to record: ``user_id -> consecutive ABSENT, DISABLED, UNDETERMINED or UNKEYED
    #: count``. A PRESENT probe maps to 0 (reset), and so does a HELD one (ADR 0195 rule item 7;
    #: ``held`` tells the two apart). An unjudged probe (UNAVAILABLE, REFERRED, FAULT or
    #: MISCONFIGURED) is absent from this mapping, leaving whatever strike the user already carried
    #: untouched. Populated even on a breaker abort — see :func:`plan_pass`. On a pass that judged
    #: nothing (:attr:`judged_nothing`) it holds the UNKEYED rows' strikes alone (BACKLOG #3170),
    #: since those were judged without the directory.
    strikes: Mapping[str, int] = field(default_factory=dict)
    #: Candidates this pass judged, asked or not. Excludes the per-pass budget remainder. An UNKEYED
    #: row counts here, because it can revoke. This is the breaker's denominator (``judged``).
    probed: int = 0
    #: Probes this pass actually sent to the directory: ``probed`` less its UNKEYED rows (BACKLOG
    #: #2434). Every abort but the breaker's is judged over these. The outage, the referral, the
    #: configuration refusal and the probe fault each count these in their log line or latched
    #: message and in the ``asked`` field of their audit row, and the last three in their alert's
    #: count (BACKLOG #3170, #3010): only a probe that was sent can be referred, refused or raise a fault.
    #: The breaker's alert counts ``probed``, its judged denominator, and so does each paging
    #: refusal's (vault BACKLOG #3696), which concerns one account and reports the pass's count.
    asked: int = 0
    unavailable: int = 0
    #: ``user_id`` of every probe the directory answered with a referral (BACKLOG #2538). Any one
    #: alerts, and none of them stops the rest of the pass being judged.
    referred: tuple[str, ...] = ()
    #: ``user_id`` of every probe that raised a fault (:attr:`ProbeOutcome.FAULT`, BACKLOG #3100).
    #: Any one alerts, and none of them stops the rest of the pass being judged.
    faulted: tuple[str, ...] = ()
    #: ``user_id`` of every probe the directory refused for its configuration
    #: (:attr:`ProbeOutcome.MISCONFIGURED`, BACKLOG #3010). Any one alerts, and none of them stops
    #: the rest of the pass being judged.
    misconfigured: tuple[str, ...] = ()
    #: Whether any probe of the pass met a refused service-account bind (:attr:`Probe.refused_bind`,
    #: BACKLOG #8161), whatever outcome it read as. The API pages it under its own source on every
    #: such pass, in addition to the outage, unreached or misconfigured page that outcome raises.
    refused_bind: bool = False
    #: Non-None when the pass ABORTED and must apply nothing: the breaker tripped, every probe the
    #: pass asked failed (a whole-directory outage), or every probe it asked went unjudged with at
    #: least one of them referred, refused for its configuration or faulted, which take the slug in
    #: that order (BACKLOG #2538, #3010, #3100). An UNKEYED row was not asked, so it never stops an
    #: abort (BACKLOG #2434). The value is a closed-set operator-facing slug.
    aborted: str | None = None
    #: Outcomes to record in the caller's per-candidate record (ADR 0195 rule item 4): every probe of
    #: this pass except an unjudged one (``_UNJUDGED``), which leaves the prior entry in place.
    #: Populated on a breaker abort too, like ``strikes``.
    outcomes: Mapping[str, ProbeOutcome] = field(default_factory=dict)
    #: Whether this pass held its UNDETERMINED probes (:func:`hold_engaged`).
    hold: bool = False
    #: Whether the hysteresis latch is set after this pass (:func:`hold_latches`). The caller keeps
    #: it and passes it back. On a whole-directory outage nothing was judged, so it carries the
    #: caller's prior state unchanged.
    latched: bool = False
    #: ``user_id`` of every UNDETERMINED probe this pass held: no revocation, strike reset to 0.
    held: tuple[str, ...] = ()
    #: ``u``: candidates whose latest recorded outcome is UNDETERMINED, across the rotation.
    undetermined: int = 0
    #: ``r``: probes in THIS pass that read the attribute (PRESENT or DISABLED).
    readable: int = 0
    #: Set by the auth service after the pass, never by :func:`plan_pass` (BACKLOG #2136): whether
    #: this pass is EVIDENCE that the breaker is not tripped, that no hold stands, or that no
    #: referral stands (BACKLOG #2538). Not merely "not aborted", "not held" or "not referred". The
    #: caller resolves the matching durable alert on it, so a pass that could not tell must leave
    #: these False.
    breaker_clear: bool = False
    hold_clear: bool = False
    referral_clear: bool = False
    #: Set by the auth service after the pass, never by :func:`plan_pass` (vault BACKLOG #3696):
    #: ``(user_id, username, cause)`` of each account that has just ENTERED the state of reading
    #: UNAVAILABLE because its group search was refused for its bounds, ``cause`` being
    #: :data:`PAGING_DEADLINE` or :data:`PAGING_CAP`. An account already in that state is not
    #: here, so each pages once per state change. Set on every pass, an outage-shaped one included.
    paging_refused: tuple[tuple[str, str, str], ...] = ()
    #: Set by the auth service after the pass, never by :func:`plan_pass` (BACKLOG #3100 closing
    #: step 2): ``(user_id, username, probes)`` of each account that has just ENTERED the state
    #: :data:`UNREACHED_ACCOUNT` names, ``probes`` being how many of up to its last
    #: :attr:`unreached_window` probes read it unreachable. An account already in that state is
    #: not here, so each pages once per state change. An outage-shaped pass can carry entries,
    #: where its probe sample held only unreachable accounts, but none on a pass that raises the
    #: lasting outage page or while that page stands (``AuthService._note_unreached_accounts``).
    unreached: tuple[tuple[str, str, int], ...] = ()
    #: Set by the auth service in the same call that sets :attr:`unreached`, so a plan with
    #: entries always carries it (BACKLOG #3709 closing step 6): the most probes an account's
    #: window holds, ``2K - 1`` for K ``[auth].ad_reconcile_outage_passes``. A window can hold
    #: fewer, at least where it is new, was dropped once it held no failure, or its account left
    #: the record and came back, and a probe fault adds nothing to it, so the page and the row
    #: say how many failed "of up to the last ``2K - 1``", faults aside (the row as
    #: ``window_up_to``). 0 on a plan with no entries that never reached that call, such as one
    #: a pass with no candidates returns.
    unreached_window: int = 0
    #: Set by ``AuthService._record_unreached_accounts`` (BACKLOG #3100, #3709), on the rows it
    #: wrote: set when those entering whose row was written are more than ``AuthService``'s
    #: fixed rollup bound, so the lifespan task pages once for them rather than once per account.
    #: Accounts latched by earlier passes do not count, so one entering alone pages under its own
    #: name. ``None`` on a pass
    #: that does not roll up. Set, it is the key of the accounts entering, which the page's
    #: source carries (BACKLOG #3100 item 14; the API's ``_UNREACHED_ROLLUP_SOURCE`` says why).
    unreached_rollup: str | None = None
    #: Set by the auth service after the pass, never by :func:`plan_pass` (BACKLOG #3709): how many
    #: passes running, this one included, have read the directory unreachable
    #: (:attr:`directory_outage`), in this process. 0 on a pass that reached it. A pass whose
    #: candidates are all id-less rows asked nothing and carries the run's count unchanged; a pass
    #: with nobody signed in returns an empty plan, which reads 0, and leaves the run as it stands
    #: too. ``AuthService._note_directory_outage`` keeps it.
    outage_passes: int = 0
    #: Whether the lifespan task pages for the outage run on this pass: the run has reached
    #: ``[auth].ad_reconcile_outage_passes`` and its page is not yet recorded (BACKLOG #3709).
    outage_page: bool = False
    #: Whether this pass reached the directory after a run that paged, in this process (BACKLOG
    #: #3709). Read like the other ``*_clear`` flags: the caller resolves the outage's instance on it.
    outage_clear: bool = False
    #: Whether this pass shows a refused service-account bind this process paged has ended. Set
    #: by the auth service, which states the test (``AuthService._note_service_bind``). Read like
    #: ``outage_clear``: the caller resolves the refused bind's instance on it.
    service_bind_clear: bool = False
    #: Set by the auth service after the pass, never by :func:`plan_pass` (BACKLOG #3018 step 2):
    #: the audit action of each row the pass could not write through
    #: ``AuthService._audit_reconciler_row`` or ``AuthService._write_with_row``, or of a rename's
    #: row, one entry per refused write. Not every row the pass could not write: at least the
    #: ``auth.no_enabled_administrator`` row of a directory demotion is written fail-soft elsewhere and
    #: is not counted here, so its loss has only its ERROR line. The lifespan task
    #: pages ``audit_write_failed`` once per action. Set on every plan the pass returns, an
    #: aborted or outage-shaped one included.
    audit_refused: tuple[str, ...] = ()

    @property
    def directory_outage(self) -> bool:
        """True when the pass aborted because the directory, not the accounts, failed. The auth
        service audits this as skipped rather than aborted, and the lifespan task pages nobody for
        one such pass, only for a run of them (BACKLOG #3709, ``outage_page``). Both read this one
        predicate, so the audit row and the alert cannot disagree."""
        return self.aborted == OUTAGE_ABORT

    @property
    def directory_referral(self) -> bool:
        """True when the pass aborted because every probe it asked went unjudged, at least one of
        them referred (BACKLOG #2538). It judged nothing, like an outage, but it alerts: a
        referral usually means ``ad_user_search_base`` lies in another domain of the forest, which
        no later pass fixes on its own. A pass with a referral beside other answers is NOT this. It
        judged those answers, and only ``referred`` says it saw a referral."""
        return self.aborted == REFERRAL_ABORT

    @property
    def probe_fault(self) -> bool:
        """True when the pass aborted because every probe it asked faulted or failed, at least one
        of them a fault (BACKLOG #3100). It judged nothing, like an outage, but it alerts: the
        engine could not read what the directory returned, which no later pass fixes on its own.
        A pass with a referral or a configuration refusal as well is one of those passes. A pass
        with a fault beside other answers is NOT this; only ``faulted`` says it saw a fault."""
        return self.aborted == PROBE_FAULT_ABORT

    @property
    def directory_misconfigured(self) -> bool:
        """True when the pass aborted because every probe it asked was refused for its
        configuration, faulted or failed, at least one refused for its configuration and none
        referred (BACKLOG #3010). It judged nothing, like an outage, but it alerts: a deleted or
        moved search base, or one the service account may not read, stays wrong until someone
        fixes it. A pass with such a refusal beside other answers is NOT this; only
        ``misconfigured`` says it saw one."""
        return self.aborted == MISCONFIGURED_ABORT

    @property
    def judged_nothing(self) -> bool:
        """True when the pass aborted before judging any account: an outage, or a pass whose every
        answer went unjudged, at least one of them referred, refused for its configuration or
        faulted. Such a pass leaves the hold's state, its message and every clear alone, because
        it learned nothing about the accounts it asked about. It still strikes an UNKEYED row,
        which was judged without the directory (BACKLOG #3170)."""
        return (
            self.directory_outage
            or self.directory_referral
            or self.directory_misconfigured
            or self.probe_fault
        )

    @property
    def reached_directory(self) -> bool:
        """True when the pass shows the directory was reached: it asked something, not every probe
        failed (:attr:`directory_outage`), and not every probe failed or faulted
        (:attr:`probe_fault`), since a fault says nothing about reach. A pass of referrals or
        configuration refusals only reached it. The outage run reads it (BACKLOG #3709). An
        account's unreached window does not: it fills on every pass that probes the account, an
        outage pass included (BACKLOG #3100, ``AuthService._note_unreached_accounts``)."""
        return self.asked > 0 and not self.directory_outage and not self.probe_fault

    @property
    def judged(self) -> int:
        """The mass-revoke breaker's denominator: every probe of the pass. The breaker's decision and
        the ceiling an operator is told both use this, so a change to the rule lands here once.

        Held probes stay in (ADR 0195 amendment 2026-10-11, BACKLOG #2138, a seat decision under
        owner delegation 2026-10-08, not an owner ruling), and so do referred ones (BACKLOG #2538).
        The amendment says why, and what the dilution costs. So does every other unjudged probe,
        at least a faulted, a misconfigured and an unavailable one (BACKLOG #3100, #3010): the
        denominator is every candidate the pass took, whatever it read."""
        return self.probed


def _scope_fields(scope: ScopeInput | None, decision: ScopeDecision | None) -> dict[str, Any]:
    """The :class:`SessionRevocation` scope fields for a decision: empty unless it narrows."""
    if scope is None or decision is None or not decision.narrows:
        return {}
    return {
        "scope_changed": True,
        "scope_from": scope.stored_scope,
        "scope_to": decision.scope_json,
    }


def breaker_tripped(
    *, revoke_count: int, probed: int, max_absolute: int, max_fraction: float
) -> bool:
    """Whether a pass revoking ``revoke_count`` of ``probed`` principals must be aborted.

    **BOTH** thresholds must be exceeded, deliberately. The absolute floor stops the breaker firing
    on a tiny estate where any proportion is meaningless (3 of 3 genuine offboardings is 100 %); the
    proportion stops a large estate being signed out wholesale by a bad search base. Requiring both
    means it fires only on a change that is simultaneously large in absolute terms *and* broad
    relative to the signed-in population — the signature of a misconfiguration, not of offboarding.
    """
    if revoke_count <= 0 or probed <= 0:
        return False
    return revoke_count > max_absolute and revoke_count > max_fraction * probed


def hold_engaged(*, undetermined: int, readable: int, latched: bool) -> bool:
    """Whether this pass holds its undetermined accounts (ADR 0195 rule item 6).

    ``undetermined`` is ``u``, counted across the rotation; ``readable`` is ``r``, counted in this
    pass only. **The count of one is a fixed rule, not a setting** (owner ruling 2026-09-26): an
    undetermined answer may revoke only when it is the only one the reconciler knows of AND this pass
    read the attribute on some other account. Two at once is more likely a lost read right than two
    coincidences. A lone one with nothing readable beside it cannot be told from a whole-estate wave.
    The rule has no floor; it applies at any estate size.

    ``latched`` is the hysteresis (:func:`hold_latches`): while it is set, one is still held.
    """
    if latched and undetermined > 0:
        return True
    return undetermined > 1 or (undetermined == 1 and readable == 0)


def hold_latches(*, undetermined: int, latched: bool) -> bool:
    """Whether the hysteresis latch is set after this pass (ADR 0195 rule item 6).

    **A wave sets it, and only ``u`` reaching 0 clears it.** Without it, attrition defeats the hold:
    as a wave's sessions expire, the last held account reads as a single beside readable ones and is
    revoked. So once ``u`` has exceeded one, a single is held until every held account has left the
    record.

    **A lone account held because nothing readable sat beside it does NOT set the latch.** The ADR
    says that account "starts striking once a pass also reads a readable account". Latching it would
    hold a genuine single to the absolute session cap whenever one pass happened to read nothing
    else, for example when the directory answered for that account alone.
    """
    return undetermined > 1 or (latched and undetermined > 0)


def select_candidates(
    candidates: Iterable[tuple[str, str]], *, last_probed: Mapping[str, float], budget: int
) -> list[tuple[str, str]]:
    """Choose up to ``budget`` ``(user_id, username)`` pairs, least-recently-probed first.

    Bounds the directory load of one pass. A never-probed user sorts first (``0.0``), so a newly
    signed-in principal is reconciled on the very next pass rather than waiting out a rotation; ties
    break on ``user_id`` so the order is deterministic and a pathological estate still rotates
    through everyone instead of re-probing the same slice forever.
    """
    ordered = sorted(candidates, key=lambda c: (last_probed.get(c[0], 0.0), c[0]))
    return ordered[: max(budget, 0)]


def _unkeyed_strikes(probes: list[Probe], prior_strikes: Mapping[str, int]) -> dict[str, int]:
    """The strikes of a pass that judged nothing (BACKLOG #3170 item 3).

    An UNKEYED row was judged without the directory, so a pass that judged nothing it asked about
    (:attr:`ReconcilePlan.judged_nothing`) still strikes it, as any other pass does. Only the strike: its outcome is
    not recorded, so the hold's record, and so its carry-over, stays as it was, and an aborted pass
    revokes nothing."""
    return {
        p.user_id: prior_strikes.get(p.user_id, 0) + 1
        for p in probes
        if p.outcome is ProbeOutcome.UNKEYED
    }


def plan_pass(
    probes: Iterable[Probe],
    *,
    prior_strikes: Mapping[str, int],
    current_roles: Mapping[str, frozenset[str]],
    target_roles: Mapping[str, frozenset[str]],
    strike_threshold: int,
    max_absolute: int,
    max_fraction: float,
    prior_outcomes: Mapping[str, ProbeOutcome] | None = None,
    latched: bool = False,
    scopes: Mapping[str, ScopeInput] | None = None,
) -> ReconcilePlan:
    """Turn a pass's probe results into an all-or-nothing plan.

    ``current_roles`` / ``target_roles`` are role-id sets keyed by ``user_id``, resolved by the
    caller from the store (``get_user_role_ids``) and from the probed groups (the role map, read
    through its seal check). They drive the free role re-diff: because ``resolve_principal``
    already returns the group set, a *demotion* in the directory costs no extra bind.

    ``prior_outcomes`` is the caller's record of each live candidate's latest outcome, pruned to the
    current candidate set, and ``latched`` is the hysteresis latch the previous pass left
    (:func:`hold_latches`). This pass's outcomes are merged into that record BEFORE the hold is judged
    (ADR 0195 rule item 4).

    ``scopes`` holds a :class:`ScopeInput` per PRESENT principal, keyed by ``user_id``. A principal
    missing from it gets no scope re-diff (ADR 0198).
    """
    probes = list(probes)
    unavailable = [p for p in probes if p.outcome is ProbeOutcome.UNAVAILABLE]
    referred = [p for p in probes if p.outcome is ProbeOutcome.REFERRED]
    faulted = [p for p in probes if p.outcome is ProbeOutcome.FAULT]
    misconfigured = [p for p in probes if p.outcome is ProbeOutcome.MISCONFIGURED]
    # BACKLOG #8161. Over every probe: an outage-shaped pass of refused binds pages it too.
    refused_bind = any(p.refused_bind for p in probes)
    # BACKLOG #2434. The caller reads a row it may not ask about as UNKEYED, so that outcome is
    # the one mark of "never asked": it says nothing about whether the directory answered.
    asked = sum(1 for p in probes if p.outcome is not ProbeOutcome.UNKEYED)

    alerting = len(referred) + len(misconfigured) + len(faulted)
    if alerting and len(unavailable) + alerting == asked:
        # BACKLOG #2538, #3010, #3100. Nothing the pass asked was answered, as on an outage, so it
        # judges nothing and the hold's state carries over. Checked before the outage, so such a
        # pass is not read as a plain outage, which pages only once a run of them lasts (#3709). A
        # user search base in another
        # domain of the forest refers every probe, a deleted one is refused for every probe, and an
        # entry or a defect that raises does so on every pass. A referral wins, then a
        # configuration refusal: each names the fix, and a fault does not.
        if referred:
            aborted = REFERRAL_ABORT
        elif misconfigured:
            aborted = MISCONFIGURED_ABORT
        else:
            aborted = PROBE_FAULT_ABORT
        return ReconcilePlan(
            strikes=_unkeyed_strikes(probes, prior_strikes),
            probed=len(probes),
            asked=asked,
            unavailable=len(unavailable),
            referred=tuple(p.user_id for p in referred),
            faulted=tuple(p.user_id for p in faulted),
            misconfigured=tuple(p.user_id for p in misconfigured),
            refused_bind=refused_bind,
            aborted=aborted,
            latched=latched,
        )

    if asked and len(unavailable) == asked:
        # Every probe the pass asked failed: the directory, not the accounts, is what changed.
        # Belt-and-braces on top of the per-probe fail-open — this is the shape a DC outage takes,
        # and naming it keeps the operator-facing reason honest rather than reporting a silent
        # zero-revocation pass. The hold is not judged on a pass that learned nothing, so its state
        # carries over.
        return ReconcilePlan(
            strikes=_unkeyed_strikes(probes, prior_strikes),
            probed=len(probes),
            asked=asked,
            unavailable=len(unavailable),
            refused_bind=refused_bind,
            aborted=OUTAGE_ABORT,
            latched=latched,
        )

    # ADR 0195 rule items 4 to 6. An UNAVAILABLE probe leaves the prior entry in place, so a
    # directory blip on one held account does not make another look single. A REFERRED probe does
    # too (BACKLOG #2538): a referral says where to look, not what the account is. So does a FAULT
    # probe (BACKLOG #3100): the engine could not read the answer. So does a MISCONFIGURED probe
    # (BACKLOG #3010): the directory refused the search, not the account. Every other probe
    # is judged below as on any pass. A referring group search base refers only the accounts the
    # user search FOUND enabled, so a disabled or absent account's answer still strikes and revokes.
    outcomes = {p.user_id: p.outcome for p in probes if p.outcome not in _UNJUDGED}
    record = {**(prior_outcomes or {}), **outcomes}
    undetermined = sum(1 for o in record.values() if o is ProbeOutcome.UNDETERMINED)
    readable = sum(1 for p in probes if p.outcome in _READABLE)
    hold = hold_engaged(undetermined=undetermined, readable=readable, latched=latched)

    strikes: dict[str, int] = {}
    revocations: list[SessionRevocation] = []
    held: list[str] = []
    for probe in probes:
        reason = REVOKE_REASONS.get(probe.outcome)
        if reason is None:
            continue
        if hold and probe.outcome is ProbeOutcome.UNDETERMINED:
            # Held: no revocation, and the strike count starts again from 0 (rule item 7), so an
            # account still unreadable once the hold releases needs `strike_threshold` fresh passes.
            strikes[probe.user_id] = 0
            held.append(probe.user_id)
            continue
        count = prior_strikes.get(probe.user_id, 0) + 1
        strikes[probe.user_id] = count
        if count >= strike_threshold:
            revocations.append(SessionRevocation(probe.user_id, probe.username, reason=reason))
    present = [p for p in probes if p.outcome is ProbeOutcome.PRESENT]
    for probe in present:
        strikes[probe.user_id] = 0  # a successful resolve clears the record
        target = target_roles.get(probe.user_id, frozenset())
        # ADR 0198. The SAME decision login applies, so a revocation here is always followed by a
        # login that writes the scope it revoked for, and the next pass finds nothing to revoke.
        scope = (scopes or {}).get(probe.user_id)
        decision = decide_ad_channel_scope(scope) if scope is not None else None
        scope_narrows = decision is not None and decision.narrows
        if target != current_roles.get(probe.user_id, frozenset()):
            # Any role DELTA revokes, matching the on-login `_complete_ad_login` behaviour: a live
            # token carries its roles, so a promotion leaves an under-privileged token just as a
            # demotion leaves an over-privileged one. Counted against the SAME breaker budget as an
            # absence — a mass role change (e.g. an emptied ad_group_role_map) is exactly as
            # suspicious as a mass disable, and must not slip past the brake.
            revocations.append(
                SessionRevocation(
                    probe.user_id,
                    probe.username,
                    reason="roles_changed",
                    role_ids=tuple(sorted(target)),
                    # A scope delta rides along rather than adding a second entry: ONE count per
                    # principal against the breaker, as the owner's 2026-09-26 ruling requires.
                    **_scope_fields(scope, decision),
                )
            )
        elif scope_narrows:
            # The directory would withdraw or narrow this principal's scope. Revoke, and write
            # NOTHING to the scope: the reconciler is not a scope writer, and the next login writes
            # it. Counted against the same breaker as every other revocation. That breaker is the
            # brake on an estate-wide memberOf read loss (every PRESENT probe arriving with no
            # groups), and only a partial one: it aborts a pass only past BOTH its floor and its
            # fraction (ADR 0198, "The hazard the ruling names").
            revocations.append(
                SessionRevocation(
                    probe.user_id,
                    probe.username,
                    reason=SCOPE_CHANGED,
                    **_scope_fields(scope, decision),
                )
            )

    plan = ReconcilePlan(
        revocations=tuple(revocations),
        # BACKLOG #1532. Planned only from a PRESENT probe -- an ABSENT or UNAVAILABLE one carries no
        # directory-reported name, so there is nothing to copy down and no evidence a rename
        # happened. A renamed account is PRESENT under the id-keyed probe; that re-keying is what
        # makes this reachable at all. Dropped again below on a breaker abort, with the revocations:
        # an aborted pass must leave the store byte-identical.
        renames=tuple(
            UsernameRefresh(p.user_id, p.username, p.directory_username)
            for p in present
            if p.directory_username is not None and p.directory_username != p.username
        ),
        strikes=strikes,
        probed=len(probes),
        asked=asked,
        unavailable=len(unavailable),
        referred=tuple(p.user_id for p in referred),
        faulted=tuple(p.user_id for p in faulted),
        misconfigured=tuple(p.user_id for p in misconfigured),
        refused_bind=refused_bind,
        outcomes=outcomes,
        hold=hold,
        latched=hold_latches(undetermined=undetermined, latched=latched),
        held=tuple(held),
        undetermined=undetermined,
        readable=readable,
    )
    # Held and referred probes both stay in the breaker's denominator; ReconcilePlan.judged says why.
    # UNKEYED revocations stay in its numerator, so while such rows hold sessions they push toward
    # a trip on every pass. Exempting them is declined (BACKLOG #3170 item 2): it would change what
    # the mass-revoke breaker counts, a security control, and that is not a follow-up's call.
    if breaker_tripped(
        revoke_count=len(revocations),
        probed=plan.judged,
        max_absolute=max_absolute,
        max_fraction=max_fraction,
    ):
        # Abort: drop every revocation, so the pass performs NO store write at all. The strikes are
        # deliberately kept — they are process-local bookkeeping, not store state, and keeping them
        # makes a standing misconfiguration trip on EVERY subsequent pass. Rolling them back instead
        # would make the breaker oscillate (accrue, trip, reset, accrue...), so the alert and its
        # audit row would flicker on and off while the estate stayed broken. The hold's fields are
        # kept too: a held pass writes its own row even when the breaker also aborts it.
        return replace(plan, revocations=(), renames=(), aborted="mass_revoke_breaker")
    return plan


def breaker_ceiling(*, probed: int, max_absolute: int, max_fraction: float) -> int:
    """The largest revocation count that would still be applied for ``probed`` principals — the
    number an operator-facing alert should quote so the threshold is legible, not a mystery."""
    return max(max_absolute, math.floor(max_fraction * probed))


def prune_ledger[V](
    ledger: dict[str, V], keep: Iterable[str], *, rank: Callable[[V], float]
) -> None:
    """Drop bookkeeping for users no longer holding a live directory session, then hard-cap what
    remains. Keeps the process-local strike, last-probed and outcome state bounded across a long
    uptime with heavy user churn. The cap drops the lowest ``rank`` first: the numeric ledgers pass
    ``float``, and the outcome record passes :func:`outcome_rank`."""
    live = set(keep)
    for user_id in [k for k in ledger if k not in live]:
        del ledger[user_id]
    if len(ledger) > LEDGER_MAX:  # pragma: no cover - pathological estate
        order = sorted(ledger, key=lambda k: rank(ledger[k]))
        for user_id in order[: len(ledger) - LEDGER_MAX]:
            del ledger[user_id]


def outcome_rank(outcome: ProbeOutcome) -> float:
    """Cap order for the outcome record: an UNDETERMINED entry is dropped last, so the cap is never
    what releases a hold."""
    return 1.0 if outcome is ProbeOutcome.UNDETERMINED else 0.0
