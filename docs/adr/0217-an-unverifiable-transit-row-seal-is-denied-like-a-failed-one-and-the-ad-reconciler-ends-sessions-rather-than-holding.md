<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors -->

# 0217 -- An unverifiable Transit row seal is denied like a failed one, and the AD reconciler ends sessions rather than holding

- **Status:** Accepted (2026-11-06 (UTC), by owner ruling; *Owner rulings*, below, quotes it) --
  design only, no code yet. Every answer below marked `CONTROL DECISION: yes` changes what a
  sign-in, a reconcile or a write refuses, pages or audits. *Owner rulings asked*, below, is the
  list the owner was asked at `94b485c2e1`, with the differences *Owner rulings* names.
  **Build status, 2026-11-08:** "no code yet" above is superseded. Slice 1b-i is built on its
  branch (the Transit sealer, its start probe and the SQLite seal seams); slices 1b-ii to 1b-iv
  and 2 to 5 are not. The record of what is built is the code, not this line.
- **Date:** 2026-11-05
- **Related:** vault BACKLOG #4739 (this design), #2592 (its parent: identity and authorization
  row seals), #4350 and #6357 (the `vault_transit` seal gap; see *The duplicate question*), #3411
  (the store-id pin) -- engine PR 2565 (draft, parked by the owner ruling
  of 2026-10-28, comment `6474801844`; branch `b435-2592-transit-seals` at
  `e48a5780750ee137c503cdd32082006e695d0368`, the reference implementation this design reads) --
  [ADR 0138](0138-transit-bulk-crypto-provider-dek-out-of-engine-heap-for-asvs-13-3-3-demand-gated.md) (the Transit cipher)

---

## Owner rulings asked

Each is a `CONTROL DECISION: yes` below. Confidence is in the recommendation.

1. **(a) Unverifiable denies like Forged**, with its own audit action and subject, and any 400
   with a working probe is Unverifiable; lagging, retired and planted are triage detail only.
   Recommend: yes. High. Would change if Transit could tell a planted version from a lagging node
   in its reply.
2. **(b) A map that does not hold** (Unverifiable, Forged, or an empty map whose new seal fails;
   Forged and the sealed empty map change `main`): directory sign-in and the certificate leg refuse
   while a map is Unverifiable; the reconciler writes no role row and ends sessions in two steps
   under the unchanged brake: first `main`'s own plan with each such map read as empty, and where
   that trips, the PRESENT accounts whose groups moved since a new sealed record
   (`users.directory_groups_digest`); a trip of the second step applies nothing, as on `main`. A map
   row that reads Outage takes the second step alone. A failing user row is still probed, but its
   outcome feeds only its own revocation, by its own strike count: it is left out of the brake's
   count, of `probed`, of the ADR 0195 hold's counts and latch, and of the outcome record, and
   ranked last for the probe budget, so a planted failing row can at worst revoke itself. An
   Unverifiable or Forged map pages every pass under its own uncapped subject; a map-row Outage
   pages under the shared Outage subject. Unlike `main`, a Forged-map pass whose step 1 trips and
   whose step 2 does not resets no `_reconcile_unconfirmed` and writes no
   `auth.ad_reconcile_aborted`; the per-map page replaces both. Recommend: yes.
   Medium. Would change if the owner reads the step-1 trip as directory evidence (then step 2 is a
   loosening), or if the digest cannot be kept current.
3. **(c) Two sibling refusal types and a catch census**: `RowSealUnverifiableError` is not a
   `RowSealError`, every catch site audits and the service reporter pages, and a narrowing write to
   an Unverifiable row is refused while the account's sessions are ended. Recommend: yes. Medium.
   Would change if the owner would rather seal a disable over unchecked content than lose it after
   a lag.
4. **A session end never rolls back** (b): when an epoch raise cannot be written the sessions are
   still marked revoked and the raise is owed, refusing the account's sessions until a
   long-running engine process's retry lands; sessions stay refused meanwhile; one bad row never rolls back a global sign-out; "sign out everywhere else" ends the
   caller's own session too while the raise is owed. Recommend: yes. Medium. Would change if the
   owner prefers to accept the epoch gap rather than add the owed-raise table.
5. **(d) A role delete takes effect**: while a holder or the map is Unverifiable, the role is
   retired (its permissions emptied, a sealed `retired` flag set) rather than deleted, the
   Unverifiable rows are left untouched and grant nothing through it, no write may touch the role
   row or add a reference to it while such a row names it, and it is deleted once none does; an acknowledged full map replacement (`replace_unverifiable`) whose pairs are
   never served back; an operator's Reject tombstones an Unverifiable pending approval, as #3638
   does for a failed one. Recommend: yes. Medium. Would change if the owner wants no new column or
   API surface, leaving the planted cases to raw recovery.
6. **(e) Seal-state and outage-refused sign-ins write their own actions and count 0** toward the
   burst signal; a sign-in whose credential already failed counts 1 whatever follows. Recommend:
   yes. Medium. Would change if the owner wants every refused sign-in counted, accepting burst
   alerts during a Vault fault.
7. **Residuals accepted by name:** no cross-store binding until #3411; a rollback of a sealed row
   (a user row with a plant, a map to an earlier state, the empty map included, or a deleted
   owed-raise row) is caught only once rollback detection lands (#2592 step 7); up to 60
   seconds of cached trust after a version retirement; Transit time overrunning the sign-in pad; a
   Forged scope map keeps a manual stored scope at sign-in and on the certificate leg, as on
   `main`, recorded on #2592; no carry-across off a retired Transit key while `rotate-key` stays
   refused under Transit (#1165, item 2's tool); failing rows' revocations judged without the
   brake's count or the hold when most rows fail at once; in a large estate with no digests yet,
   step 2 trips and applies no revocation on every pass while a map does not hold, until an
   untripped verified pass writes the digests. Recommend: accept. Medium. Would change if the owner wants the
   rollback case closed before #2592 step 7.

## Owner rulings

The owner ruled on every entry but the last on 2026-11-06 (UTC), in the Manager's chat, on this
ADR at `94b485c2e15f541a5177f6e2fe213140bcf0fff2`; the verbatim record is engine PR 2565 comment
[6676450688](https://github.com/MEFORORG/MessageFoundry/pull/2565#issuecomment-6676450688). The
selections, verbatim:

- Rulings 1, 3 (core), 4, 5 and 6: **"Approve as recommended (Recommended)"**.
- Ruling 2: **"Run step 2 (Recommended)"**.
- Ruling 3, a narrowing write to an unverifiable user row: **"Refuse, end sessions (Recommended)"**.
- Ruling 7: **"Accept as listed (Recommended)"**.
- A later ruling, on 2026-11-20 (UTC) in the batch 616 Manager's chat, on the store-fault residual
  of a re-auth due a clear, as PR 3100 merged it at `9421dcbf2729` (see the 2026-11-19 amendment
  to the Outage row): **"Accept, file a row (Recommended)"**, recorded on PR 3100 comment
  [7041132815](https://github.com/MEFORORG/MessageFoundry/pull/3100#issuecomment-7041132815).
  CORRECTED 2026-11-29 (vault BACKLOG #8289 items 3, 5 and 7): this entry named no commit and
  read "(see the Outage amendment)", and the sentence above read "ruled on every entry on
  2026-11-06".

**What differs from the ruled text at `94b485c2e1`** (at least these differences `git diff
94b485c2e1` shows in this file, apart from this section, the status line and *Open findings carried
to the build*; CORRECTED 2026-11-29, vault BACKLOG #8289 item 6: this read "every difference"):

1. Ruling 2, its body paragraph on failing rows, the control summary and a slice 3 test: a failing
   user row's outcome is left out of the ADR 0195 hold's `u` and `r`, its latch and
   `_reconcile_outcomes`; a failing UNDETERMINED row is held while the verified rows' hold is on;
   "or a held one" is dropped from the cases where its revocation is not applied. This changes
   what the reconciler holds and revokes. The owner was told: it is the verifier's confirmed
   defect, named in the ruling record as in progress.
2. Ruling 2, the body and the control summary: a sentence that a Forged-map pass whose step 1
   trips and whose step 2 does not resets no `_reconcile_unconfirmed` and writes no
   `auth.ad_reconcile_aborted`. That changes what is audited against `main`, but it adds no
   behaviour: the ruled body already said a step-1 trip is not recorded as a breaker trip, with a
   slice 3 test for it. The owner was not told that it was added to the list.
3. Ruling 4 and the retry paragraph: the "30-second retry" becomes a long-running engine
   process's retry, and the claim that every caller, the CLI included, is covered is replaced by a
   short-lived CLI process's raise landing on a later engine process's retry. This corrects a false
   claim and changes no control. The owner was not told.
4. Ruling 7 and one body sentence: "or the hold" is added to the failing-rows residual, which
   follows from difference 1, and the step-2 window in a large estate with no digests is added to
   the list and named a residual in the body; the ruled body
   already named that window, and the ruling question put to the owner named it. The owner was
   told of both.
5. The retry paragraph: a sentence that `main`'s `revoke_all_sessions` already raises the global
   epoch first (#5091). It states `main` and changes nothing. The owner was not told.
6. *The strict parse*: a sentence that a Transit MAC whose body does not re-encode to the same
   text is Forged. It narrows what is well-formed, so a planted pad-bit variant of a genuine seal
   is Forged with no Transit call. The owner ruled it on 2026-11-07 (below).

Confirmed 2026-11-06 (UTC): the owner was asked about the five differences above, and about the
carried findings below, and selected 'Confirm current text (Recommended)'. Record:
https://github.com/MEFORORG/MessageFoundry/pull/2565#issuecomment-6682609779. Anchors: branch
anchor/adr0217-owner-ruled-20261106 (94b485c2e1) and branch anchor/adr0217-owner-confirmed-20261106
(ae898dc817).

Difference 6 was added to the list after that confirmation. The five it confirmed are differences
1 to 5; difference 6 rests on the owner's ruling of 2026-11-07, recorded next. Read "the five
differences above" in the confirmation as differences 1 to 5 only. The 2026-11-07 rulings are
anchored at branch `anchor/adr0217-build-rulings-20261107` (116049cb02), the commit that recorded
them here.

**Build rulings, 2026-11-07.** The owner answered three questions the slice 1 build raised, in the
Manager's chat (`AskUserQuestion`), and the Manager relayed them to the build. No PR comment or
anchor records them yet; this paragraph is the record in this file. (Note added 2026-11-09: that
sentence was true when written. Since then the anchor branch named above,
`anchor/adr0217-build-rulings-20261107` at 116049cb02, records them.)

- **The strict parse:** "add the sentence" -- difference 6 above.
- **The start probe:** it also makes a fixed-input `transit/verify`, so a token without the verify
  grant on the audit key is refused at start, not at the first request.
- **A session sealed under a retired key:** the store's write check reports it as its own type,
  `RowSealKeyRetiredError`, not `RowSealError`, found in the one check with no further Transit
  call. Asked where the quiet end happens, the owner selected **"Quiet end at callers"**: the
  store raises the type, and the four `AuthService` session sites (`_sealed_stamp`,
  `rotate_session`, `revoke_other_sessions`, `revoke_every_session`) and the store's
  `_keep_or_end_session` end the session quietly with `key_changed=True`, built with the catch
  census on all three backends together. Until then the SQLite session writer turns the type back
  into `RowSealError`, as `main` raises. In that list, `rotate_session` names the rotation site in
  `AuthService`, `_rotate_session_hash`, which calls the store's `rotate_session`. A session
  under a retired key rarely reaches that call: `_rotate_session_hash` loads the session first,
  and the loader already ends such a session quietly. The store's type reaches the rotation only
  when the row changes between the load and the re-key. The 1b-iv catch census decides whether
  that site needs a handler of its own.

**Build rulings, 2026-11-08.** The owner answered two more questions from slice 1b-i, again in the
Manager's chat (`AskUserQuestion`), relayed to the build.

- **Amendment to the Outage answer, at a session rotation: "Revoke both".** A Transit Outage at a
  rotation, in the session load or the store's re-key, revokes the session under its old hash and
  its new one, as BACKLOG #3023 does for a store refusal. This is an exception to the Outage row's
  "end nothing" in *The four answers, defined once*; that row's text is unchanged.
- **The session loader's retired-key lookup: "Revoke, then report".** When the lookup that tells a
  retired-key session apart raises under Transit, the row is ended first and then reported as an
  integrity failure (`key_changed=False`), never left live.

Two notes on the 2026-11-08 rulings as built, added 2026-11-09. "Revoke both" names two hashes,
but at the session load no new hash exists yet, so there only the old hash is revoked; at the
re-key both are. On the elevation path the first load is the lapse check in `_elevated_hash`, and
the Outage is caught there. Every revoke under either ruling is best effort: a revoke the store
refuses is logged and leaves the row live until it lapses, so "never left live" holds only when
the revoke lands. A rotation refused by an Outage is audited as `auth.session_rotation_failed`
with reason `transit_unavailable`, not `store_error`.

A correction to that note, added 2026-11-09: "the first load is the lapse check" means the first
load after the ceremony's stamp. The route's own session check, and the stamp write's check, run
through Transit before `_elevated_hash` does; an Outage there refuses the request and writes no
stamp, so nothing is left elevated (corrected 2026-11-19: not at the stamp write's check, where the
stamp-to-rotation window below, armed before the write, revokes the session). The lapse check also
reads the account record, and an Outage on that check revokes the session too, though the session's
own seal held.

A second correction, added 2026-11-09, which RETRACTS the two notes above where they disagree:
the lapse check is NOT always the first Transit call after a stamp lands, and an Outage before it
is NOT always harmless. A review that day found Transit calls between a committed stamp and
`_elevated_hash` in at least `verify_mfa` (its second stamp and `record_login_success`), the
passkey assertion (`record_login_success`), and `reauth` and the federated re-auth callback (the
factor-binding check). An Outage at any of them escapes as a 500 and leaves the stamped old hash
live and unrotated. "Revoke both" as built covers the lapse check and the rotation only; whether
it should cover the whole window from the first stamp to the rotation is an open question for the
owner. Separately, the sentence above that says "the SQLite session writer turns the type back
into `RowSealError`" is out of date: since slice 1b-ii every backend's session writer does, through
`session_writer_seal_check`.

**The stamp-to-rotation window, decided 2026-11-09 (decisions d20261109T165402853-83b348 and
d20261109T165406730-2505f2).** The open question above is answered by the Manager under the Owner's
standing instruction of 2026-10-22, widening "Revoke both" (Q1) to the whole window from the stamp
to the rotation. The adversarial review split only on whose call it was, and the guard is strictly
safer. This supersedes the Outage row's "end nothing" in *The four answers, defined once* for this
window only; that row's text is unchanged. It is the **Owner's open reversal point**: the Owner may
reverse it, and until then it stands. One guard, `AuthService._stamp_to_rotation`, is armed at the
first `_sealed_stamp` entry, before its write, and closed once `_elevated_hash`'s lapse check passes
(corrected 2026-11-19: this read "armed when a `_sealed_stamp` lands", see Q4 below, and "closed
when `_elevated_hash` begins"). A `_rotation_store_errors()` refusal at the lapse check is answered
`session_lost` by `_elevated_hash`. An Unverifiable answer there is revoked and recorded by
`_elevated_hash`, then propagated. Any exception there that `_elevated_hash`'s handlers do not take
still reaches the window. On a refusal `_rotation_store_errors()` names, raised between the stamp
and the lapse check, it revokes the stamped old hash, best effort, writes
`auth.session_rotation_failed` with Q1's `reason` and `revokes_landed`, and the ceremony answers
`session_lost`. It covers at least the second stamp and `record_login_success` in `verify_mfa`, the
passkey assertion, the factor-binding check in `reauth` and in the federated re-auth callback, and
the audit row written after the stamp. The `_load_user` arm before the federated callback's stamp is
unchanged. A refusal before any stamp lands still refuses the request with nothing elevated
(corrected 2026-11-19: a refusal at the first stamp's own write also revokes the session, best
effort, under Q4 below; if that write committed before it raised and the revoke is refused, the
stamp stands on a live session). **Limit:** on a `vault_transit` store a Transit Outage at that
audit row raises `CipherError` from the audit-chain MAC, which `_rotation_store_errors()` does not
take, so there the guard fires only on a store refusal of the audit write.

**The window takes any exception, decided 2026-11-09 (decision d20261109T200352805-599b24, item
1).** This closes the Limit above. Once the guard is armed, any exception before the rotation
revokes the stamped hash, run to completion through a cancel as `_write_through_cancellation`
runs a refused sign-in's rows. Two kinds are answered: a refusal `_rotation_store_errors()` names,
and the `CipherError` of the window's own success audit row (`auth.mfa_verified`,
`auth.webauthn_verified`), recorded with reason `audit_refused`. For those the ceremony answers
`session_lost` and the exception is suppressed. Every other exception is re-raised after the
revoke, at least Forged, Unverifiable, any other `CipherError`, a cancel and a code defect.

*Correction, 2026-11-28 (BACKLOG #5782).* `verify_mfa`'s `record_login_success` and its
`auth.mfa_verified` row are no longer in the window: both now follow the rotation, so the window's
coverage of them, stated above, no longer holds for that ceremony. A refusal of either after the
rotation is answered the same way on the ROTATED hash, which is revoked, best effort, the revoke
tried once more if refused, unless a cancel lands during a refused first attempt, and the
`auth.session_rotation_failed` row carries `after_rotation`. The passkey assertion's sites are
unchanged.

**A lost step-up's `auth.reauth` row (decision d20261109T200352805-599b24, item 3).** In `reauth`
and the federated re-auth callback, the ceremony writes its `auth.reauth` row softly, through
`audit_write_errors()`, only when the window answered `session_lost`. The outage that ended the
session would otherwise refuse that row's audit MAC and turn the answer into a 500. Every other
`auth.reauth` row is written as before. When the factor-binding check never ran, the row's
`grant_refused` is null.

**A step-up lost at the rotation writes its row softly too, decided 2026-11-10 (decision
d20261110T004916856-814db8, Q1).** The window closes before the re-key, so a Transit Outage at the
lapse check or the re-key is answered `session_lost` by `_elevated_hash`, not by the window, and
item 3's soft write did not cover it. `_StampWindow.rotation_lost` is set when that lapse check or
re-key answers `session_lost`, and `reauth` and the federated re-auth callback write their
`auth.reauth` row softly on `lost` or `rotation_lost`. The flag is the rotation's own and is not
`Elevation.session_lost`: a failed re-proof that spends the session's budget sets that too, and
its row stays hard. `auth.login_after_failures` stays hard (decision d20261110T004922661-14430e).

**An Unverifiable answer at the rotation revokes the stamped hash, decided 2026-11-10 (decision
d20261110T004916856-814db8, Q3).** It arrives after the window has closed, so the window does not
revoke for it. `_rotate_session_hash` now does: `TransitSealUnverifiableError` at the load, or
`RowSealUnverifiableError` at the re-key's write check, revokes the old hash, best effort and
shielded from a cancel as the window's revoke is, then propagates. The re-key wrote nothing, so
there is no new hash to revoke.

**The window is armed before the first stamp's write, decided 2026-11-10 (decision
d20261110T004920629-fb8ff6, Q4).** This replaces "armed when a `_sealed_stamp` lands" above. A
stamp write whose commit landed and that then raised, a connection dropped before the commit's
acknowledgement for example, is ambiguous, so `_sealed_stamp` now arms the window before the
write runs, and any exception the write raises reaches the armed window. It may revoke a session
whose stamp never landed; the decision accepts that cost, which is availability only. A Forged or
retired-key refusal of the stamp is still handled inside `_sealed_stamp` and ends the session
there.

## Context

Engine `main` seals identity and authorization rows (sessions, users with their role grants, custom
roles, the two AD directory maps, approvals) with an HMAC keyed from the store key's in-process
authorization root (`messagefoundry/store/row_seal.py`). Under `[store].cipher_provider =
"vault_transit"` there is no in-process root: `TransitCipher.authz_root()` returns `None`, so
`RowSealer.for_cipher` returns no sealer and such a store writes and checks no row seals. That is
#2592's Transit limb. Per CLAUDE.md section 0 there are zero deployments, so this is a defect in
the shipped code that a first deployment choosing `vault_transit` would carry, not a live exposure.

PR 2565 closes the gap with a `TransitRowSealer`: the seal is Transit's own `hmac` under the audit
key, checked with Transit's `verify`, so no seal key enters the heap. That adds a fourth answer to
a seal check. A local sealer answers *holds* or *fails*. A Transit sealer can also be unable to
answer, and the reply does not say why. Seven review rounds on that PR moved the line between the
answers several times, and the last review (comment `6473855599`) found it still weakening
controls. The owner parked the PR and asked for the classification and the AD map behaviour to be
settled on paper first. This ADR does that, and dispositions every carried finding (#4739 items
3 to 19).

**The fact everything below rests on.** Anyone who can write a row in the store can make its seal
*unverifiable* at will: a well-formed `mfseal:v1:<key id>:vault:v<N>:<44 base64 characters>`
naming a version `N` Transit will not check (above the latest, or below
`min_decryption_version`) makes Transit's `verify` answer HTTP 400 while the key still answers.
Transit's reply for that planted seal is the same reply it gives a genuine seal checked against a
node that lags a rotation, and a genuine seal under a version an operator retired. So an
unverifiable answer is reachable by exactly the actor the seals defend against, and **no answer
below may let an unverifiable seal grant or keep any authority that the last verified state did not
give, or freeze a revocation a failed seal would not**. That is the test each answer is held to.

## Decision

### The four answers, defined once

| Answer | What Transit (or the parse) returned | Sealer raises / returns | Decision | Audit action | Alert subject (`integrity_drift`) |
|---|---|---|---|---|---|
| **Holds** | `verify` HTTP 200, `valid: true` | `True`, cached (see *The success cache*) | allow | none | none |
| **Forged** | `verify` HTTP 200, `valid: false`; or the stored seal fails the strict well-formed parse (below), with no Transit call | `False` | deny the row (a session is ended, a user, role or map grants nothing, a write is refused) | `integrity.authority_seal_failed` | `AUTHORITY_SEAL_SUBJECT`, as today; a directory map pages under its own subject, (b) |
| **Unverifiable** | `verify` HTTP 400, and the fixed-input key probe (`hmac` over a constant) then answers with a well-formed MAC, whatever version it names | `TransitSealUnverifiableError` | deny the row, with three limits: it never tombstones or raw-deletes a user, role, map or approval where Forged would (ending a session is allowed, since signing in replaces it); the AD maps follow (b) and (d); a write that keeps the row's stored values is refused, while an operator's explicit delete of the row, full replacement of it (a map's only with `replace_unverifiable`, (d)), or Reject of a pending approval (below), which keep none of its values, is allowed and audited | `integrity.authority_seal_unverifiable` | `authority-seal-transit-unverifiable:<kind>:<ref>:<digest suffix>` (*A ref is for reading*), capped; the two Unverifiable AD map subjects, fixed names with no ref or suffix, are exempt from the cap |
| **Outage** (amended 2026-11-19, see below) | any other `verify` failure (network, timeout, 5xx, 403, malformed reply), or a 400 the probe cannot clear; except that a 400 or 403 on a seal naming a retired key, while the active key's probe works, is Unverifiable (*The key id, and a retired key*) | `TransitSealUnavailableError` | refuse the request or roll back the write; end nothing, except that (c) ends an account's sessions after a refused narrowing write; record no seal failure | none for the row; the refused request itself is audited where the audit append still works (many outages, such as a 403 on `verify` alone or a timeout, leave it working), a refused sign-in as `auth.login_refused_unavailable`, (e); a throttled ERROR log line is the record only when the append fails too | `authority-seal-transit` |

A correction, added 2026-11-11: the Outage row's "the refused request itself is audited where the
audit append still works" does not hold for a request the approval gate refuses on an Outage, which
writes no row; that path and two others are named in *Open audit gaps, a correction added
2026-11-11*, in (c).

A correction, added 2026-11-11: the Unverifiable row's audit action and page do not hold on at
least gaps (1), (2), (5) and (6) of *Open audit gaps, a correction added 2026-11-11*, and its
extension, in (c).

**An amendment to the Outage row, added 2026-11-19 (BACKLOG #5900, PR 3100).** BACKLOG #5900 moves
the password re-auth's (`reauth`) lockout clear after the session rotation. A re-auth that holds a
rotated token raises in at least two cases: (a) the write of its hard `auth.reauth` row raises or is
cancelled, whether or not a clear was due; (b) the clear itself raises, at least on a Vault Transit
Outage refusing the audit-chain MAC of the rows the clear appends (`CipherError`). In both it drops
any purpose grant minted for the rotated token, never hands that token back, and asks the store to
revoke the rotated session through a shielded, best-effort revoke that ends nothing else. The
federated step-up, `complete_oidc_step_up`, also raises and withholds its token when its hard row
raises or is cancelled. Before BACKLOG #8289 item 66 it neither dropped its grant nor revoked its
rotated session; since that item it drops the grant in every case, and asks for the revoke only
when the raise does not read as an Outage and is not a cancel (the BACKLOG #8289 item 66 paragraph
below).

The user is signed out because the rotation already retired the caller's old token, not because
of the revoke. If the revoke fails, the rotated session stays live, but no caller holds its token.
In case (a), log lines record what the revoke call reported. In case (b), the soft `interrupted`
`auth.reauth` row carries `session_ended` when that write succeeds. When that row is refused too,
a refused revoke is logged, and a revoke that landed is recorded by no audit row or log line. A
revoke whose call raised after it committed can be reported as not ended.

During a Vault Transit Outage, case (a) or (b) signs out a re-auth due a clear, and the
stamp-to-rotation window above can too, by revoking the stamped hash. An Outage at the account
record's seal that leaves the audit append working writes the row, hands back the rotated token and
ends nothing. Accepting the sign-out in case (a) or (b) was decided by the Lander under the owner's
delegation of 2026-11-19, record d20261119T234650256-3bf83e, because it fails closed, and record
d20261120T032444709-be504f extends that outcome to the stamp-to-rotation window, for a re-auth due a
clear during an Outage. The question asked, quoted from the Lander's owner table: "During a Vault
Transit outage, a re-auth whose lockout counters are due to be cleared now signs the user out; main
keeps their session live. [...] ADR 0217's Outage row, which you accepted, says 'end nothing'." The
owner answered "/driver". The owner can reverse the decision for a re-auth due a clear by ruling
that the Outage row's "end nothing" governs. In case (a) or (b), dropping the revoke alone keeps no
session, since the sign-out comes from the rotation, and keeping the session in case (b) would need
a design that clears the lockout before the stamp, as main did; the window's revoke rests at least
on decisions d20261109T165402853-83b348 and d20261109T165406730-2505f2, the Owner's open reversal
point above, and on Q4, d20261110T004920629-fb8ff6. Outside an Outage, a store fault that refuses
writes reaches the window at the stamp write of a re-auth due a clear, and the window asks the store
to revoke the session, best effort, though the route answers at least 401 or 500. Under a fault
where that first write commits and then raises, and every later write, the revoke included, is
refused, PR 3100 can leave the original token live, stamped and unrotated, where the code before
PR 3100 left it unstamped because its first write was the clear; that code could reach the same
state for a fault that begins one write later (d20261120T042802906-777260), and here the lockout
counters stay uncleared.
The owner accepted this residual (see *Owner rulings*). Vault
BACKLOG #8289 is the follow-up row: change the re-auth writes so that a fault where the stamp
commits and then raises, and every later write, the revoke included, is refused, leaves no worse a
state than main. The ruling's record, not the owner's answer, names re-ordering the writes or
adding a revoke that does not depend on later writes. CORRECTED 2026-11-29 (vault BACKLOG #8289
items 1, 2, 4 and 8): this read "The owner accepted this residual on 2026-11-20, in the batch 616
Manager's chat (recorded on PR 3100, comment 7041132815). A follow-up row, to be filed by the Lander
under ledger ruling R2, is to change the re-auth writes so that a fault where the stamp commits and
then raises leaves no worse a state than main; the ruling names re-ordering the writes or adding a
revoke that does not depend on later writes." That row's step 1, the re-order, is not built: the
re-auth still stamps the old hash before it rotates, so this residual still holds, exactly as the
owner accepted it. The Lander's
earlier acceptance d20261120T032446206-33a44d was withdrawn before that ruling
(d20261120T045030279-68e180). The 2026-11-19 /driver question quoted above covered only a re-auth
due a clear during an Outage. On a re-auth with no clear due, the revoke in case (a) during an
Outage is PR 3100's own behaviour and an exception to the Outage row's "end nothing" for that path
only, accepted by the Lander as strictly safer under the owner's standing instruction of 2026-10-22,
record d20261120T015953943-d015e0 (independent review d20261120T035330577-6e0dc7). The row's text,
apart from its label's pointer to this amendment, is unchanged.

Before PR 3100, the clear ran before the rotation, so an Outage at the clear kept the original
session. A hard `auth.reauth` row refused after the rotation left the rotated session live, with
any purpose grant.

**BACKLOG #8289 item 66, the federated step-up's hard row (added 2026-11-30).** When the hard
`auth.reauth` row of `complete_oidc_step_up` raises or is cancelled after the rotation, the step-up
raises and never hands back the rotated token, so the user must sign in again. In every case it
drops any purpose grant minted for that token: the drop ends no session, and the grant belongs to a
token nobody holds. What happens to the rotated session depends on the raise:

- A Vault Transit Outage keeps the result from before this item: the rotated session is left live
  with no holder, and a WARNING says so. The raise reads as an Outage when it, or an exception
  `exception_chain` reaches from it, is a `CipherError` or a `TransitSealUnavailableError`. That
  walk follows at least `__cause__`, `__context__` and an exception group's members, visits each
  exception once and is bounded, so it cannot loop. Every `CipherError` counts, its subclasses
  included, so a wrong guess keeps that result, and so does a walk that passes its bound or raises,
  which is logged. The chain is walked because PostgreSQL and SQL Server append the row inside a
  transaction, where a rollback or release that fails after the `CipherError` replaces it.
- A cancel takes the same arm, because it can land while the row's MAC call waits on an Outage.
  So a cancel with Vault healthy, such as one from a shutdown or a dropped client, also leaves the
  rotated session live, where the password re-auth ends it.
- Any other raise asks the store to end the rotated session, through the shielded, best-effort
  revoke of cases (a) and (b), whether or not the row committed, which is not checked. A WARNING
  says whether that revoke landed.

Ending the rotated session outside an Outage is not an exception to the Outage row's "end nothing",
which governs only the Outage answer; the password re-auth already ends its rotated session when
its hard row raises or is cancelled, case (a). That reading, and keeping item 66 on these terms, is
a Manager's class B decision after an adversarial review, not the owner's, and it rests on no
earlier decision. Item 66 does not change the password re-auth.

**The seal input is a fixed-length digest.** The sealer sends Transit not the row's encoding but its
SHA-256: `seal = Transit hmac(SHA-256(label || store id || seal_bytes(kind, fields)))`, each part
length-prefixed as today. So every `hmac` and `verify` call carries 32 bytes whatever the row
holds, a database writer cannot inflate a row into a request Vault refuses as too large (HTTP 413)
or too slow (a timeout), and no new refusal of large map saves is needed. The HMAC of a
collision-resistant hash is as strong as the HMAC of the message. The same digest is the success
cache's key part for the input, so nothing is hashed twice. Rejected: a size bound tied to Vault's
request limit, since `max_request_size` is configured per deployment and the engine cannot read
it; one set from Vault's default would still let a writer draw a 413 from a Vault configured
lower. The digest also keeps every token hash and row value out of anything Transit receives, and
so out of any Transit error text a chained exception carries (item 12).

**The strict parse.** A stored seal is well-formed only when it is `mfseal:v1:<key id>:` then
`vault:v<N>:` with `N` of 1 to 10 digits and no leading zero, then base64 that decodes **strictly**
(`validate=True`) to exactly the SHA-256 digest length. Anything else is Forged with no Transit
call, so no malformed body reaches Transit to draw a 400. A Transit MAC whose body does not
re-encode to the same text is Forged (owner ruling 2026-11-07).

**The key id, and a retired key.** `<key id>` is `row_seal_key_id` of the SHA-256 of the Transit
mount and the audit key's name, which is not secret. A seal naming another key id is checked as the
local sealer checks one (`row_seal.py`): the sealer is also given the store's retired Transit key
names (a new `retired_transit_audit_keys` setting, the counterpart of `retired_authz_roots`), and a
seal naming one of them is verified under that key. A 400 or a 403 from that `verify` (Transit
capabilities are granted per key, so a token may hold none on a retired key) is classified by the
probe of the **active** key, as the 400 rule is: Unverifiable while that probe works, so a writer
who names a retired key gets a deny and an integrity record rather than a 503, and an Outage when
it fails. Any other failure (network, timeout, 5xx) stays an Outage. A user row so sealed is
accepted, as `verify_held` accepts one; a session so sealed is never accepted and is ended
quietly, as `sealed_by_retired_key` lets it be. A seal naming a key id the sealer does not hold is
Forged. **Residual: nothing carries a row off a retired Transit key.** `rotate-key` is refused under
`vault_transit` on `main` (`reencrypt_to_active` raises for a non-AES cipher, BACKLOG #1165, before
any re-seal runs), and this ADR does not lift that, so a row stays on the retired key until it is
next written, and the old name must stay listed until then; the verify-then-reseal tool (item 2)
is where a carry-across belongs. The docs slice says to keep `transit/verify` on every listed
retired key, since without it every row under that key reads Unverifiable for as long as it is
listed, and that changing the key without listing the old name denies every row.

**The success cache.** A Holds answer is cached for 60 seconds (within every
`session_idle_timeout_minutes` setting), keyed by a digest of the **seal input's SHA-256 (above), the key id the seal names and the
stored Transit string**, never by a row id or the seal alone, so a change
to any sealed field misses the cache. The cache is emptied whenever a refused check's probe names
a different latest version than the last one did, and a check that began before that emptying
keeps its answer for its own caller only. Every request still reads the row afresh, so a blanked
seal or a bumped epoch takes effect at once.

**The refusal cache.** A Forged or Unverifiable answer is cached the same way for 60 seconds, under
the same key, and it is emptied with the success cache, which is what ties an Unverifiable answer to
the probe's version. A Forged answer is a property of its key, so caching it changes no decision; an
Unverifiable one can outlive the lag that caused it by up to 60 seconds, which only extends a
denial. An Outage is never cached. The cache bounds what planted rows cost Vault: each pays its
Transit calls once per window, not on every scan (item 3.5), and an Unverifiable hit skips the
probe (item 3.r6). The sign-in path checks a user row past both caches, (e) says why; a hit never
skips the audit row or the throttled page a refusal writes.

**The probe rule differs from the audit chain's.** The audit chain reads a 400 as a version
refusal when the probe answers a well-formed MAC naming a version other than the pinned one
(`crypto_transit._refuses_only_version` on `main`). Corrected 2026-11-24, vault BACKLOG #6707 item
73: a probe answer that is no well-formed MAC, at least an empty one or one naming no version,
passed as such a refusal until then; it now gives the unconfirmed label, which is no evidence of
a refused version but is still a break at that row. That 400 need not be Transit's own: a proxy can author it
(corrected 2026-11-11, vault BACKLOG #6707). A row seal reads **any**
400 with a working probe as Unverifiable, whatever version the probe names. A planted seal
naming the latest version, checked on a lagging node while the probe reaches a caught-up one, would otherwise read as an Outage: a 503 that ends nothing and writes no
integrity record, the loosening (a) rejects. Item 3.6's shared helper returns the probe's answer and
each caller applies its own rule. Since 2026-11-24 the audit chain reads a probe answer that is
no well-formed MAC as a break at the row under the unconfirmed label, and a well-formed one
naming another version as a break under a label the reply's wording picks (vault BACKLOG #6707
item 73). The cost is that a genuine row checked on a lagging node is denied and recorded as Unverifiable, which (a)
already accepts. With the strict parse and the fixed-length input, no other 400 is known; the
build lists any it finds.

Every throttle on a report, the audit throttle and the per-row page throttle alike, is keyed by
the cause **and** the subject, so a report of one cause never suppresses a report of the other on
the same row.

The API answers an Outage with HTTP 503 and `Retry-After`, an Unverifiable write refusal with HTTP
409 and fixed recovery text, and the CLI each with one error line and a non-zero exit. The
`<ref>` of a session is the first 12 hex characters of its token hash (`main`'s
`_SESSION_REF_LEN` in `auth/service.py`, which the build moves where the store can import it),
never the whole hash, everywhere: log line, audit detail, alert subject, exception arguments, `str()`,
`repr()` and any chained cause a traceback logs. The `<ref>` of any other row is its stored id,
which a database writer chooses, so it is scrubbed of control characters and bounded with
`main`'s one rule for shortening an alert subject (`shorten_with_checksum`) before it reaches a
subject, a reason or an exception. No other field of a row ever does.

A correction, added 2026-11-11: "bounded with `main`'s one rule for shortening an alert subject
(`shorten_with_checksum`) before it reaches a subject, a reason or an exception" does not hold for
the reasons of at least two reporters this build adds, `AuthService._user_seal_unverifiable` in
`auth/service.py` and `ApprovalGate._approval_seal_unverifiable` in `api/approvals.py`. Each embeds
the stored id through `scrub_log_argument`, which escapes control characters and bounds nothing,
so its reason, and the WARNING line that logs that reason, carries the id at whatever length a
database writer stored it. Their Unverifiable page subjects are bounded: `SealPager.unverifiable`
builds each through `unverifiable_subject`, and so through `seal_row_ref`. The approval reporter
reaches at least one subject that is not: it hands the same unbounded id to `_record_audit_soft`,
so a failed audit write pages `audit_write_failed` under `approval:<id>` and logs the id in its
ERROR line. The next paragraph's "every throttle and the unverifiable-row cap are keyed by the
SHA-256 of the kind and the **whole** stored id" does not hold for their throttles either: each
`SealFailureThrottle` keeps its keys as given, and the user reporter's key is
`unverifiable:user:<stored id>`, the approval reporter's the stored id itself. The Forged reports
this build's reads reach have the unbounded reason too, at least `_user_seal_failed`, whose reason
carries the stored id unscrubbed, and `ApprovalGate._approval_seal_failed`. All of these are named
here for filing on vault BACKLOG #8202. The claim holds for at least the revoke report:
`RevokeSealOutcome._entry` in `store/store.py` names a row in its reason by `seal_row_ref`.

**A ref is for reading, never a key.** A 12-character prefix and a shortened id both collide, and a
database writer who can read a genuine row can plant one that shares its ref. So every throttle and
the unverifiable-row cap are keyed by the SHA-256 of the kind and the **whole** stored id, held in
memory only; the whole digest is never written to a subject, a log line, an exception or an audit
row. Every alert subject, a session's included, is `<prefix>:<kind>:<readable ref>:<the first 16
hex characters of that digest>`, so a planted row that copies a genuine ref still pages under a
subject of its own. The digest is of the
stored id, never of a token, so it gives nothing toward a session (item 12's test covers it).

### (a) A `verify` HTTP 400 while the fixed-input probe works

**Answer.** It is **Unverifiable**, a deny class equal in effect to Forged, as round 5 (comment
`6466545392`) made it, and the lagging-node special case stays removed. Lagging, retired and
planted are not separate decisions, because Transit's reply cannot tell them apart and a database
writer can produce any of them. They are told apart only as *triage detail*: the audit row and the
page carry `stored_version` (the integer the stored seal names) and `probe_version` (the integer
the probe's MAC names, the latest version on the node that answered the probe). Both are integers
of at most ten digits parsed from Transit-shaped strings, so they carry no row data. No decision
reads them. The recovery text tells the operator, in this order: the seal may be planted; check
that Vault is healthy and that every node holds the audit key's latest version, then retry; a row
that still does not verify is untrusted and is re-created from an authoritative source (an
account re-provisioned, a role or map entered again from its change record), never from its
stored values. **The recovery never lowers `min_decryption_version`.** Lowering it would re-trust
every retired version for every row, and, since the audit key defaults to the data key, for the
audit chain and for decryption too; a save during that window would re-seal a rolled-back copy the
retirement was meant to invalidate. Rows under a version about to be retired are re-sealed by the
verify-then-reseal tool (item 2) **before** the minimum is raised.

Outage is told apart from Unverifiable by the probe alone, under the probe rule above. One probe
call per refused check stays (see item 3).

- **Control kept:** an unverifiable row never grants, never keeps a session, and is always
  audited and paged as an integrity event. A planted unheld version is never downgraded to a
  retryable 503 that ends nothing and records nothing.
- **A correction, added 2026-11-11:** "always audited and paged" does not hold on at least three
  open paths, each failing closed; *Open audit gaps, a correction added 2026-11-11*, in (c), names
  them.
- **A correction, added 2026-11-11:** "A planted unheld version is never downgraded to a retryable
  503 that ends nothing and records nothing" does not hold on at least the approve claim and
  `_decide_or_503`, gaps (2) and (6) of *Open audit gaps, a correction added 2026-11-11*, and its
  extension, in (c).
- **A correction, added 2026-11-11:** "the audit row and the page carry `stored_version` [...] and
  `probe_version`" and "The recovery text tells the operator, in this order" do not hold for the
  pages of at least two reporters this build adds. `AuthService._user_seal_unverifiable` in
  `auth/service.py`, which every read through `_checked_by_id` reaches (at least the admin user
  reads and every `_load_users` scan, start-up's passkey rehash and the directory reconcile pass
  among them), and `ApprovalGate._approval_seal_unverifiable` in `api/approvals.py` each write
  both integers into their `integrity.authority_seal_unverifiable` audit detail, but their page
  reason, which is also their WARNING line, carries neither. Neither reason states the recovery
  order. The user reporter's gives only its middle step, to check that Vault is healthy and that
  every node holds the audit key's latest version and then retry. It does not say the seal may be
  planted, or that a row that still does not verify is re-created from an authoritative source.
  The approval reporter's gives none of the order. (c) item 4's "gives the recovery text from (a)"
  does not hold for these two pages either. The revoke report's Unverifiable page, built by
  `RevokeSealOutcome._entry` in `store/store.py`, carries neither integer and no recovery order
  either. All three are named here for filing on vault BACKLOG #8202. The claim holds for at least
  `AuthService._report_unverifiable_reconcile_map`, whose page and WARNING carry both integers and
  the recovery order.
- **Failure accepted:** a genuine seal checked against a node that lags a key rotation is denied
  for the length of the lag: a session so checked is ended, and its user signs in again (on a node
  that has caught up); a write so refused is retried by its caller; an approval is denied, never
  tombstoned. How long a lag lasts depends on the deployment's Vault topology (replication and
  performance nodes can lag further than a single cluster) and is not measured here.
- **Residual: no store binding until #3411.** The seal input carries the store id, but every store
  passes `NO_STORE_ID` until the store-id pin (vault #3411, the owning row) lands, and the Transit
  key is named by configuration. So two stores sealing under the same Transit key (the audit key,
  which defaults to the data key) accept each other's sealed rows: a writer to one store could copy
  in an Administrator row sealed by another. The local sealer has the same property for two stores
  sharing one store key, since it too derives under `NO_STORE_ID`. Until #3411, the docs slice
  tells an operator to give each store its own Transit key or `MEFOR_STORE_TRANSIT_AUDIT_KEY`.
- **Residual: a retirement is trusted from the cache for up to 60 seconds.** The success cache is
  emptied only when a probe sees the latest version move, and raising `min_decryption_version`
  does not move it, so a row under the version just retired keeps answering Holds from the cache
  until its entry expires. Raising the minimum with rows still under the retired versions denies
  every one of them (Administrators included) with re-creation as the only recovery, as the
  Negative consequences say; the verify-then-reseal tool (item 2) is where a census of rows by
  sealed version belongs.
- **Rejected: a lagging-node case that answers Outage when `stored_version` exceeds
  `probe_version`.** A database writer plants `vault:v9999999999:...` and turns a deny-and-audit
  into a 503 that ends no session and writes no integrity row; the next request reads the row
  again and keeps getting 503 while the attacker's session is never ended. That is a loosening,
  and it is what round 5 removed.
- **Rejected: a key-metadata read (`transit/keys/<key>`) to classify by version range.** The
  metadata read and the `verify` can reach different nodes, so the range describes no node that
  refused, and the result would still not decide anything. The probe's own version is enough for
  triage.
- **Rejected: an in-call retry after a short delay.** It catches some lags, but costs every
  planted-seal request a sleep plus two more Transit calls, and it changes no decision.

`CONTROL DECISION: yes` -- it fixes Unverifiable as a deny class with its own audit action and
alert subject, where `main` under `vault_transit` checks nothing.

### (b) AD sign-in and the reconciler while a directory map is unverifiable

**Sign-in. Answer: deny.** A directory sign-in reads the group-to-role map, and for an account the
map does not make an Administrator the group-to-channel map, before it writes anything. If either
is Unverifiable the sign-in is refused, nothing is written, and the account's stored roles and
scope are untouched. This is PR 2565's shape and is kept. (A map that is Forged still reads as
empty and grants nothing, as on `main`.) The refusal is audited under
`auth.login_refused_unverifiable` with reason `directory_map_unverifiable`; (e) says why it is not
`auth.login_failed`.

**Reconciler. Answer: deny, by ending sessions, never by holding, and never past the brake.** On a
pass where either map **does not hold** (Unverifiable, Forged, an empty map whose seal fails, or an
Outage on the map row), the reconciler writes no role row (a write from an unchecked map would
replace genuine assignments, and the reconciler writes no scope on `main` either, ADR 0198) and
plans to **end the live sessions** of the accounts the map could concern, in two steps, each judged
by `main`'s breaker exactly as `main` judges a pass, together with the pass's ABSENT, DISABLED and
other striking revocations:

1. **`main`'s own plan first.** The pass runs `main`'s plan with each map that does not hold
   read as empty, as `main` reads a Forged map, and drops **only** its role writes. It keeps every
   revocation that plan makes, including the session ends of every holder that empty role map
   would demote and of every account an empty scope map would withdraw from. Where that plan does not trip the brake it is applied, so below the thresholds the
   pass revokes everything `main` revokes on a Forged map, and only the role writes are left out.
2. **Where step 1 trips, the groups-moved set.** This design reads that trip as caused mostly by
   the map's state, which the pass already knows is bad, rather than as evidence about the
   directory, and so plans a narrower set and judges it from scratch; that reading is the question
   owner ruling 2 puts, since step 1's set also holds the pass's offboardings: every PRESENT directory account whose **probed
   groups differ from the groups recorded at its last verified decision**, read without the map's
   pairs, since a writer who planted it chooses them. An account whose groups have not moved since
   then would get the same roles from the same genuine map, and a genuine edit of a map ends every
   directory session (`set_ad_group_map` and `set_ad_group_scope_map` revoke them on `main`), so
   leaving such an account signed in retains nothing a verified pass would take away. Where this
   set trips too, the pass applies nothing, as `main` does on every trip. That trip reads the
   directory and the stored digests, so missing or stale digests can drive it too, as the next
   paragraphs say.

A pass whose maps both hold keeps `main`'s rule unchanged, a verified empty map included. Forged is
in this rule, which changes `main`: there a Forged map's set trips the brake in any estate past
about five accounts and the pass applies nothing, so a writer who chooses Forged over Unverifiable
freezes every revocation of the pass. Step 1 keeps `main`'s answer wherever `main`'s answer
revokes; step 2 replaces only the freeze.

**A map row that reads Outage takes step 2 alone.** Step 2 reads only the probe and the digest,
so it still runs; step 1 needs the map, which was not read, and a single timed-out call must not
sign out every role holder. The map pages under `authority-seal-transit`.

**A user row that does not verify keeps its offboarding.** On `main` the pass builds its candidates
from `_load_users`, which drops a failing row and prunes its strikes. A row can fail and later
verify again, an Unverifiable one after a lag and a Forged one when a writer puts the original seal
string back, so a writer who toggles a disabled account's seal around each pass would keep its
strikes from accruing. So a directory row read Forged, Unverifiable or Outage is **still probed**,
under its raw stored directory key, and its outcome is judged by `main`'s rules (its strike
threshold, and the UNDETERMINED and UNKEYED outcomes alike), with four differences: its result is
used **only to revoke** that account, by its own strike count, never to write, grant or confirm;
it is **left out of the brake's count and of `probed`**, so failing rows a writer inserts can
neither trip the brake nor dilute its fraction; it is **left out of the ADR 0195 hold**, of `u`
and `r` (`reconcile.plan_pass` counts them over the outcome record and every probe, on `main`
only verified rows reach it), of the latch, and of `_reconcile_outcomes`, so two planted failing
UNDETERMINED rows cannot engage or latch the hold and freeze a genuine revocation, and a failing
row read PRESENT cannot raise `r` and loosen it; a failing UNDETERMINED row is itself held
while the hold the verified rows engage is on, and otherwise strikes; and it is **ranked after
every verified candidate** for the per-pass probe budget, so inserted rows cannot starve a genuine
one. Its revocation rides the pass: on a tripped pass nothing is applied, it included.
**Failure accepted:** where most of an estate's rows fail at once (a lag or a partial Vault fault)
while the directory misreports, the failing rows' revocations are judged without the brake's
count or the hold's, so those see only the verified rows; if those alone do not trip or hold, the
failing ones are revoked. A failing row can be used meanwhile on a node that verifies it, so that is a lost
session, not a lost nothing. The
loader reads each row on its own, so one row's Outage never stops the scan; the pass aborts as
`seal_unavailable` (below) only when the probe of the active key fails too.

**A map save keeps `main`'s order and stops on no row.** On `main` the save commits the map and
then lists the accounts to revoke through the seal-checking loader, which drops a failing row and,
under Transit, would stop on one row's Outage after the map had committed. The build keeps the
order (map first, so the #1154 window stays as narrow as `main`'s) and only changes the listing:
accounts are chosen from the raw `users` rows without checking their seals (ending needs no key,
and a wrongly included account only signs in again), so every account whose row fails, Forged or
Unverifiable, is included and no row's Outage stops the loop.

**The group record is new state, and it is sealed.** No such record exists on `main`: `UserRow`
holds no group field, and a probe's `groups` live only for the pass. The build adds one column,
`users.directory_groups_digest`: the SHA-256 of the account's group keys as `main` normalizes them
(`ad_group_keys` in `store/store.py`), sorted and length-prefixed. It is written only on a verified
decision: by a directory sign-in that read both maps verified, in that sign-in's own write, and by
a reconcile pass that read both maps verified and did not trip, which writes it for **every**
probed PRESENT account whose digest differs from the stored one, in a digest-only sealed write of
that user row when the pass writes no role for it. A pass that trips, aborts, or reads a map that
does not hold writes no digest. `USER_SEAL_EXCLUDED` leaves out only `authz_seal`, so the column
is inside the user seal from the start, and a writer who edits it makes the row fail, which denies
the account. An account with no digest yet counts as differing. The digest stores no group name,
and it covers every group, not only the mapped ones, since restricting it would need the mapped
group set stored and sealed as well.

**What step 2 trips on under the default brake.** `main`'s breaker (`reconcile.breaker_tripped`)
trips when a pass would revoke more than `ad_session_revoke_max` (5) **and** more than
`ad_session_revoke_max_fraction` (0.34) of the accounts it probed: 40 probed accounts need at least
14 revocations, and an estate of any size needs at least 6. Step 2 counts accounts whose groups
moved since their last verified decision together with the offboardings, so it **can** trip where
a verified pass would not: 14 of 40 accounts added to an unmapped group revoke nothing on a
verified pass. An account with no digest also counts; the first untripped verified pass writes every
probed account's digest, so that window closes then, and if a map does not hold through the whole
window a large estate trips step 2 on every pass while that lasts, since directory sign-in is
refused too. That window is a residual named in ruling 7: no revocation is applied meanwhile.

**Residual: a rollback with a plant, owned by #2592 step 7.** A writer who restores an older,
genuinely sealed copy of a user row (stale roles, the digest they were decided under, the old
epoch) and a matching session row, and then makes a map fail to hold in an estate large enough
that step 1 trips, keeps that session: its groups have not moved since the restored digest, and
the role diff that would catch the stale roles needs a map that holds. Nothing in this design
closes it. Only rollback detection does (the store binding of #3411 and the rollback check #2592
step 7 owns); a map that holds still catches it on the next pass, as on `main`.

**A tripped pass writes nothing**, as on `main`: no role, no digest and no username rename, since
`main`'s "an aborted pass must leave the store byte-identical" covers renames. A step-1 trip is not recorded as a
breaker trip, because it is not one: step 2 is judged afresh, and `aborted`, the breaker standing
and the episode tracker see only step 2's result. But a pass where a map did not hold judged no
role or scope against a map, so it **confirms nothing**: it removes no account from
`_reconcile_unconfirmed` and sets no `breaker_clear` (`main` counts a PRESENT read on a pass that
did not abort as that evidence), a missed clear and never a false one. The map's own page (below)
is the record that the map did not hold; for a map-row Outage that page is the shared
`authority-seal-transit` one. This changes `main` for a Forged map: there the step-1 set trips,
so the pass resets `_reconcile_unconfirmed` to every keyed account and writes
`auth.ad_reconcile_aborted`; here, where step 2 does not trip, it does neither, and the per-map
page replaces both.

**The apply order.** For each account the pass ends the sessions first and then writes its role
rows and its digest in one sealed write. A role write that fails (an Outage on that row's `hmac`)
is recorded for that account and does not stop the loop, so one row's fault never skips the
revocations after it. On `main` the role write comes first.

**The session end and the epoch.** On `main`, `revoke_user_sessions` marks the account's session
rows revoked (`revoked_at` set, seal blanked) and raises the account's session epoch through
`_write_user` (`_bump_session_epoch`) in one writer transaction; with `except_token_hash` it also
re-seals the kept session through `_write_session`. `_bump_session_epoch` catches only
`RowSealError`, so under Transit an Outage on either `hmac`, or on the kept session's `verify`,
would roll the whole revocation back, and `revoke_all_sessions` raises every account's epoch in
one transaction, so one bad row would roll back a global sign-out. The build keeps the one
transaction and lets **no Transit call in it stop the revocation**:

- When an account's raise cannot be written (an Outage, or a user row that fails, which the store
  never re-seals), the transaction still marks its sessions revoked and writes an **owed raise**
  instead: a row in a new `session_epoch_owed` table, which needs no seal. While an account has an
  owed raise, every session of it is refused on read, so a restored older copy of a revoked session
  row grants nothing.
- When the kept session cannot be re-sealed, for any Transit failure or because its raise is owed,
  `KeptSessionRestamp` declines and `_keep_or_end_session` ends it with the rest, the conservative
  answer: "sign out everywhere else" then signs the caller out too.
- `revoke_all_sessions` raises the global session epoch first, a counter update with no seal, and
  owes the raise of any account whose own cannot be written.

A store task in every process that opens the store retries each owed raise every 30 seconds
while that process runs, raising the epoch and deleting the owed row in one transaction once the
user row verifies and `hmac` answers, and a failing row's raise lands when it verifies. A
short-lived CLI process can exit before its task fires, so its owed raises land on a long-running
engine process's retry, and the account's sessions stay refused meanwhile. `main`'s
`revoke_all_sessions` already raises the global epoch first (#5091). Each failed retry reports under its cause's own subject
(`authority-seal-transit` for an Outage, the row's integrity subject for a failing row), with
repetition left to the sink's re-alert throttle, as for the map page.
**Residual:** the owed row is unsealed, so a writer who deletes it and restores an earlier copy of
the revoked session rows revives them once the user row verifies. That is a rollback of store
state, the class #2592 step 7 owns, and it needs the write access the seals assume an attacker has.

**The interim step, built before the owed raise (decisions d20261109T165402853-83b348 and
d20261109T165406730-2505f2, 2026-11-09).** `session_epoch_owed` and its retry task stay unbuilt.
Until they land, `_bump_session_epoch` on all three backends, and so every account's raise in the
`revoke_all_sessions` loop, catches each refusal by its own class: `RowSealError` (Forged),
`RowSealUnverifiableError` and `TransitSealUnverifiableError` (Unverifiable), and
`TransitSealUnavailableError` (Outage). It logs the class name, pages `authority-seal-transit` on
an Outage, and returns no raised epoch, so the transaction still marks every session revoked, as
`main` already did for a Forged row. A Transit refusal (Unverifiable or Outage) of the kept
session's re-stamp in `_write_session` declines it, so `_keep_or_end_session` ends that session
with the rest. A Forged kept session still raises, as on `main`. Until the owed raise is built, an
account whose raise went without has no raised epoch, so the residual the owed row closes (a
restored earlier copy of a revoked session row) stays open for that account on a per-account
revoke; `revoke_all_sessions` still raises the global session epoch first, with no seal.

**After the first Outage, a revoke stops calling Transit (decision d20261109T200352805-599b24,
item 2).** Without this, an Outage left each account in a revoke-all to wait out its own Transit
timeout inside one writer transaction. On all three backends, the first
`TransitSealUnavailableError` a revoke meets now trips it. Every later account goes without its
epoch raise and makes no Transit call, every session is still marked revoked, and the count of
skipped accounts is logged. The kept session's re-stamp is skipped on that Outage only, so the
session is ended with the rest. A Forged or Unverifiable answer does not trip it: the accounts
after it still call Transit, and a Forged account's kept session still runs its seal check.

**Each store pages through its own hook (decision d20261109T200352805-599b24, item 5).** The
decision reads: *"Replace the process-global page with a per-store hook that follows the
`set_refusal_hook` plumbing and never raises. Register it before `_record_a_restore`. Make sure
the admin-revoke-sessions CLI and a bare Engine page too. One lifespan's teardown must not silence
another's page."* Each of the three backends holds a `SealPager` (`store/row_seal.py`), reached
through `seal_pager()`. Its `arm` registers a hook and returns a disarm that removes that
registration only, and the newest live registration takes each page, so neither an engine's stop
nor a lifespan's teardown clears a hook another armed, in either order. The serve lifespan arms it
on the authority-seal sink before the start probe and `_record_a_restore`; `Engine.start` arms its
own on the engine's sink, or the logging sink, so an engine started without that lifespan pages,
and `Engine.stop` removes it; `admin-revoke-sessions` arms the logging sink, `serve`'s fallback,
since the CLI holds no notifier. A hook that raises is logged at WARNING and the revoke goes on.

**A revoke audits and pages each seal refusal it went ahead without (decision
d20261109T200352805-599b24, item 4).** The decision reads: *"During a revoke, an Unverifiable
answer writes `integrity.authority_seal_unverifiable` and a Forged answer writes
`integrity.authority_seal_failed`. Each pages with the ADR's capped subject. Write the row after
the revoke commits, or softly, and never inside the writer transaction."* On all three backends a
revoke, the restore's revoke on SQLite included, holds each Forged or Unverifiable answer of an
account's epoch raise, and each Unverifiable answer of the kept session's re-stamp, and once its
transaction has committed writes the row through the store's own `record_audit`, softly, then
pages: Unverifiable under `authority-seal-transit-unverifiable:<kind>:<ref>:<digest suffix>`,
capped per store at `MAX_SUBJECT_ALERTS` distinct rows per window and then `:*`; Forged under
`AUTHORITY_SEAL_SUBJECT`, as the table above gives it. The row names the kind, `during: revoke`,
an account by its whole stored id (`user_id`, as `main`'s own seal-failure rows name one) or a
session by its 12-character ref (`session`), and for Unverifiable the two triage integers; never a
token hash.
A refused row is logged at ERROR and the page still goes. An Outage is still paged at once and is
not audited, as the table says.

**A revoke's Outage page goes after the commit, decided 2026-11-10 (decision
d20261110T004916856-814db8, Q5).** This replaces "paged at once" in the paragraph above.
`RevokeSealOutcome` holds the Outage, as it holds the other answers, and `report` pages
`authority-seal-transit` once the revoke has committed, with the text that says the revoke went
ahead. Each revoke runs its transaction inside `RevokeSealOutcome.committing`, on all three
backends: if the transaction raises, a held Outage is paged with its own text, that the revoke
failed before its commit was confirmed and its sessions may not have been ended, and the error
propagates. That text does not say the revoke rolled back, because an error after a commit landed
reaches it too. The Outage is still not audited.

**What the branch built after the text above, recorded 2026-11-10 (decisions
d20261110T042322305-2ffc60 and d20261110T063908944-857965).** Each item says which earlier sentence
it supersedes, and only where it disagrees; the earlier text is kept as it was.

- **The two enrolment ceremonies arm the stamp window.** `confirm_mfa_enrollment` and
  `finish_webauthn_registration` run their stamp and rotation inside `_stamp_to_rotation`, as the
  other four elevation sites do, so a refusal of the enrolment's stamp revokes the stamped hash and
  answers `session_lost`, and MFA stays off. A registration whose window or rotation was lost
  writes its `auth.webauthn_enrolled` row softly, as Q1 does for `auth.reauth`. This adds to the
  window paragraph's "It covers at least ...", which named no enrolment.
- **An Unverifiable answer at the rotation step writes a row.** At the lapse check,
  `_elevated_hash` now revokes the stamped hash itself, shielded, after closing the window so the
  window does not revoke it again; at the rotation's load or re-key, `_rotate_session_hash`
  revokes it as Q3 says. Either way `auth.session_rotation_failed` is written softly with reason
  `transit_unverifiable` and `revokes_landed`, and then the answer propagates. This supersedes
  Q3's "revokes the old hash, best effort and shielded from a cancel as the window's revoke is,
  then propagates", which wrote no row, and, for an Unverifiable answer at the lapse check only,
  item 1's "Every other exception is re-raised after the revoke, at least Forged, Unverifiable".
- **A failed revoke reports its Forged and Unverifiable refusals, not only an Outage.** When a
  revoke's transaction raises, `RevokeSealOutcome.committing` logs, audits softly and pages every
  held refusal, with text saying the revoke failed before its commit was confirmed and its sessions
  may not have been ended; the audit detail carries `committed: false`. This supersedes Q5's "if
  the transaction raises, a held Outage is paged with its own text", and item 4's "once its
  transaction has committed writes the row", which held for a committed revoke only. On a clean
  exit `committing` itself runs the report, so no path between the commit and a later call can
  skip it; an exit by an exception that cannot await (an interpreter exit, a `GeneratorExit`)
  writes the log lines and the pages and an ERROR line for the audit rows it could not write.
- **A retried revoke reports each refusal once.** `AuthService`'s three callers that retry a
  failed revoke (`_revoke_after_commit`, `revoke_other_sessions`, `revoke_every_session`) open a
  `deferred_revoke_reports` scope. A failed attempt's report is held for the scope; an attempt that
  commits reports its own refusals with the committed wording and drops them from the held ones, so
  the last page an operator sees for a row is accurate. What only a failed attempt met is reported
  when the scope ends, as failed, or with `retry_committed: true` and text saying a retry then
  committed.
- **Correction, recorded 2026-11-10: "A retried revoke reports each refusal once" is false.** Only
  an attempt that commits deduplicates: `_RevokeCarry.covered_by` drops from the held attempts what
  the committing attempt reports. The held attempts are not deduplicated against each other, and
  `_RevokeCarry._report` reports every held failed attempt in full. So a refusal that only failed
  attempts met is audited, logged and paged once per failed attempt that met it: up to
  `_POST_COMMIT_REVOKE_ATTEMPTS` (3) times from `_revoke_after_commit`, and up to twice from
  `revoke_other_sessions` and `revoke_every_session`, which retry once. A refusal that an attempt
  which committed also met is reported once, by that attempt.
- **Note, recorded 2026-11-11: "three callers" is not the whole list.** Since BACKLOG #3018 step 4
  merged with this ADR's build, at least a fourth caller retries a failed revoke: the directory
  reconciler's `_revoke_with_row`, which applies a revoke that failed with its audit row again
  without it, inside the same kind of `deferred_revoke_reports` scope. So a refusal that only its
  failed attempts met can be reported up to twice from it too.
- **Note, recorded 2026-11-13: "up to twice" from `_revoke_with_row` is now three times.** Its
  retry without the row runs through `_revoke_after_commit` (vault BACKLOG #3023), with the
  attempt with the row counted as the first, so a refusal that only its failed attempts met can
  be reported up to `_POST_COMMIT_REVOKE_ATTEMPTS` (3) times from it. The 2026-11-11 note above
  is kept as it was.
- **Note, recorded 2026-11-14: `provision-admin` retries more than three times.** Its repair
  revokes run `_revoke_after_commit` on `_PROVISION_REVOKE_RETRY` (vault BACKLOG #3023): re-runs
  start while less than 300 s have passed, in one `deferred_revoke_reports` scope that stays open
  that long or longer. So a refusal that only its failed attempts met can be reported once per
  attempt that fits in the 300 s budget, when the scope ends; at the shipped pauses that is fewer
  than the 30-attempt cap, which does not bind. The bound of three above holds for the request
  callers.
- **The AD-map piece of slice 3 is built (owner ruling 2026-11-10, in session: *"Hold, build AD-map
  piece"*).** Before it, an Unverifiable or Outage answer on an AD map raised out of
  `reconcile_directory_sessions`; the reconcile loop in `api/app.py` logged "pass failed" and the
  pass revoked nothing, offboardings included. Now `AuthService._reconcile_ad_map` catches both
  answers on either map. Each pass that meets one logs a WARNING and writes a soft audit row:
  `integrity.authority_seal_unverifiable` with reason `directory_map_unverifiable`, its detail
  carrying the kind `adset`, the map's name, `during: reconcile`, and (a)'s `stored_version` and
  `probe_version`; or, for an Outage, the row the next bullet gives. The pass then pages through the
  store's own `SealPager`. An Unverifiable map pages under
  `authority-seal-transit-unverifiable:adset:<map name>`, with (a)'s two integers and recovery
  order in the text; the pager applies no cap or throttle to it, and repetition is left to the
  sink's own per-subject re-alert throttle. An Outage pages under the shared
  `authority-seal-transit`, which revoke Outages page under too, so that throttle can hold a map's
  Outage page behind theirs. Both texts are written before the pass is planned, so they say what
  the pass plans to end, never what it ended; a tripped pass ends nothing. The pass reads that map
  as empty and plans as `main` plans on a Forged map, under the same
  breaker. This is step 1 of (b): the holders that empty role map would demote, and the accounts an
  empty scope map would withdraw from, lose their sessions, and a trip applies nothing. No role is
  written from that pass, and each `auth.ad_session_revoked` row carries `map_unverified: true` and
  no `roles`.
- **A map row's Outage writes a best-effort `auth.*` row, amending the four-answers table for this
  case (decision d20261110T181645742-b9eccb).** The table's Outage row says "none for the row" and
  "record no seal failure". For an AD map read by a reconcile pass, the build writes
  `auth.ad_reconcile_map_unavailable` with reason `map_seal_unavailable`, its detail the kind
  `adset`, the map's name and `during: reconcile`. It is an `auth.*` action, not `integrity.*`, and
  it records no seal failure. Its reason is not `seal_unavailable`, which (b) reserves for the
  Vault-wide abort. The row is best-effort: it is written softly, and on `vault_transit` the audit
  chain's MAC itself goes through Transit, so during the Outage it reports may be written by
  nothing; the WARNING line and the page are then the record. Other Outages keep the table's row,
  with at least the exceptions the 2026-11-08 rulings above make: an Outage that refuses a
  rotation revokes the session, and under "Revoke, then report" an Outage in the session loader's
  retired-key lookup ends the session and reports it as an integrity failure
  (`integrity.authority_seal_failed`, `key_changed=False`).
- **What that ruling leaves unbuilt, filed under vault #8202.** At least: step 2 (the groups-moved
  set and its sealed group digest); the Forged map's change from `main`; the sealed empty map; a
  failing user row's probing for revocation, and an Unverifiable user row read by `_load_user`,
  which still raises out of the pass; the Vault-wide `seal_unavailable` abort and its
  `seal_clear`; and a pass where a map did not hold still confirming accounts. An Outage on a map row
  takes step 1 here, where (b) gives it step 2 alone. (b) says a single timed-out call must not sign
  out every role holder, and below the brake's thresholds this build lets one do that. With no
  step 2 built, the only alternative was the old behaviour, which revoked nothing.
  **A correction, added 2026-11-11:** this bullet read "an Unverifiable user row read by
  `_load_user` or `_load_users`, which still raises out of the pass". `_load_users` reads every
  account through `list_checked_users` and `_checked_by_id`, and since this build's admin user read
  change (commit 67c274348b on PR 2860) `_checked_by_id` catches an Unverifiable answer, reports it
  with `_user_seal_unverifiable` and lists the row as failed, which `_load_users` drops. The pass
  then reads that account as one that left its candidates: it neither probes it nor revokes its
  sessions, and the ledger prunes discard its reconcile state, its strikes among it, so an account
  that reads Unverifiable on a pass loses its progress toward a revocation. Its effect reaches past
  that account: `_forfeit_clears_on_attrition` reads it as an account that left, so a breaker,
  hold or referral clear it stood behind is forfeited, and where its outcome was the only
  undetermined one left, the pass releases the ADR 0195 hold latch. A Vault transit Outage on any
  account's row still raises out of `_load_users`, and so out of the pass. At least two later
  reads still raise on an Unverifiable row: `_load_user`, in the re-read of each account its probe
  found present and in `_apply_reconcile_revocation`, and `_load_user_by_username` in the rename
  step. The rename step runs after the revocations are applied, so a raise there ended a pass that
  had already ended sessions, before the rest of its renames and its bookkeeping and alerts ran.
  The rename step's read and the dropped account's lost state are named here for filing on vault
  #8202. (Amended 2026-11-22, vault BACKLOG #3069 item 1: the rename step's reads still raise, and
  the reconcile loop now catches the answer. An Unverifiable one skips that rename, logged at
  ERROR. An Outage is paged once and stops the renames. Either way the pass returns its plan, so
  its bookkeeping and alerts run.)
- **The held `refused()` log.** `RevokeSealOutcome.refused` no longer logs at refusal time, inside
  the writer transaction. Its line is held and written once the outcome is known, with the
  committed or the failed wording, as the skipped-raise count is, which is logged after a commit
  only. Item 2's "the count of skipped accounts is logged" said nothing of when.
- **A report that fails is raised.** A failure of the report after a commit is logged at ERROR
  with its class, its traceback at DEBUG only, and re-raised; a report task that ends cancelled is
  logged too. A failing revoke's own report never raises, so the revoke's exception stands.

**Slice 1b-iv builds the quiet end at the callers (build ruling 3 of 2026-11-07).** Every
backend's session writer now raises `RowSealKeyRetiredError` itself, writing nothing. The store's
`write_kept_session`, which `_keep_or_end_session` runs on all three backends, reads it as
declined, so the kept session is ended and counted with the rest, with an INFO line and no audit
row or page. `AuthService._sealed_stamp` and `_rotate_session_hash` end it through
`_session_seal_failed(..., key_changed=True)`, as the loader does, and the stamp still reads as
refused, so no success is recorded. The census answers the ruling's open question: the rotation
site needs its own handler, since without one the type escapes it as an error.
`revoke_other_sessions` and `revoke_every_session` need none, because the store's revoke no longer
raises the type. The census covered at least the three store backends and `auth/`, not the API
routes or the CLI. Within it, no other catch site was found to fail open, so no other site changed.

**Other legs that read a map** decide access and write nothing: at least the client-certificate
identity (`identity_for_cert_user_id`), the step-up role test (`_directory_roles_lost`) and the
enrolment and re-bind legs. On the step-up, enrolment and re-bind legs an Unverifiable map takes
`main`'s failing-map branch: `_directory_roles_lost` tells a failing map apart through
`_sealed_ad_map` and refuses with `DIRECTORY_ROLE_MAP_UNSEALED` rather than reading every role as
lost (#3082), so the operator is not told to sign in again while sign-in is refused too. **The
certificate leg refuses the identity** (returns `None`) while either map is Unverifiable, as
sign-in does, because an empty scope map does not narrow: `decide_ad_channel_scope` keeps a manual
stored scope when the mapped set is empty, so "grants nothing" would keep a wider scope than a
holding map gives.

**Residual: a Forged scope map keeps a manual stored scope on `main`, at sign-in and on the
certificate leg.** Both read a Forged scope map as empty, and the same rule keeps a manual stored
scope. This ADR does not change Forged sign-in or certificate behaviour; the build records it as an
item on #2592. An Unverifiable scope map refuses on both legs, so the gap stays the Forged map's.

**Other readers of another row's seal never propagate Unverifiable.** A check that reads rows other
than the one it decides on, at least `admin_guard_counts` (the last-Administrator guard), counts an
Unverifiable row as it counts a Forged one on `main`: as not counting toward any grant, and never
as an error that aborts the check. A guard that would then see no Administrator refuses, as on
`main`.

**A Vault-wide Outage aborts the pass, and is never a trip.** A map row that reads Outage while the
active key's probe works takes step 2 alone, above. Where the probe fails too the Outage is
Vault-wide, and the pass aborts under its own slug,
`seal_unavailable`, which the build adds to `judged_nothing` (a pass that verified no account
judged nothing), so it changes no breaker standing, resets no `_reconcile_unconfirmed` and records
no breaker episode; it is not `OUTAGE_ABORT`, so `directory_outage` and the directory's outage-run
paging never see it. Each such pass writes an `auth.ad_reconcile_aborted` audit row with reason
`seal_unavailable`, and the lifespan task pages it under its own source label,
`directory-reconciler-seal`, beside the referral's and the fault's, with text naming Vault transit.
Its inverse, `seal_clear`, is set on a pass that read every user seal without an Outage, and raises
`ad_reconcile_breaker_cleared("directory-reconciler-seal")` under the same sole-reconciler and
inherited-clear rules as the other clears. No access is retained meanwhile, since every
authenticated request also checks its session's seal past the 60-second success cache and meets
the same Outage.

**The map page has no latch, and an Unverifiable or Forged map always pages as itself.** Every pass
that reads a map Unverifiable or Forged pages it under that map's own fixed subject:
`authority-seal-transit-unverifiable:adset:<map name>` for Unverifiable and
`authority-seal:adset:<map name>` for Forged (on `main` a Forged map pages under the shared
`AUTHORITY_SEAL_SUBJECT` through a 300-second throttle, where a flood of other forged rows can hold
it). Neither goes through the sealer's per-row throttle or a latch; repetition is left to the
sink's own per-subject re-alert throttle. An engine cannot learn whether a page was delivered
(`AlertSink.integrity_drift` returns nothing, and the notifier only enqueues), so a latch that
suppresses later pages can always lose the only one. With none, a lost page is bounded by one sink
re-alert interval: the sink stamps its last-sent time before it enqueues, so an enqueue that fails
costs that page, and the next pass after the interval pages again. A move from one map to the
other is a new subject and pages.

**The empty map is sealed too.** `ad_map_seal_ok` returns True for a map with no pairs whatever its
seal says, so on `main` a writer who deletes every pair gets a map that Holds and never pages, and
on the scope map keeps a manual stored scope through `decide_ad_channel_scope`. The build checks an
empty map's seal like any other: the seal covers the map's name and a pair count of zero, and an
empty map with a missing or wrong seal fails. Store creation with a key writes it for both maps,
and so does every write through the map's one writer (`_write_ad_map`) whose result is empty, a
save, a role delete that removes the last pair, or a re-seal of a map that already verifies.
`reseal_role_records` keeps skipping a map whose stored seal is blank, so no re-seal can seal a map
a writer emptied and blanked. **Failure accepted:** where a store can gain its key after creation,
its blank-sealed empty maps read Forged until an operator saves each once (an empty save seals
it), with every consequence of a map that does not hold: paged every pass, no account confirmed,
no digest written, so every account counts as moved and a step-1 trip makes step 2 trip too. The
docs slice tells the operator to save both maps once after enabling a key. **Residual:** the empty map's seal is the same value every time the
map is empty, so a writer who kept a copy can delete every pair and restore it. That is a rollback
of the map row, the class #2592 step 7 owns, as a rollback to any earlier pair set already is on
`main`.

**The cap exemption.** The unverifiable-row cap (`MAX_SUBJECT_ALERTS` distinct subjects per window,
then one shared `:*` subject) **exempts exactly the two Unverifiable map subjects**, whose names are fixed in
code (the Forged map subjects are not under that cap at all), so no stored value can open an uncapped subject through the exemption.

- **Control kept:** below the brake's thresholds a map that does not hold revokes everything `main`
  revokes on a Forged map; above them it still ends the sessions of accounts whose groups moved,
  where `main` freezes; offboarding freezes only on a step-2 trip, which reads the directory and
  the stored digests; a failing user row is still probed for revocation; and a map save's revocation never
  stops on one row. Every pass that reads a map Unverifiable or Forged pages under that map's own
  uncapped subject; a map-row Outage pages under the shared `authority-seal-transit`.
- **Failure accepted:** below the thresholds an Unverifiable map, a lag included, ends the session
  of every role holder, though no role row is written. Where step 2 trips, every revocation of the
  pass freezes while that lasts, paged by the map's subject (the shared Outage subject for a
  map-row Outage, which the sink may already be holding) and the breaker's alert, and a mass
  change to unmapped groups can cause that trip. Where step 1 trips, an account whose groups have
  not moved keeps its live session while the map does not hold. Until the first untripped verified
  pass after the column lands, every account counts as differing. The two residuals above.
- **Rejected: re-judge the offboardings alone on a trip (the previous revision).** It ran after a
  trip of any pass, a verified one included, whose set is directory evidence, so it applied
  revocations where `main`'s "byte-identical" rule applies none. Step 2 runs only after a trip of
  step 1 on a map that does not hold; whether that trip is directory evidence too is ruling 2.
- **Rejected: the groups-moved set alone, with no step 1.** Below the thresholds it keeps sessions
  `main` ends on a Forged map, a loosening.
- **Rejected: hold every diff and revoke nothing (PR 2565 at `e48a5780`).** #4739 item 4: every
  demotion stops revoking at any estate size, with no reconcile alert.
- **Rejected: apply the demotions of a map read as empty (`main`'s Forged path).** It rewrites
  every directory account's stored roles from data nobody could check, and on a lagging node it
  would trip the no-enabled-Administrator alert (#3229) for a role change the directory never made.
- **Rejected: end the map-decided sessions outside the breaker.** One planted seal or one Vault
  lag could then sign out a whole estate in one pass, the mass action the brake exists to stop.
- **Rejected: a per-map latch set after delivery.** No sink reports delivery.

`CONTROL DECISION: yes` -- it changes what a reconcile pass revokes and writes while a map does not
hold (a Forged map included, which changes `main`), adds the sealed group digest and its writes,
probes failing rows for revocation only and outside the brake's count and the ADR 0195 hold, records
no trip for a Forged-map pass whose step 2 does not trip, lists a map save's
revocations from raw rows,
confirms nothing on a pass where a map did not hold, reorders the apply phase, makes a session end unable to roll back (the owed raise), seals the empty map, refuses the
certificate identity on an unverifiable map, gives a Vault-wide outage its own slug, audit row and
clear, and changes how a map that does not hold pages.

### (c) Write-path refusals: paging, and keeping unverifiable apart from forged

**Answer.** One shape for every store write that checks a stored seal first (user, role, map,
session, approval, on SQLite, PostgreSQL and SQL Server):

1. A new store helper (named `require_seal_for_write` on PR 2565's branch; `main` has none) raises
   one of two sibling types, neither a subclass of the other: `RowSealError(kind, subject)` for a
   Forged row, `main`'s type with a subject added, and `RowSealUnverifiableError(kind, subject)` for
   an Unverifiable one, raised where `TransitSealUnverifiableError` was caught. The type is the
   cause; there is no cause field, so no `RowSealError` can carry an unverifiable row. `subject` is
   built from the kind and the id the row holds **as stored** (a helper PR 2565's branch names
   `seal_row_key`), in the form *A ref is for reading* gives, so one row has one subject on a
   case-insensitive collation, and a session's readable part is only its 12-character ref. Those two
   are the exception's whole `args`, so `repr()`, copy and pickle carry no full token hash (item
   12). An Outage never becomes either; it propagates as `TransitSealUnavailableError`.
2. **The catch census.** Because the sibling is not a `RowSealError`, none of `main`'s existing
   `except RowSealError` sites (about thirty in the three stores, which log, count or raw-delete as
   for a forged row) runs its Forged fallback on an unverifiable row; each that must handle it is
   written for it, and until then it propagates. The Transit sealer's own
   `TransitSealUnverifiableError` and `TransitSealUnavailableError` derive from neither `CipherError`
   nor `RowSealError`, so no `except CipherError` (such as `except audit_write_errors()`) catches a
   seal verdict. A test over the modules on a call path that can raise those types -- at least
   `store/`, `auth/`, `api/`, `messagefoundry/__main__.py` and `cli_common.py`, the list growing
   with any module that adds such a call -- lists every `except` clause that names any of the four types or a base of them (`Exception` and
   `BaseException` included), and every clause whose expression is not a plain name or a tuple of
   names, and asserts each is on a checked-in list with its handling: it names both refusal types
   and reports each, or it re-raises. `cli_common.py`'s top-level `except Exception`, which goes to
   the defect report, is listed as re-raise-never: a refusal type that reaches it is a census
   failure the test drives. A
   listed broad catch that swallows must call the service reporter for both types first, and a new
   broad catch fails the test until it is listed. At least `revoke_other_sessions` and
   `revoke_every_session` (whose end-everything fallback catches both types) and the approval
   gate's broad catches in `api/approvals.py` are on it.
3. **Every catch site reports, and the service reporter pages.** On `main` the store holds no
   `AlertSink`, so the store only raises. The auth service's reporter writes the type's own action
   (`integrity.authority_seal_failed` or `integrity.authority_seal_unverifiable`) once, through a
   throttle keyed by type and subject, and pages an Unverifiable refusal under the row's capped
   subject through the per-row throttle every reader and writer shares, so a row refused on a read
   and a write pages once; a Forged refusal is reported as `main` reports it. The paths with no
   service reporter in hand -- at least the API's backstop handler for both types and the CLI's
   handler for `provision-admin` and bootstrap -- call the same reporter before they answer, and the
   CLI maps the typed error to its own refusal text and exit code, never to the CLI's defect report
   (item 6). The sites are at least `main`'s API backstop (an `add_exception_handler` in
   `api/auth_routes.py`), the CLI's tuple and `isinstance` catches in `messagefoundry/__main__.py`,
   and `rehash_webauthn_credentials`, which catches broadly and counts a refusal silently today. A
   test drives each type through each named path and asserts the audit row, and a new path is added
   to that list by the slice that adds it. In a process with no alert sink, such as the CLI, the
   audit row is written and the page is not; the engine pages the row when it next reads it.
   **A correction, added 2026-11-11:** "the CLI maps the typed error to its own refusal text and
   exit code, never to the CLI's defect report" does not hold at this head:
   `messagefoundry/__main__.py` and `cli_common.py` catch neither `TransitSealUnverifiableError`
   nor `TransitSealUnavailableError`. For `provision-admin` the service now answers the
   Unverifiable case itself. `AuthService._unverifiable_account_held`, asked by both
   `provision_refusal` and `provision_first_administrator` before any account write, refuses
   while any account reads Unverifiable, the named one included, since such a record's roles are
   part of what its seal covers. The command then ends in its own refusal text and exit code,
   having changed no account (its scan may write `integrity.authority_seal_unverifiable` audit
   rows, as the seal-failure throttle allows);
   `tests/test_provision_admin_unverifiable_administrator.py::test_an_unverifiable_administrator_refuses_provision_before_any_write`
   pins that. At least two cases still reach the CLI's defect report: a Vault transit Outage on any
   account, and an account that first reads Unverifiable after that check, at the grant's guard
   (`admin_guard_counts`). Both are named here for filing on vault BACKLOG #8202.
4. **Wording follows the cause.** An unverifiable refusal never says "forged" or "does not
   verify"; it says Vault transit could not verify the seal, and gives the recovery text from (a).
   An Outage says the seal "could not be made or checked through Vault transit", never that Vault
   "did not answer" or that "the request was refused", since it may have answered and there may be
   no request (#4739 item 3, round findings 1 and 2).

- **Control kept:** every refused write is audited under its true cause, and paged wherever an
  alert sink is wired; neither cause's
  reports throttle the other's, on the same row or across rows; a refusal reached from a CLI is
  still a refusal, and still audited.
- **Open audit gaps, a correction added 2026-11-11.** The *Control kept* above, (a)'s "always
  audited and paged", the Outage row's "the refused request itself is audited" in *The four
  answers, defined once*, and *Consequences*' "Each refusal is audited under its true cause" do not
  hold on at least three paths. Each is open and filed on vault BACKLOG #8202, and each fails
  closed: the request is refused. (1) The last-administrator guard: `admin_guard_counts` and
  `user_seal_ok_async` in `store/store.py` have no Transit catch, so an Unverifiable or Outage
  answer on another administrator's row is a 500, with no audit row and no page. (2) The approve
  claim: an Unverifiable answer there goes to `ApprovalGate._store_fault`, which answers 503 and
  pages `audit_write_failed`; no `integrity.authority_seal_unverifiable` row is written. (3) A
  request refused by an Outage at `ApprovalGate._verified`: `_approval_seal_outage` pages and
  writes no row. The owner ruled on 2026-11-11, in the Lander's session, that this ADR names them
  as open and the build merges with them filed: "do it"
  (https://github.com/MEFORORG/MessageFoundry/pull/2860#issuecomment-6785384065).
- **Open audit gaps, extended 2026-11-11.** The three paths above are not the whole list. At least
  these are open too, named here for filing on vault BACKLOG #8202, and each fails closed. (4) A
  disable reads every account: `update_user` asks `is_last_enabled_admin`, which reads every
  account through `_load_users`, so an Outage on any account's row, not only another
  administrator's, refuses the disable with a 500 and no audit row, though the Outage is paged; an
  Unverifiable row there counts as no enabled administrator, which can refuse a disable as the last
  administrator's but never allow one. (5) Rejecting an Unverifiable pending approval takes the
  Forged path, `_reject_seal_failed`, whose store write meets the Unverifiable answer again: it
  answers 503, pages `audit_write_failed`, writes the Forged action
  `integrity.authority_seal_failed`, and leaves the request pending, against the four answers'
  Reject rule. (6) `ApprovalGate._requester_authority` at approve, and
  `ApprovalGate._decide_or_503` behind reject, `resolve_interrupted` and `interrupt_stranded`, can
  turn a Transit refusal into a 500, or into a `_store_fault` 503 that pages `audit_write_failed`
  and writes no integrity row; and outside the admin user reads, a request-path caller of
  `AuthService._verified`, at least local sign-in and the bearer identity, can let a Transit
  refusal escape as a 500 with no row. (7) `provision-admin` reaches gap (1) through
  `grant_first_admin_unless_admin_exists`, where it is the CLI's top-level defect report rather
  than a 500, with no audit row and no page from the grant itself. **A correction, added
  2026-11-11:** (7) read "rather than a 500, with no audit row and no page", which still holds for
  the grant's own refusal but not for the command as a whole. The command reads the accounts
  through `_administrator_standing` twice: first in its pre-check, `AuthService.provision_refusal`
  by way of `has_self_sufficient_administrator`, before any prompt, and again in
  `provision_first_administrator`. Each read goes through `_load_users`, and since this build's
  admin user read change (commit 67c274348b on PR 2860) an Unverifiable account is reported there
  with `_user_seal_unverifiable`: a WARNING and a soft `integrity.authority_seal_unverifiable` row,
  written at the pre-check. One service runs both reads, and its per-account report throttle
  (`SEAL_FAILURE_REPORT_INTERVAL_SECONDS`, 300 seconds) usually keeps the second read from
  reporting again. The page reaches no sink on this path, since the command arms no `SealPager`.
  The scan drops the account, so the self-sufficient-Administrator refusal cannot count it, and
  each of the two steps then asks `AuthService._unverifiable_account_held`, which refuses while
  any account reads Unverifiable, before any account write: the command ends in its own refusal
  text, having cleared no holder's factors or sessions and written no credential. (c) item 3's
  correction names the test that pins this. **This replaces an earlier text of this same
  correction (2026-11-11), which described the head before that check:** the command created or
  took over the named local account, on the takeover branch cleared the earlier holder's TOTP,
  passkeys and sessions, and wrote the password, TOTP and notice address before the grant's guard
  raised on the same row, leaving the account roleless, and a re-run failed the same way. That path
  is closed for an account that reads Unverifiable at the check. It stays open for one that first
  reads Unverifiable, or meets an Outage, at the grant's guard, after those writes. A Vault transit
  Outage on the first read raises before any account write, with no audit row of its own, and its
  page reaches no sink either. Beneath all of these, (c) item 2's catch census test,
  (c) item 3's API backstop for both refusal types, and *The four answers*' "The API answers an
  Outage with HTTP 503 and `Retry-After`" are not yet built on every path: a refusal no caller maps
  reaches the engine's generic handler as a 500. The sign-in audit actions this ADR names,
  `auth.login_refused_unavailable` in the Outage row and in (e), `auth.login_refused_unverifiable`
  in (e), and the audit rows (e)'s *Control kept* and *The refusal cache* promise a sign-in refusal
  writes, are slice 2's sign-in refusals, which the 2026-11-08 build status line lists as not
  built; neither action is in the code yet.
- **Failure accepted:** an unverifiable row pages under the cap with other rows. Past five
  distinct rows in a window a row's page goes to the shared `:*` subject, which the sink's
  re-alert throttle may already hold, and a database writer who keeps more than five planted rows
  paging can keep every later row there for as long as the planting goes on. No cap rule prevents
  that, so the guaranteed record of each row is its own audit row, and the aggregate subject still
  pages at least once per sink re-alert interval while the flood lasts. Only the AD map subjects
  are exempt from the cap. A refusal in a process with no sink pages only when the engine next
  reads the row.
- **Failure accepted: a narrowing write to an Unverifiable row is refused too.** A disable, a
  password reset or a role removal keeps the row's other stored values and re-seals them, so
  allowing it would seal in content nobody checked (a planted role survives into a row that then
  verifies). So it is refused with HTTP 409, and the service then **ends every session of that
  account** (through `revoke_user_sessions`, which under (b)'s *The session end and the epoch*
  always marks the rows revoked and owes the raise it cannot write) and audits the
  refused narrowing with the account's subject. The same holds when a narrowing write fails for an
  Outage, such as an `hmac`-only fault while sealing the new row: the write rolls back, the service
  ends the account's sessions the same way and answers 503. Access is cut at once, and sign-in stays refused
  while the row is Unverifiable. If the row later verifies (the cause was a lag), the narrowing
  itself is lost and must be made again; the audit row and the 409 say so. Deleting the account,
  which keeps nothing, is allowed meanwhile.
- **Rejected: page from the store.** The store holds no `AlertSink` on `main`, and giving it one
  would make every process that opens a store a notifier; the reporter at the catch site has one
  wherever one exists.
- **Rejected: one type with a cause field.** Every existing `except RowSealError` would then run
  its Forged fallback on an unverifiable row. PR 2565's boolean `unverifiable` with a free-form
  `row_id` had the same flaw, and its `row_id` carried the whole session token hash (item 12).

`CONTROL DECISION: yes` -- it fixes which audit action and which alert subject each refused write
gets, splits the refusal into two types under a catch census, and that every catch site
reports.

### (d) Deleting a custom role while the role map or a holder's row is unverifiable

**Answer: the delete takes effect, retiring the role where it cannot remove it; nothing that
could not be checked is deleted or re-sealed.** A refusal here would let one planted seal on one holder keep a dangerous role granting
to every other holder, a freeze a failed seal does not cause, since on `main` a Forged holder or map
does not stop the delete.

1. Before anything is written, the service reads the role's holders and the raw pairs of the AD
   role map.
2. The sessions of every holder are revoked first, verified or not (ending a session needs no key),
   so the deleted permissions cannot linger on a live token. **Every revocation is audited**, and
   the sessions stay ended whether or not the store write then commits (item 14).
3. The store removes the grants and map pairs held in rows that verify, re-sealing those rows, as
   on `main`. A holder's row or a map that is **Unverifiable is left untouched** (items 5, 15 and
   16). The store then decides from the references it read, never from a foreign-key error,
   because the backends differ: `user_roles.role_id` references `roles(id)` on all three, and
   `ad_group_role_map.role_id` does on SQLite and PostgreSQL and, since BACKLOG #5725, on SQL Server
   too, but there `WITH NOCHECK` and in the database collation, so it may still hold a row naming no
   role exactly. Wherever an Unverifiable row still names the role, on every backend, the role is **retired** instead: its permission set is
   emptied and a new `retired` column, inside the role seal, is set, in one sealed write of the
   role row. A retired role grants nothing through any reference, the console lists it as retired,
   and its id cannot be reused because the row still exists. **The store's role writer
   refuses any write of a role row, retired or failing, while an Unverifiable row names it**, and
   the API answers that with HTTP 409 and fixed text (not `main`'s 404 for a missing role), so
   neither an edit nor a repair of a failing row can give a retired role permissions back. Every
   write path that validates a role id (a grant, a map save, a `replace_unverifiable` entry)
   treats a retired role as missing, so no new reference to it is made. A Forged holder
   or map keeps `main`'s behaviour, and with no Unverifiable reference the role is deleted as on
   `main`.
4. A retired role is deleted by the first verified write that leaves no row naming it, as far as
   that is in the store's hands: the next
   verified write of each left row drops its reference, and the write that drops the last one
   deletes the role row in the same transaction.
5. The store re-checks inside its write transaction, and a row that turned Unverifiable after the
   service read is left untouched the same way; it is caught as `RowSealUnverifiableError`, never
   as `RowSealError`, so `main`'s Forged fallback does not run on it.
6. The web console renders a 409's text in the page's error block, never the raw JSON body
   (item 13).

**Approvals and the #3638 ruling.** #3638 was closed under the owner ruling of 2026-10-26, which
its banner quotes as "Yes, and list it": a dual-control request that fails its seal is listed and
can be rejected, because with `expiry_hours = 0` nothing else would close it, and engine PR 2536
built `reject_seal_failed_approval`, guarded on `'pending'` and the seal read, with the audit rows in
its transaction. An Unverifiable pending request is treated the same way: an operator's **Reject**
tombstones it, because Reject is an explicit operator act that keeps none of the request's values
and grants nothing, and leaving it pending forever would be a freeze a failed seal does not cause.
What Unverifiable never does is tombstone a request **on its own**, on a read or a gate check;
those only deny. Approving an Unverifiable request is refused.

- **Control kept:** a role delete takes effect, no delete leaves a map or a user record
  that reads as forged after Vault recovers, and no delete re-seals content nobody verified.
- **Failure accepted:** an Unverifiable row keeps its reference to a retired role, which grants
  nothing, until its next verified write, and the retired row stays until then. As on `main`,
  a grant committed concurrently on PostgreSQL or SQL Server can make the role delete fail its
  foreign key and roll back; the operator retries, and the sessions step 2 ended stay ended. If every Administrator
  is a directory account and the role map is unverifiable, no Administrator can sign in; the
  break-glass is `main`'s `provision-admin`, which provisions a local Administrator from the host.
  If the map never verifies (the seal was planted), the recovery is the one in (a): the map is
  replaced in **one save** with a full entry set from its authoritative change record, never from
  the stored or displayed pairs. That needs one new API
  surface: a replacement of an unverifiable map with a non-empty entry set is refused unless the
  request carries an explicit `replace_unverifiable` acknowledgement, and such a save is audited
  under its own detail; the web console never pre-fills the form from an unverifiable map. The
  map read (`list_ad_group_role_map` and its scope twin) withholds an Unverifiable map's pairs as
  `main` withholds a failing map's, and the user read withholds an Unverifiable row's roles, so
  neither the console nor the API serves stored values to copy back. **Residual:** a replacement
  that carries a planted pair is the operator's own content; withholding the pairs is the control.
  Clearing the map with an empty save stays allowed, and the console warns that the next reconcile
  pass applies the empty map as a real demotion of every account it decided.
- **Rejected: re-seal the remaining pairs.** That seals in content nobody could check, which is
  the exact act the store's never-re-seal-a-failing-row rule forbids.
- **Rejected: refuse the delete while a holder or the map is unverifiable (the previous revision,
  and PR 2565 at `e48a5780` for every map state).** One planted seal then keeps the role granting
  to every other holder, which a failed seal does not do.

`CONTROL DECISION: yes` -- it changes what a role delete removes, adds the sealed `retired` role
state, and adds the acknowledged replacement of an unverifiable map.

### (e) Which sign-in refusals count toward the sign-in burst signal

**Answer.** The sign-in burst detector (`messagefoundry/pipeline/security_signals.py`) counts
`auth.login_failed` and no other action, at weight 1 (0 for the legacy directory-lock detail).
That stays. Every sign-in refused **because of a seal's state rather than a credential** -- an
unverifiable user row on the local, directory or federated legs, and an unverifiable directory map
-- is audited under one action, `auth.login_refused_unverifiable`, with a `reason` of
`account_unverifiable` or `directory_map_unverifiable`, and so counts at weight 0. This makes PR
2565's exemption consistent: at `e48a5780` only the map refusal was exempt, and an unverifiable
user row still wrote `auth.login_failed` at weight 1 (item 17). A Forged user row keeps `main`'s
audit, unchanged. The response body is `invalid credentials` in every refused case, with the
dummy password hash checked.

**The padded catch takes both types.** `main`'s sign-in catches `RowSealError` for the user kind
inside the pad (`_equalize_failure`), so a `RowSealUnverifiableError` raised there, for example by
the lockout write's pre-write check on a lagging node, would skip the pad and reach the API
backstop's 409. The build widens that catch to both types and answers `invalid credentials`, padded,
and lists it in the census.

**Account existence and Transit.** Under `vault_transit`, a name that holds a row costs a Transit
`verify` and an unknown name costs none, so latency, and an Outage's HTTP 503 against an unknown
name's 401, would tell them apart. The build closes that the way the dummy password hash closes
it for argon2: a sign-in for a name with no row makes one Transit `verify` over a dummy
seal minted at each start under the key's latest version and, after any refusal of its own
`verify` (a retirement included), minted again by a background task off the request path, so the
request makes exactly one `verify` either way and the dummy verifies whenever a genuine row under
the latest version would (a refusal of the dummy is never reported as a row), and the sign-in
path checks a user row's seal **past the success and refusal caches**, so a recently checked name and an unknown one each make exactly one `verify` and meet the
same Outage. The probe call an Unverifiable row
adds is not equalized: it shows only that a row exists whose seal Transit will not check, which a
database writer who planted it already knows, and which a genuine row shows only during a lag.

**An Outage on a sign-in before any credential decided** is audited as
`auth.login_refused_unavailable`, with no username in
the detail beyond what `auth.login_failed` already records, where the audit append still works;
only when the append fails too is the throttled ERROR line, with the `authority-seal-transit`
page, the record. It is not `auth.login_failed`, so it counts at weight 0: a Vault fault that
refuses every sign-in does not page as a password attack. A sign-in whose credential check
already failed is `auth.login_failed` at weight 1 whatever then happens. If its lockout write
(`failed_attempts`, `locked_until`) meets an `hmac` Outage, the write rolls back but the attempt
still counts toward the burst. **Residual:** lockout does not advance while `hmac` is down; the
burst signal still sees every wrong guess.

**The remaining existence oracle is a residual, and `main` has it already.** A wrong password for
an existing local account writes the account's row (`failed_attempts`, `locked_until`), which
under Transit re-seals through `hmac` under the writer lock; an unknown name writes nothing. The
build adds a dummy `hmac` over fixed input on the unknown-name path whenever a real account would
write, so both make the same Transit calls and an `hmac`-only Outage answers both the same. On
`main` the sign-in pad (`_equalize_failure`) equalizes a refused sign-in's time within its budget,
deferred write included, and lets an exception propagate unpadded. **Residual, new under Transit:**
a Transit round trip under the writer lock, or an Unverifiable row's `verify` plus probe, can
overrun the pad's budget and move a refused answer past it, and an Outage's 503 is unpadded on
both paths. Each tells only that a row exists whose seal Transit is slow or unable to check. The
build measures the overrun against the pad's budget and either sizes the budget from it or records
the measured residual on #4739.

- **Control kept:** the burst signal keeps meaning "a client is presenting wrong credentials", and
  neither a Vault fault (an Outage) nor an unverifiable row pages as a password attack from every
  client address. The refused rows are still audited one per refusal, and the row itself pages once per
  interval under the integrity subject from (a).
- **Failure accepted:** a client guessing passwords against an account whose row is unverifiable
  is not counted toward that client's burst. Its guesses cannot succeed, since the row is denied
  before any credential decides anything, and the row's integrity page fires.
- **Rejected: count both at weight 1 (as `auth.login_failed`).** A Vault lag would raise a burst
  alert for every client address that retries, under a password-attack subject, and the cap would
  fold real bursts into the same aggregate.
- **Rejected: a new "unverifiable burst" detector.** The per-row integrity page already reports the
  condition; a second detector adds subjects and a cap to reason about for no new decision.

`CONTROL DECISION: yes` -- it changes which audit action an unverifiable or outage-refused sign-in
writes, and so what the burst signal counts, keeps a credential failure at weight 1 through an
Outage, and adds the dummy `verify` and `hmac` on an unknown name.

### Items 1 and 2: their own rows, not built here

Both stay owed as their own vault rows citing #4739, as the owner's answers quoted in comment
`6458223670` ask ("Ship as-is, file row" and "Separate row"). Neither is built under this ADR. The
Lander files them (korus `roles/BUILDER.md` 1c routes filings to the Lander):

1. **"A compare-and-swap seal outside the writer locks under vault_transit (SQLite, PG, MSSQL)."**
   The build below keeps PR 2565's shape: read-modify-write sites seal under the writer lock, so a
   Transit call runs while it is held. The audit append already does the same.
2. **"A verify-then-reseal tool for retiring a Transit key version."** It must verify each row
   before it re-seals it and never re-HMAC blindly, and it keeps its own review.

### Disposition of #4739 items 3 to 19

"At `e48a5780`" means engine PR 2565's head. A build is fresh from `main` (see *Build plan*), so
"fixed in build" means the build must do it, whether or not that head already did.

| Item | Finding (short) | Disposition |
|---|---|---|
| 3.5 | Seal checks in loops (roles, sessions, approvals) run one after another | **Fixed in build, in part:** the refusal cache (*The four answers*) makes a planted row pay its Transit calls once per 60-second window rather than on every scan. **Kept:** the checks still run one after another; bounded concurrency waits on a measurement. |
| 3.6 | `seal_hmac` duplicates `audit_hmac`; `_transit_version` duplicates `store.py`'s `_TRANSIT_MAC_VERSION` | **Fixed in build:** one Transit-HMAC call helper in `crypto_transit.py` and one MAC-shape parser both callers import; the shared helper returns the probe's answer and each caller keeps its own rule (*The probe rule*), so the audit chain's classification does not change. |
| 3.7 | `for_cipher` special-cases `TransitCipher` with `isinstance` | **Fixed in build:** a `Cipher` method that returns the cipher's row-seal backend, or none, replaces the `sys.modules` and `isinstance` test. |
| 3.r1 | The Outage alert says Vault "did not answer" | **Fixed in build:** wording in (c) step 4. |
| 3.r2 | It says "the request was refused" outside a request | **Fixed in build:** wording in (c) step 4. |
| 3.r3 | `_key_answers` swallows the probe's exception unlogged | **Fixed in build:** the probe logs its failure at WARNING with Vault's failure text and no input (as `_probe_mac` does at `e48a5780`). |
| 3.r4 | Docstrings say any failure raises `CipherError` | **Fixed in build:** the docstrings name what can escape. |
| 3.r5 | `test_transit_row_seal.py:247` reads `caplog.text` before the redaction filter | **Fixed in build:** the assertion reads the filtered handler's output. |
| 3.r6 | A 400 on a planted seal costs a second Transit round trip, with no negative cache | **Fixed in build:** the refusal cache holds an Unverifiable answer for 60 seconds, emptied when the probe's version moves, so the probe runs once per window; an Outage is never cached, so none is misfiled. |
| 3.r7 | The same base64 line at three call sites | **Fixed in build:** with 3.6's helper. |
| 4 | Unverifiable AD map holds every diff; demotions stop revoking; no reconcile alert; page can fold into the cap | **Moot under design:** (b) ends `main`'s own set below the brake and the groups-moved set above it, writes no role, and pages every such pass under the map's uncapped subject. |
| 5 | Role delete raw-deletes map pairs of an unverifiable map | **Fixed in build:** (d) step 3 leaves an Unverifiable map untouched. |
| 6 | `provision-admin` unverifiable refusal falls to the CLI defect report | **Fixed in build, in part (corrected 2026-11-11; this cell read "Fixed in build: (c) step 3").** The service refuses `provision-admin` in its own words before any account write while any account reads Unverifiable; an Outage, and an account that first reads Unverifiable at the grant, still reach the defect report. (c) item 3's correction says what the head does. |
| 7 | Writes and the approval gate page under the request id | **Fixed in build:** (c) step 1, the stored id. |
| 8 | `directory_map_unverifiable` audited as `auth.login_failed`, weight 1 | **Fixed in build:** (e). |
| 9 | Forgery wording on unverifiable refusals; stale changelog fragment and `docs/PHI.md` lines; simplifications | **Fixed in build:** (c) step 4 wording; the docs slice rewrites the fragment and the `docs/PHI.md` recovery and seal text to this ADR; simplifications are taken where a slice touches the code. |
| 10 | Map-hold latch set before the alert, so a failed page is lost and later ones suppressed | **Moot under design:** (b) has no latch; every pass that reads a map Unverifiable pages, and the sink's re-alert throttle governs repetition. |
| 11 | Latch does not record which map, so a move between maps raises no alert | **Moot under design:** no latch, and each map pages under its own fixed subject, so a move is a new subject. |
| 12 | `RowSealError` keeps the full session token hash in `args` | **Fixed in build (designed out):** (c) step 1, `args` are `(kind, subject)`, a session's subject carrying the 12-character ref; the fixed-length input keeps the hash out of anything Transit receives; a test raises one for a session and asserts that no encoding of the token hash appears in `args`, `str()`, `repr()` or the logged traceback with its chained causes: lowercase and uppercase hex, standard and URL-safe base64 of the raw digest and of the hex string, and any 16-character run of the hex; and that the whole throttle key of *A ref is for reading* appears in none of them. |
| 13 | Web console role delete shows raw JSON on the 409 | **Fixed in build:** (d) step 6. |
| 14 | Sessions revoked before a late store refusal, with no audit row | **Fixed in build:** (d) step 2. |
| 15 | Role delete refused even when no map pair names the role | **Fixed in build:** (d) no longer refuses a delete for a seal state. |
| 16 | Unverifiable holder's `user_roles` row raw-deleted without a re-seal | **Fixed in build:** (d) step 3 leaves it untouched, granting nothing. |
| 17 | Unverifiable user row still audits `auth.login_failed`, weight 1 | **Fixed in build:** (e). |
| 18a | Prose on what the scope-map hold revokes | **Moot under design:** there is no hold; (b)'s prose replaces it. |
| 18b | Closed lists of `ad_reconcile_aborted` sources and reasons | **Fixed in build:** the prose says "at least", per CLAUDE.md section 11 (SDS-3.6). |
| 18c | The split audit action | **Fixed in build:** (e) uses one action for every seal-state sign-in refusal. |
| 18d | The duplicate map check (service and store) | **Moot under design:** (d) no longer refuses a delete; the service read chooses what to revoke, and the store's re-check inside its transaction (step 5) leaves a row that turned Unverifiable untouched. |
| 18e | A latent format-string hazard | **Fixed in build:** refusal texts that embed the recovery constant are not passed through `str.format`; only the username is substituted. |
| 19 | Two `tests/test_user_seal.py` loader-census failures: the census expects `_verified`, the head reads through `_verified_checked` | **Fixed in build, with the test unchanged:** `_verified` stays the only user loader and returns the cause itself, so the census holds as written. |

No item from 10 to 17 is kept, so none needs an owner ruling to keep it. The answers they rest on,
(b) to (e), need the ruling the Status line names.

### The duplicate question

#6357 ("Under the vault_transit cipher, authz_root would return None ...") is a **duplicate** of
#4350 as #4350's note of 2026-10-26 widened it (no row seals at all under `vault_transit`), and
both are #2592's Transit limb. #6357 adds one point neither states: no posture entry says that
`vault_transit` runs without row seals. That point is **moot once slice 1 lands**, since seals then
exist; if the build is not dispatched, it is a small build of its own (a `security_loosenings()`
entry while the provider has no sealer). The recommendation is to close #6357 as a duplicate of
#4350 carrying that point, and to close #4350 with #2592's Transit limb when the build merges.

## Open findings carried to the build

Two code reviews after the ruling found these against this text. **Every one is unverified by
the reviewer** (both tags read `dedup (no verify)`), and none is fixed here. The build resolves
each against the code with a test. Any resolution that would change what a ruled control refuses,
revokes, pages or audits goes back to the owner before it merges.

From round-2e3dae12a8 (against `9bc5d7e5f4`, this text's base):

1. A failing row's PRESENT read, or its hold, resets its strikes to 0 under `main`'s rules, so a
   writer who points a disabled account's failing row at an enabled entry keeps it from reaching
   the threshold. Unverified by the reviewer.
2. A failing row's candidacy and its strikes' pruning read its raw provider, disabled and session
   fields, which the writer controls, so one edit can drop it and erase its strikes; a resolution
   that keeps them must respect `reconcile.LEDGER_MAX`, whose prune evicts the lowest counts first
   (round-ec34860473). Unverified by the reviewer.
3. Ruling 2's note names two of at least five things `main` records on a Forged-map trip (also the
   breaker standing, the breaker alert and the episode) and not that, below the thresholds, the
   pass confirms no account; the body's "there the step-1 set trips" omits "past both thresholds".
   Unverified by the reviewer.
4. The hold-escape residual is narrower than its trigger: a wave goes unheld whenever at most one
   verified account is undetermined beside readable ones (or none is), however few rows fail, not
   only "where most rows fail at once" (round-ec34860473 agrees). Unverified by the reviewer.
5. After the global epoch is raised first, a per-account owed raise in `revoke_all_sessions`
   protects nothing (`session_epochs_current` already refuses every older session) and locks the
   account's fresh sign-ins out until a retry lands. Unverified by the reviewer.
6. The digest window does not close on the first untripped verified pass: a pass probes at most
   `ad_session_recheck_max_users`, and an account that signs in while a map does not hold gets no
   digest; a directory sign-in under verified maps also writes one (round-ec34860473). Unverified
   by the reviewer.
7. "The per-map page replaces both" overclaims: a page is not a durable audit row, and the map's
   integrity audit row is under the per-key report throttle, so not every pass leaves one.
   Unverified by the reviewer.
8. The retry does not say a retry deletes the owed row first and raises only if that delete
   removed it, under the write lock, so two engine shards can both raise one owed epoch.
   Unverified by the reviewer.
9. The slice 3 tests do not cover the hold-or-strike rule for a failing UNDETERMINED row, its
   absence from `_reconcile_outcomes`, `probed` and the held count, or a failing DISABLED row on a
   held pass. Unverified by the reviewer.
10. "Two planted rows" understates the hold attack: one planted row beside one genuine
    undetermined account reaches `u` = 2; the test pins only two. Unverified by the reviewer.
11. A permanently failing planted row is revoked and gets an owed raise that never lands, retried
    every 30 seconds forever, where `main`'s `_bump_session_epoch` skips the raise for a failing
    row. Unverified by the reviewer.
12. *Consequences*, Negative, names only a mass change to unmapped groups as a step-2 trip cause
    and not the CLI owed-raise lockout. Unverified by the reviewer.
13. The #5091 fact is stated twice: the `revoke_all_sessions` bullet lists as the build's what the
    retry paragraph says `main` already does. Unverified by the reviewer.
14. Ruling 4 repeats itself ("refusing ... until ... lands; sessions stay refused meanwhile") and
    narrows the retrier to a long-running engine process, while the body runs it in every process
    that opens the store. Unverified by the reviewer.

From round-ec34860473 (against `f3d1aceae1`), those that still apply to this text:

15. A failing UNDETERMINED row the verified hold withholds has no stated place in the
    `auth.ad_reconcile_held` count or alert, so a withheld revocation could leave no record.
    Unverified by the reviewer.
16. `_bump_session_epoch` on `main` catches only `RowSealError`, and (c) makes
    `RowSealUnverifiableError` not one; the catch census does not list it, so an Unverifiable row
    could roll a revoke back against ruling 4. Unverified by the reviewer.
17. A verified account whose row turns Unverifiable leaves the candidate set
    `_forfeit_clears_on_attrition` reads, forfeiting the breaker, hold and referral clears until
    restart. Unverified by the reviewer.
18. `revoke_all_sessions` still attempts a sealed per-account raise for every account, one Transit
    round trip each inside the writer transaction, so a Vault Outage holds the writer lock (and
    every ingress ACK) for one timeout per account. Unverified by the reviewer.

## Build plan

A fresh branch from `main`. PR 2565's branch is a reference only, 217 commits behind; nothing is
cherry-picked wholesale. Slices 1 to 4 merge together in one pull request: slice 1 alone would
read an unverifiable map as a failed one, which is (b)'s rejected read-as-empty path. Every slice
is fail-closed on its own head.

| Slice | What | Paths | Tests |
|---|---|---|---|
| 1 | The Transit sealer and the four answers; async seal seams on every backend; the start probe; `RowSealError(kind, subject)` and its sibling `RowSealUnverifiableError` with the catch census of (c) step 2; the key id and the retired Transit key path; the sealed empty map; the owed epoch raise and its retry task; the required `transit/verify` capability | `store/row_seal.py`, `store/crypto_transit.py`, `store/crypto.py`, `store/store.py`, `store/postgres.py`, `store/sqlserver.py`, `store/base.py`, `pipeline/engine.py`, `api/app.py`, `privilege_check.py`, `scripts/security/crypto_inventory_check.py` | new `tests/test_transit_row_seal.py` and `tests/_transit_seal_fake.py`; the seal contracts (`tests/_*_seal_contract.py`); `test_row_seal.py`, `test_crypto_transit.py`, `test_postgres_store.py`, `test_sqlserver_transit_row_seal.py`; item 12's args test; the census test; a user row under a listed retired key accepted and a session under one ended quietly; `rotate-key` still refused under Transit; a sealed empty map that fails; `revoke_all_sessions` with one Unverifiable row still ends every session; an `hmac` Outage on a raise leaves the rows deleted and an owed raise that refuses the account's sessions until the retry lands; "sign out everywhere else" ends the kept session while the raise is owed |
| 2 | Service loaders and reporting: the unverifiable action, the refusal cache, subjects with the digest suffix and the cap keyed by the whole id, the map exemption, Unverifiable as not-counting in other-row readers, the sign-in refusals and the dummy `verify` of (e), the CLI mapping and the catch-site audit of (c) step 3 | `auth/service.py`, `pipeline/alerts.py`, `pipeline/security_signals.py`, `cli_common.py`, `api/auth_routes.py`, `api/approvals.py` | `test_user_seal.py` (run unchanged, item 19), `test_session_seal.py`, `test_role_seal.py`, `test_approval_seal.py`, `test_api_auth.py`, `test_security_signals.py`, `test_provision_first_administrator.py` |
| 3 | AD sign-in deny, the group digest, the reconciler's two-step end-sessions rule under the brake, the failing-row strikes, the apply order, the Vault-wide Outage slug with its audit row and clear, the certificate refusal and the map paging of (b) | `auth/service.py`, `auth/reconcile.py` (the two steps), `store/store.py`, `store/postgres.py`, `store/sqlserver.py` (the `directory_groups_digest` column, inside the user seal), `pipeline/alerts.py`, `api/app.py` (lifespan paging) | `test_ad_session_reconcile.py`, `test_mfa_directory_recheck.py`, `test_reauth_directory_demotion.py`, and new cases: a planted unverifiable map ends the session of an account whose groups moved and leaves one whose groups did not; an account with no digest counts as moved; below the thresholds a planted map (Unverifiable, Forged, and an empty map whose seal fails) ends every role holder's session; past them step 1 trips, step 2 ends the groups-moved sessions and the offboardings, and a step-2 trip applies nothing; a failing user row toggled around passes is still probed and its DISABLED strikes accrue; a map-row Outage takes step 2 alone; a map save with one Outage user row writes the map and still ends every listed session; inserted failing rows neither trip nor dilute the brake, rank after verified candidates, and are not revoked on a tripped pass; two planted failing UNDETERMINED rows neither engage nor latch the hold on a genuine undetermined account, and a failing row read PRESENT does not loosen it; a retired-key verify refused with 403 reads Unverifiable while the active probe works; a pass where a map did not hold confirms nothing; no digest is written on a tripped or unverified pass; a role-row Outage mid-pass leaves that account's sessions ended and the later accounts processed; a map-row Outage still ends the groups-moved sessions; a Forged map writes no role; a tripped pass writes no rename; a step-1 trip is not recorded as a trip; a map save ends a Forged or Unverifiable account's sessions; `seal_unavailable` is `judged_nothing`, writes its audit row, pages under its own source and is cleared by `seal_clear`; a retired-key seal Vault refuses reads Unverifiable; a Vault-wide Outage aborts under `seal_unavailable`; the certificate leg refuses on an unverifiable map; a forged map pages under its own subject; two consecutive passes each page the map; a move between maps pages under the other subject |
| 4 | Role delete and map edits of (d), the console 409 | `auth/service.py`, `store/store.py`, `store/postgres.py`, `store/sqlserver.py`, `messagefoundry_webconsole/routes/admin.py` | new cases for items 14, 15 and 16, a delete with an Unverifiable holder and map that leaves both rows untouched and their references granting nothing, the retired role deleted by the last verified write, an edit of a retired role refused, and the SQL Server case where only the map names the role; the web console suite under `packaging/messagefoundry-webconsole/tests` |
| 5 | Docs, in the same pull request | `docs/PHI.md`, `docs/SECURITY.md` (including the one-Transit-key-per-store guidance until #3411), the changelog fragment | the doc tests that pin those files |

No step is met by loosening an existing check or test. The hosted PostgreSQL, SQL Server and
`windows-service-smoke` legs must be read on the build's head.

## Consequences

**Positive.** An unverifiable seal, which a database writer can produce at will, grants nothing a
forged one does not: it denies, audits and pages. (It counts 0 toward the sign-in burst where a
Forged row counts 1, (e); the guesses it hides cannot succeed.) A map that does not hold revokes
everything `main` revokes below the brake and more above it, the brake is unchanged, and no
session end rolls back on a Transit fault. Each refusal is audited under its true cause.

A correction, added 2026-11-11: "Each refusal is audited under its true cause" does not hold on at
least three open paths, each failing closed; *Open audit gaps, a correction added 2026-11-11*, in
(c), names them.

A correction, added 2026-11-11: "it denies, audits and pages" does not hold on at least the paths
*Open audit gaps, a correction added 2026-11-11*, and its extension, in (c), names.

**Negative.** Offboarding still freezes when step 2 of (b) trips, which a mass change to unmapped
groups can cause, and when Vault is down everywhere (when no request is served either). Below the
thresholds an Unverifiable map, a lag included, signs out every directory role holder. A Vault fault refuses directory sign-in, and "sign out everywhere else" during one signs the
caller out too. A genuine row sealed under a version not yet on the answering node
is denied for the lag. Until the verify-then-reseal tool (item 2) exists, no row can be carried
across a version retirement, so an operator must not raise `min_decryption_version` on the audit
key while rows are sealed under the versions it would retire. Read-modify-write writes hold the
writer lock across a Transit call until item 1's row is built. Two stores sharing a Transit key
accept each other's rows until #3411.

**Neutral, and what changes off `vault_transit`.** The local sealer never answers Unverifiable or
Outage, so (a) and (e) change nothing under another cipher. At least these do change for every
cipher: `RowSealError`'s arguments and the subject bounding (c), the audit of every revocation on a
role delete and the retired role state (d), the Forged map's two-step rule, the failing-row
probe, the apply order, the owed epoch raise, the sealed empty map, the retired Transit key path, a Forged map's own page
subject and the group digest column (b), the narrowing-write
session ends (c), the `Cipher`-level sealer hook (item 3.7), the refusal cache, and the cause-keyed
throttles keyed by the whole stored id. A reviewer of a
local-cipher store reads those call sites.
