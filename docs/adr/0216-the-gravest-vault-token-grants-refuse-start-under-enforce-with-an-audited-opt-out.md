<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors -->

# 0216 — The gravest Vault token grants refuse start under enforce, with an audited opt-out

- **Status:** Proposed (2026-10-30) -- built as slice A of vault BACKLOG #2903. Its basis is the
  owner ruling of 2026-10-04 (17:06:09Z UTC) recorded on that row; merging records it as Proposed and
  accepts nothing.
- **Date:** 2026-10-30
- **Related:** vault BACKLOG #2903 (this change), #305 (its parent), #2851 (the providers no longer
  fall back to `VAULT_TOKEN`), ASVS 13.2.2 ·
  [ADR 0199](0199-an-over-granted-store-login-refuses-start-under-enforce-with-an-audited-opt-out.md)
  (the store login's refusal, whose shape this follows) ·
  [ADR 0148](0148-phi-default-posture-and-an-explicit-security-enforcement-level.md) (the
  `[security].enforcement` dial) ·
  [ADR 0140](0140-two-acknowledged-production-phi-no-loosen-carve-outs-single-factor-admin-at-exposure-keyless-phi-in-production.md)
  (the acknowledged opt-out shape)

---

## Context

`messagefoundry check-privileges` probes each Vault token the engine uses: a token self-lookup for
its policies, then one capabilities read for the paths the engine calls and the administrative paths
it never calls (`messagefoundry/privilege_probes.py`). `messagefoundry/privilege_check.py` judges the
reading. Until this change `serve` never ran that probe: `privilege_probes` was imported at run time
only inside the command. So on a first deployment a Vault token holding the root policy or the right
to export the store key would have started with no warning, no audit row and no refusal.

The store login has had a startup preflight since BACKLOG #1008, and ADR 0199 made an over-grant
there refuse start under `enforce`. The `serve_verdict` docstring left whether a Vault over-grant
should refuse "to its own change". This is that change.

**The owner ruled on 2026-10-04 (17:06:09Z UTC), in these terms:** *"Gravest grants only"* --
*"Root policy, admin paths and Transit key control refuse by default, with an audited opt-out.
Everything else warns, alerts and audits."* That selection replaced an earlier one the same day
(17:01:13Z) that would have refused on any over-grant. The declined options were *"Any over-grant, as
picked"* and *"Any over-grant, fix probe first"*. An adversarial review that day found the coded
over-grant definition is a report definition and too wide for a start refusal: one token shared by
two hops, and an extra capability beside the one the engine needs, are ordinary setups.

## Decision

**The over-grant reasons `vault_hop` reports fall in two classes.**

- **The refusing class:** the `root` policy; any capability but `deny` on an administrative path the
  probe asks about. Those paths are `VAULT_ADMIN_PATHS`, a write of each policy the token carries
  (so a token able to rewrite its own policy is caught), and each Transit key's `config`, `rotate`,
  `export` and `backup` paths. `HopPrivilege.refusing` carries these reasons.
- **The warning class:** every other over-grant the probe reports. At least these three are in it:
  one token serving two hops; an extra capability on a path the engine calls; and a policy name that
  is not plain printable ASCII, which the probe cannot tell from root by reading it, so it cannot
  judge rather than having seen root.

**`vault_preflight_outcome` in `privilege_check.py` states the decision once.** The startup
preflight and `check-privileges` both call it, and it returns the store preflight's own
`PreflightOutcome`.

| Finding | `enforcement` | `allow_over_granted_vault_token` | Outcome |
|---|---|---|---|
| none (clean, or no Vault consumer) | any | any | start |
| refusing class | `warn` | any | warn and start |
| refusing class | `enforce` | `false` | **refuse** |
| refusing class | `enforce` | `true` | start, audited |
| warning class only | any | any | warn and start |
| unobservable: a network failure, a timeout or a 403 | any | any | warn and start |
| probe failed for any other reason | `warn` | any | warn and start |
| probe failed for any other reason | `enforce` | any | **refuse** |

**Only a network failure, a timeout or a 403 is an unobservable probe in the ruling's sense.**
`excused_failure` in `privilege_probes.py` names them, by class; its docstring lists the classes.
It is not every `OSError`: a malformed address or header, a missing CA file and a TLS verification
failure are configuration. Any other failure left the token unjudged for a reason the ruling does
not excuse. At least these are in that class: a `TypeError` or `AttributeError` after an hvac
rename or signature drift, an engine refusal such as an unset token variable, another Vault error
status, and an answer that names no capabilities for a path. The hop names each in `unexcused`,
whether the probe caught it or raised it, and under `enforce` `vault_preflight_outcome` refuses on
one. The opt-out does not lift that refusal: it accepts a grant that was seen, and this token was
never fully read. `check-privileges` names such a failure after its verdict rather than in it,
because its own run may meet one `serve`'s does not, such as an unset key name. A
catch-all that read every failure as unobservable would have let a code defect start an enforcing
instance on a root token, with nothing but the exception's type in the log.

**The preflight runs at every `serve` start**, in `messagefoundry/vault_preflight.py`, called from
the managed lifespan in `api/app.py` after the store privilege preflight and before any listener
binds, with the same teardown on a refusal. It names the consumers from the resolved service
settings (`vault_consumers`), probes each through `probe_vault` -- a client from the provider's own
constructor, the token and address read from the provider's own sources, the instance hop posture
and the hop's revocation attestation -- and runs the probe off the event loop. Since BACKLOG #2851
the providers refuse an unset `MEFOR_*_VAULT_TOKEN` rather than fall back to `VAULT_TOKEN`, so the
probe reads the token from the source the provider reads, and the row's first closing point needs no
change of its own. The probe reads it again rather than sharing the provider's client, so a token
replaced between the store open and the probe is the one judged. Each probed hop writes
one `vault_privilege_preflight` audit row, best effort, before any refusal. With no Vault consumer
configured nothing is probed and no row is written.

**The opt-out is `[security].allow_over_granted_vault_token`.** It follows
`allow_over_granted_store_principal`: a `[security]` acknowledgment switch, default `false`, read
directly by the serve lifespan. When it lets a token start, the preflight logs a WARNING line that
starts `AUDIT:` and names the switch, the audit row carries `over_grant_accepted: true` beside
`refused: false`, and `security_loosenings()` names it, so `GET /security/posture` shows it. It lifts
that one refusal and nothing else.

**`check-privileges` prints what serve would do.** Its `serve:` line now refuses on a Vault hop in
the refusing class, names an accepted one, and says a warning-class finding does not refuse. Its exit
codes are unchanged: an over-grant of either class exits 3.

## Consequences

- **A Vault token holding the root policy or an administrative grant no longer starts under the
  shipped defaults.** A Vault dev server's root token is the common case. The cost of this breaking
  change is currently zero, because MessageFoundry is a not-deployed beta with no running instance.
  The fix is to reduce the token's policy, set the opt-out, or set `enforcement = warn`.
- **It is the third recorded exception to the scoping rule "a new refusal fires only on a new
  opt-in"** (`docs/CONFIGURATION.md`, on `require_memory_encryption_declaration`), beside the ADR 0140
  amendment and ADR 0199. It rests on the 2026-10-04 ruling. None of the three generalises.
- **`serve` makes two read-only Vault calls per token at every start**: the self-lookup and the
  capabilities read, both in Vault's `default` policy. A token made with `-no-default-policy` reads
  as unobservable at every start unless its policy grants the two paths, and that only warns,
  because Vault answers it with a 403.
- **An unset token variable, or a Vault error status other than 403, such as a sealed Vault's
  503, refuses an enforcing start at the preflight.** None is a network failure, a timeout or a
  403. Neither was measured against a live Vault or a connector-secret hop that resolves its
  secrets later; under `warn` both still only warn.
- **The probe's limits are unchanged and are not fixed here.** It asks about exact paths only, so a
  wildcard grant such as `secret/data/*` would read clean. Neither limit, nor the classes, was
  measured against a live Vault.
- **Two more limits follow from the ruling and the seam, and are stated rather than fixed.** A
  token whose policy denies the probe's two paths reads as unobservable, which only warns by the
  ruling, so it never refuses however wide its other grants are. And the probe runs at start only:
  a token replaced in the secrets directory after start is used by the provider and not judged
  until the next start.
- **Not built in this slice: the alert.** The ruling says a warning-class finding warns, alerts and
  audits. This slice warns and audits. The alert, with an inverse that resolves it on a clean start
  as `store_privilege_clean` does for the store, needs a new event type in the notifier and is the
  row's remaining slice. Amendment A below builds it.

## Alternatives considered

- **Refuse on any over-grant** (the 17:01:13Z selection, and *"Any over-grant, as picked"*).
  Rejected by the owner's later selection: it would refuse a token shared by two hops, or one with
  `list` beside `read`, which are ordinary setups.
- **Refuse on any over-grant once the probe is fixed** (*"Any over-grant, fix probe first"*).
  Declined by the owner; the tiered scope does not wait on the probe.
- **Reuse `allow_over_granted_store_principal` for Vault.** Rejected: a store login and a Vault token
  are different credentials with different remedies, and one switch would accept both when an
  operator meant one.
- **A new outcome type for Vault.** Rejected: the store preflight's `PreflightOutcome` already names
  the four outcomes, and one type keeps the two read-outs alike.

## Amendment A (2026-11-06): the alert, with its auto-resolving inverse

Slice B of vault BACKLOG #2903, the ruling's "warns, alerts and audits". Status unchanged:
Proposed. The preflight now takes the same alert sink the store preflight takes, and `serve` passes
it the notifier, or the logging sink when no notifier is configured.

- **Every finding alerts.** A hop that is over-granted, in either class, or that could not be read
  raises `vault_privilege_warning`, before any refusal, so a refused start still pages, and a grant
  the opt-out accepts still pages. This follows the store's `store_privilege_warning`, which also
  fires on its refusing arm. The payload is the finding, the count of refusing-class grants (only
  on an over-grant, since an unread token counted nothing) and the hop's detail with control
  characters escaped. Nothing about the token is in it.
- **A clean read can resolve it.** A hop read clean raises `vault_privilege_clean`, which pages
  nobody and can resolve the open warning for the same subject through the ADR 0044 auto-resolve
  map, fenced as the
  [ADR 0044 vault BACKLOG #4916 amendment](0044-operator-alert-state.md#amendment-2026-11-09----an-auto-resolve-is-fenced-to-the-raises-it-speaks-for-backlog-4916)
  states; [SECURITY.md](../SECURITY.md#each-backend-hops-least-privilege-the-engine-probes-the-store-vault-and-ldap),
  *A warning still open after a clean start*, says what to do with one.
- **The subject is the hop**, `vault:store` or `vault:secrets`. Keying it by the token's policies
  was rejected: the usual fix is a new token with other policies, and its clean start would never
  resolve the old warning. The cost, stated rather than fixed: engine processes that share one
  store share each hop's alert, so one process's clean start can resolve a warning another raised
  on a different token, under the same conditions; a warning still open after a clean start may
  be a live finding on another process. Each start's audit row still records its own reading,
  though not which process wrote it. CORRECTED 2026-11-10: this bullet and the one above said a
  clean start resolves the warning, with no conditions, which the logging sink made false when
  they were written; the vault BACKLOG #4916 fence, added 2026-11-09, adds a condition. The
  audit-row sentence read "records every process's own reading", corrected the same day.
- **Best effort.** A sink that raises is logged and never masks the finding, the audit row or the
  refusal.

## Amendment B (2026-12-01): the connector-secret token's grants on the store's paths can refuse

Vault BACKLOG #4851. Status unchanged: Proposed. The Lander decided the change under the owner's
delegation of 2026-12-01 (US Central), after an adversarial review; the question asked and the
owner's answer are in decision record d20261202T053010258-eb19bb. That is a delegated decision,
not an owner ruling. It tightens: it refuses a grant the owner's 2026-10-04 line *"Everything else
warns, alerts and audits."* puts in the warning class. The operator-facing statement is
[SECURITY.md](../SECURITY.md#each-backend-hops-least-privilege-the-engine-probes-the-store-vault-and-ldap);
this amendment records the decision.

- **The connector-secret token's grants on the store's paths can refuse.** The check is one way:
  the connector-secret token is asked about the paths the store hop calls
  (`privilege_probes._store_paths`), and `privilege_check.vault_admin_paths` adds those keys'
  control and export paths; the store token is never asked about the connector-secret paths. It
  runs only when the two Vault addresses compare equal under `privilege_probes._same_vault`, which
  ignores the case of the scheme and host and a trailing slash and resolves nothing, so two names
  for one server read as two and the store's paths go unasked. `privilege_check.vault_hop` judges
  a grant found on such a path (`reading.other_paths`). On a Transit key's own path, only the
  grants that create, rewrite or delete the key refuse, and any other grant there warns. On any
  other such path, any grant but read or list refuses, so a capability string nobody recognises
  fails closed. The example is a connector-secret token holding update on the store hop's Transit
  decrypt path: it now refuses a start under `enforce`, unless
  `[security].allow_over_granted_vault_token` accepts it (audited), as the gravest grants do. It
  still only warns in at least these cases: read or list on such a path; a path the other hop
  calls when both hops hold this same token, which the shared-token check reports; and a non-key
  grant while whether the other hop holds this same token is unknown. Unknown means either reading
  carries no token reference (`privilege_check.vault_hops`), at least when a token is unset, a
  client could not be built, or a probe raised or could not start its thread.
- **Serve still waits for each probe to finish.** The probes now run side by side, each on a
  thread of its own off the event loop. A start cancelled while one runs does not wait on its
  thread, which runs on and may go on calling Vault with the token until the probe ends. A limit on the whole wait, after which a probe still running would read as a timeout and
  only warn, was considered and declined: decided by the Lander under the owner's delegation of
  2026-11-29, decision record d20261202T202356290-48e563, which supersedes the probe-wait half of
  d20261202T053010258-eb19bb. Such a limit would have turned a probe slow for a reason the Decision
  does not excuse, a code defect or a hung read of the token file among them, into a warning, and
  a slow probe on a token holding root into a pass under `enforce`. So, as before this amendment,
  the preflight's own clock never turns a probe into a reading; a request the Vault client's
  timeout ends still reads as a timeout, which only warns. So declining the limit does not stop a
  token holding root from starting under `enforce` when the client's timeout ends its probe. Only the Vault client's own per-request
  timeouts end a request, as they do for the store open, and they do not end everything: at least
  a reply that trickles in, or a hung read of the token file holds the start for as long as it
  lasts. A name lookup the resolver gives up on is a network failure, which only warns.

The same PR also added to the refusing set this ADR's Decision lists, at least the grants that
create, rewrite or delete the hop's own Transit key, more Transit key administration paths and more
administrative paths. They were judged to fit the ruling's *"Root policy, admin paths and Transit
key control"*; `privilege_check.VAULT_REFUSING_CLASS` states the class once. The Decision's
warning-class example *"an extra capability on a path the engine calls"* no longer covers a grant
that creates, rewrites or deletes the hop's own Transit key: that grant refuses.

Undo for the cross-hop refusal: judge the non-key cross-hop grant as a warning. Before this amendment the
connector-secret token was never asked about the store hop's paths, so the undo makes a new warning
rather than restoring an earlier state, and leaves the unknown-sharing downgrade with nothing to
soften.
