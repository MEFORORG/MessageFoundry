# ADR 0029 — Email (SMTP-send) outbound destination

- **Status:** Accepted (2026-06-27, built — PR #618)  <!-- Proposed (no code yet) → Accepted (build may start) → Superseded by NNNN / Rejected -->
- **Date:** 2026-06-27
- **Consumes:** the pre-**Reserved** [docs/adr/README.md](README.md) row for **BACKLOG #23** ("Email/SMTP
  destination — **reserved** (#23); not yet authored"). The number was **earmarked `0024` in the original
  plan** before [ADR 0024](0024-smart-backend-services-token-provider.md) (SMART Backend Services) claimed
  it; `0029` is this ADR's settled number (the coordinator owns the registry — this ADR does **not** edit
  the README row).
- **Related:** BACKLOG #23 · [ADR 0001](0001-staged-pipeline-architecture.md) (staged queue + the
  at-least-once / count-and-log invariants an SMTP send must respect) ·
  [ADR 0022](0022-fhir-resource-codec-rest-client.md) (the **first non-HL7, stdlib-only HTTP destination** —
  the structural template `RestDestination` sets for a new outbound) ·
  [ADR 0024](0024-smart-backend-services-token-provider.md) (the SMART token provider — a **structural**
  template for a future XOAUTH2 credential provider, **not** a drop-in: it mints a *signed JWT*, not an
  OAuth bearer for IMAP/SMTP) · [ADR 0007](0007-gui-manageable-connections-toml.md) (transport-config-as-data
  — the EMAIL connector's settings are hand-/GUI-editable) ·
  [CLAUDE.md](../../CLAUDE.md) §2 (reliability / at-least-once; transforms pure, side effects in transports),
  §4 (pluggable connector registry), §7 (no ad-hoc deps), §9 ([PHI.md](../PHI.md)) ·
  [`transports/base.py`](../../messagefoundry/transports/base.py) `DestinationConnector` / `DeliveryError` /
  `register_destination` / `TestNotSupportedError` ·
  [`transports/rest.py`](../../messagefoundry/transports/rest.py) `RestDestination` (mirror) ·
  [`transports/smart.py`](../../messagefoundry/transports/smart.py) `SmartBackendTokenProvider` (Phase-2
  structural template only) ·
  [`pipeline/alert_sinks.py`](../../messagefoundry/pipeline/alert_sinks.py) `send_plain_email` (the stdlib
  `smtplib`/`email` logic to lift) ·
  [`config/settings.py`](../../messagefoundry/config/settings.py) `EgressSettings` (the new `allowed_smtp`
  arm) · [`config/models.py`](../../messagefoundry/config/models.py) `ConnectorType` (the new `EMAIL` member) ·
  [`pipeline/wiring_runner.py`](../../messagefoundry/pipeline/wiring_runner.py) `check_egress_allowed` /
  `_allowlist_for` (the fail-closed gate the new arm plugs into).

---

## Amendment 2026-10-27: a login never crosses an unauthenticated `[alerts]` hop

The 2026-08-02 amendment below says `[security].allow_unverified_alert_smtp_tls` lets an enforcing
instance start with an `[alerts]` hop that does not authenticate the relay. That switch also let the
SMTP AUTH password cross such a hop. It no longer does.

- With `[alerts].email_username` set, `email_use_tls = false` or `email_tls_verify = false` is
  refused when settings load, at every posture, with no escape. An empty username counts, because
  the sender runs AUTH whenever a username is set.
- The switch still permits an unauthenticated hop with **no** login, at the serve gate, with its
  AUDIT line. Alert bodies and notice email still cross that hop.
- The refusal lives in `AlertsSettings`, not the serve gate. The section alone decides the shape,
  so `serve`, `check`, a reload and every CLI command that loads settings refuse it the same way.

This matches the EMAIL and DIRECT connectors, which refuse a credential over such a hop with no
escape. The batch 342 Manager decided it on 2026-10-26, under the owner's driver rule, after an
adversarial review affirmed it. [vault BACKLOG #3533](../BACKLOG.md) item 3 records it.

---

## Amendment 2026-10-10: the sender's domain is gated by the same list

The 2026-10-02 amendment below left one question open: should `[egress].allowed_recipient_domains`
gate the sender's domain? The batch 290 Manager answered yes on 2026-10-10, under the owner's
standing rule for such decisions, after an adversarial review upheld it. The owner may overturn it.
[vault BACKLOG #2912](../BACKLOG.md) records the question.

- **Why.** The sender is `MAIL FROM`, so bounces and replies go to its mailbox. A bounce can carry
  the message body. The connection's author chooses that mailbox. That author holds `config:deploy`
  or `code:edit`, which is a different permission from the `service:configure` that sets
  `[egress]`. The author can also cause a bounce on purpose, for example by naming a recipient that
  does not exist. An ungated sender would therefore route the body around the recipient gate.
- **No new setting.** A separate sender list was rejected. Allowing a domain as a sender is as
  strong as allowing it as a recipient, since either way the body can reach that domain. So the one
  list gates both.
- **How.** `check_egress_allowed` checks the sender after the recipients, for every EMAIL
  destination. It applies the address rule, then requires the domain after the last `@` to match a
  listed entry exactly, without regard to ASCII case. A subdomain needs its own entry, and an empty
  list refuses the destination. The refusal names the domain, never the full address. Construction
  applies only the address rule to the sender, not the domain check. So the domain is gated where
  `build_destination` runs the check, at load, reload and start, and a build path that skipped that
  check would not gate it.
- **Out of scope.** The `[alerts]` sink and the per-user security notifier keep an ungated sender
  domain. [ADR 0127](0127-operator-editable-alert-email-templates-with-a-non-phi-variable-allowlist.md)
  limits only the operator-editable alert templates to fields with no PHI, and neither the sink
  nor the notifier has a message-body field. The default alert body still carries free-text
  detail (the [PHI.md logging inventory](../PHI.md#logging-inventory-1611--1623) rows for the
  `[alerts]` transports; corrected 2026-11-10, BACKLOG #5021: this read *"limits alert mail to
  fields with no PHI"*). *(Note 2026-11-10: that retired claim was the reason given for this
  decline, and it is false in the shipped code. The decline is to be re-checked against the
  off-box alert key allowlist once that is built. That re-check is a Manager decision, not part
  of the owner ruling of 2026-11-09 on the allowlist;
  [ADR 0173](0173-tls-peer-revocation-checking-and-ocsp-stapling-across-terminating-and-originating-surfaces.md)'s
  note of 2026-11-10 records both and which part each holds. The owner has since accepted the
  risk of keeping this decline until that allowlist is built, in a record that orders the
  re-check as a step on the allowlist's row (decision record `d20261110T123520455-794670`,
  2026-11-10; BACKLOG #8194 item 12).)* DIRECT stays out too: its bounces carry ciphertext
  ([ADR 0085](0085-direct-hisp-smime-connector.md)).
- **If the sender becomes per-message.** Today it is a connection setting, so the check runs at
  load, reload and start. A sender chosen per message would need the check at send time.

## Amendment 2026-10-02: the recipients are gated, by domain, and the gate is deny-by-default

D4 below gates the SMTP **host** and nothing else. That bounds the relay hop, not where the mail goes:
a listed relay forwards to whatever address `recipients` names, so a typing mistake in that list would
send the Handler's body outside the organisation through a permitted relay.
[vault BACKLOG #2616](../BACKLOG.md) adds a second EMAIL arm to the same check.

- **`[egress].allowed_recipient_domains: list[str] = []`** in `EgressSettings`, wired into `_split_list`
  (`MEFOR_EGRESS_ALLOWED_RECIPIENT_DOMAINS=a.example,b.example`). Each entry is a bare domain. A
  validator lowercases each entry at load and refuses one that could never match, such as an address,
  a URL, a port, a wildcard, an IP address or a leading-dot suffix.
- **`check_egress_allowed` runs it for every EMAIL destination**, after the host arm. It reads the
  addresses through the transport's own `envelope_recipients`: the entries are joined into one `To:`
  header and parsed with the stdlib address parser, so an entry holding two addresses yields two. Every address must have a domain
  that matches a listed entry exactly, without regard to ASCII case. A subdomain needs its own entry.
  The rule runs on the addresses the parser extracts, so a display name or comment in the setting
  is dropped rather than refused; the `To:` header is built from the checked list too. An entry
  holding a line break or other control character is refused before parsing, because the parser
  would drop a bare CR or LF and check an address nobody wrote (vault BACKLOG #2870). Each
  extracted address must be a plain `local@domain` that the stdlib parser reads back unchanged,
  within the RFC 5321 length limits. The local part is allowlisted, not denylisted: RFC 5322
  `atext` and dots, without `%` and `!`, which some relays route on, without `|` and `/`,
  which some servers read as pipe or file delivery, and without `=` and `?`, so no RFC 2047
  encoded word can form. A leading `-` is refused. The addresses are split with
  `email.utils.getaddresses`, which does not decode encoded words. The `To:` header is built
  from the checked strings, but `policy.default` still parses and folds it, and that step does
  decode encoded words. So construction folds the header under both send policies and refuses
  any result that is not exactly the checked list. The allowlist keeps encoded words out, and
  that comparison is the second control if the allowlist is ever widened. Construction also
  refuses a control character in `subject` or `sender`, which would otherwise fail every send. `smtplib` writes an address it cannot re-read onto the `RCPT TO`
  line raw, so a looser rule could put a mailbox there other than the one checked. The domain must
  be an ASCII host name; an internationalized domain is listed in its `xn--` form. Construction
  applies the same rule, so a build path that skipped the check still sends nothing.
- **The transport sends to the checked list.** `EmailDestination` passes the same
  `envelope_recipients` list to `send_message` as `to_addrs`, so a header added later cannot
  widen the RCPT set past what the gate saw.
- **The envelope sender got the address rule and, until 2026-10-10, not the domain list.** Bounces go to `sender`. Construction holds it to the same plain-address rule as each recipient, builds `From:` from the checked text, and passes that text to `send_message` as `from_addr`, so `smtplib` never derives `MAIL FROM` from a parse of the header (vault BACKLOG #2841). Since 2026-10-10 the list gates its domain too; the amendment above says why (vault BACKLOG #2912).
- **Deny-by-default on its own terms.** An empty list refuses every EMAIL destination, whatever
  `[security].block_unlisted_outbound` says. This is the `allowed_proxy` shape, not D4's opt-in shape: a
  permissive-when-empty recipient list would leave the gate off on exactly the default posture.
- **DIRECT is out of scope.** [ADR 0085](0085-direct-hisp-smime-connector.md) encrypts to one partner
  certificate that must chain to `trust_anchor`, so a wrong address there receives ciphertext it cannot
  read. The list does not gate it.
- **Not counted by the open-egress startup gate**, like `allowed_smtp` itself.

An `[egress].allowed_http` path prefix and an `[egress].allowed_db` database name were proposed beside
this. They are a separate, larger change and were not made here.

---

## Amendment 2026-10-04: the egress check moved, and the deny default is the model default

This ADR's text describes at least three things the old way. [vault BACKLOG #2605](../BACKLOG.md)
changed the first two; the third was already wrong when it was written.

- `check_egress_allowed` and `_allowlist_for` now live in
  [`transports/egress.py`](../../messagefoundry/transports/egress.py), not
  `pipeline/wiring_runner.py`. The Related list and D4 below name the old module.
- `EgressSettings.deny_by_default` now defaults to true, so it holds unless an operator writes
  `[security].block_unlisted_outbound = false`, and not only under `serve`. D4's "Empty list =
  unrestricted (today's opt-in default)" now holds only under that written opt-out.
- `allowed_smtp` does count toward the open-egress startup gate while
  `[security].block_unlisted_outbound` is left unset. The 2026-10-02 amendment's last bullet says the
  recipient list is not counted "like `allowed_smtp` itself". The recipient list is indeed not
  counted, but `allowed_smtp` was already counted in that state when the bullet was written. It
  stops counting only when the switch is written false.

---

## Amendment 2026-08-02 — the SMTP TLS posture this ADR describes is now VERIFIED on all three cells

D3 below says the connector takes "the same posture `send_plain_email` already takes". That sentence was
written when both cells passed **no** SSL context to `starttls()` — which meant both fell back to
`ssl._create_stdlib_context`, and that **is** `ssl._create_unverified_context` (`CERT_NONE`,
`check_hostname=False`). So "STARTTLS by default" was, for the whole life of this ADR, encryption without
authentication: an on-path attacker presenting any certificate read the Handler payload and the SMTP
credential.

[BACKLOG #323](../BACKLOG.md) closed that in two steps, and the sentence is true again — but for a
different reason than it was written for:

- **Layers 1–2 (PR #132)** gave `EmailDestination` / `DirectDestination` an explicit verifying context
  from `tls_policy.build_smtp_tls_context()`, with per-connection `tls_verify` / `tls_ca_file` /
  `tls_check_hostname`, refused against the **clamped** `weakened_tls_escape_permitted_here()`.
- **Layer 3** gave the `[alerts]` cell the same factory, from `[alerts].email_tls_verify` /
  `email_tls_ca_file`. That cell is gated differently on purpose: it is constructed outside
  `build_check_registry`'s `active_hop_posture` scope, where the connectors' clamp reads a `None` posture
  and degrades to the *unclamped* escape — i.e. would provide no refusal at all. It is therefore governed
  by a `[security].allow_unverified_alert_smtp_tls` **acknowledgment switch at the serve gate**, which
  refuses an enforcing PHI instance whose alert hop does not authenticate the relay.

**D3's escape wording is also narrower than it reads.** It names `insecure_tls_allowed()` for the
cleartext arm; that raw call was replaced by the clamped reader in both connectors, and the `[alerts]`
cell never consulted either — its cleartext arm was ungated until layer 3's serve gate covered it.

---

## Context

MessageFoundry has no email transport. A common integration ask — "fan a result/alert out as an email to a
clinician or a partner inbox", "deliver a report as an SMTP message" — has no home: a Handler can `Send` to
MLLP, raw TCP, File, REST/SOAP/FHIR, DATABASE, REMOTEFILE, DICOM(web), but not to a mailbox. Mirth and
Corepoint both ship an SMTP sender as a first-class destination; #23 closes that gap.

The engine already contains **working, reviewed, stdlib-only SMTP-send code** — it is just on the *alerting*
side, not the *data plane*. [`pipeline/alert_sinks.py`](../../messagefoundry/pipeline/alert_sinks.py)
`send_plain_email(...)` builds an `email.message.EmailMessage`, opens `smtplib.SMTP(host, port, timeout=...)`,
**STARTTLS-by-default** (`if use_tls: smtp.starttls()`), optionally `login(...)`, and `send_message(...)`,
with an optional `allowed_hosts` egress allowlist gating the SMTP host. It is **standard library only**
(`smtplib` + `email.message`), matching the "no new dependency" stance the REST/SOAP/FHIR destinations take
([CLAUDE.md](../../CLAUDE.md) §7; [ADR 0022](0022-fhir-resource-codec-rest-client.md)). That is exactly the
minimal mechanism a data-plane EMAIL destination needs — but it lives in `pipeline/`, and a transport **must
not import `pipeline/`** (the one-way dependency rule, [CLAUDE.md](../../CLAUDE.md) §4). So the logic is
**lifted**, not imported.

The shape of a new outbound is already settled by [`transports/rest.py`](../../messagefoundry/transports/rest.py)
`RestDestination`, the first non-HL7 destination: a `DestinationConnector` subclass built from
`config.settings`, validating its config loud at construction (so a misconfiguration fails at
`check`/dry-run/start, not as a wire-time surprise), doing its **blocking** I/O off the event loop via
`asyncio.to_thread` inside `send(...)`, mapping failure onto `DeliveryError` (transient → the staged-queue
retries it), providing a no-data `test_connection`, and `register_destination(...)`-ing itself at import. The
EMAIL destination mirrors that template line-for-line — `smtplib` instead of `urllib`.

A full email *integration* would also want to **read** mail (IMAP/POP) as an inbound source, and modern
hosted mail (Microsoft 365, Google Workspace) has **deprecated SMTP/IMAP basic auth** in favour of
**OAuth2 `XOAUTH2`**. That is a materially larger surface (an inbound poll source on the ADR 0023 ingress
path, plus an OAuth credential provider with its own dependency dep-vet) and is **explicitly deferred** to a
Phase 2 (below). [`transports/smart.py`](../../messagefoundry/transports/smart.py) is named here only as a
**structural** template for that future provider (acquire → cache-with-expiry → inject per delivery, off-loop,
re-mint on a re-run so purity holds) — it is **not** a drop-in: it mints a *signed-JWT client assertion* for
SMART Backend Services, whereas M365/Google XOAUTH2 is a different OAuth flow yielding a different bearer,
fed to SMTP `AUTH XOAUTH2` rather than an HTTP `Authorization` header.

## Decision

**Build a Phase-1 outbound-only EMAIL destination — a `DestinationConnector` that sends one transformed
payload as a plain-text SMTP message — by lifting the minimal stdlib `smtplib`/`email` logic from
`send_plain_email`, mirroring `RestDestination`'s structure, gated by a new fail-closed
`[egress].allowed_smtp` allowlist.** Phase 2 (IMAP/POP read + M365/Google XOAUTH2) is deferred and out of
scope here.

### D1 — A new `ConnectorType.EMAIL` + an `EmailDestination(DestinationConnector)` in `transports/email.py`

Add `EMAIL = "email"` to `ConnectorType` ([config/models.py](../../messagefoundry/config/models.py)) and a new
`transports/email.py` holding `EmailDestination(DestinationConnector)`, registered with
`register_destination(ConnectorType.EMAIL, EmailDestination)` ([transports/base.py](../../messagefoundry/transports/base.py))
exactly as `RestDestination` registers itself — so the pipeline resolves it through the registry and **no
`pipeline/` code special-cases it** ([CLAUDE.md](../../CLAUDE.md) §4).

The connector is built from `config.settings` (already `env()`-resolved by the runner before construction,
like every other destination), validating loud at construction:

| Setting | Type | Default | Notes |
|---|---|---|---|
| `host` | str | — | SMTP server host. Required; a missing/empty value raises `ValueError` at construction (the `RestDestination` "requires a 'url'" pattern). |
| `port` | int | `587` | The STARTTLS submission port. `465` (implicit TLS) is the `SMTP_SSL` variant (§D3). |
| `sender` | str | — | `From:` address. Required. |
| `recipients` | list[str] | — | `To:` addresses. Required, non-empty. |
| `subject` | str | `""` | Static subject. (A per-message subject from the Handler is a follow-up — §"To resolve".) |
| `username` / `password` | str / str | `None` | Optional SMTP `AUTH`. `env()`-resolved secrets; **never** logged. |
| `use_tls` | bool | `true` | **STARTTLS by default** (§D3). |
| `insecure_tls` | bool | `false` | The existing `MEFOR_ALLOW_INSECURE_TLS`-gated dev escape (§D3). |
| `timeout_seconds` | float | `30.0` | Socket timeout. |
| `encoding` | str | `utf-8` | Body encoding (`EmailMessage.set_content`). |

The payload the Handler produced is the **email body**. The connector is content-agnostic about the payload
(an HL7 string, a JSON/XML report, plain text) — it sets it as the message body via
`EmailMessage.set_content(payload)`; rendering the payload into a human-readable report is the Handler's job,
not the transport's (the same division `RestDestination` keeps — the Handler shapes the body, the transport
moves it).

### D2 — `send()` lifts the stdlib `smtplib`/`email` core, off-loop, mapping failure → `DeliveryError`

`async def send(self, payload: str) -> DeliveryResponse | None` runs the blocking SMTP exchange off the event
loop via `asyncio.to_thread` (the `RestDestination.send` → `_post` shape) and returns **`None`** — a one-way
delivery (SMTP submission has no application reply to capture, so there is no `DeliveryResponse`, exactly like
File). The synchronous core is the **lifted** `send_plain_email` body — build an `EmailMessage`
(`Subject`/`From`/`To`/`set_content`), `with smtplib.SMTP(host, port, timeout=...) as smtp:`,
`if use_tls: smtp.starttls()`, optional `smtp.login(...)`, `smtp.send_message(msg)` — **copied into
`transports/email.py`, not imported** from `pipeline/alert_sinks.py` (the one-way dependency rule forbids a
transport importing `pipeline/`; the alert sink keeps its own copy). `smtplib`'s failure modes
(`SMTPException`, `OSError`/`TimeoutError` on connect, an auth failure) are caught and re-raised as
`DeliveryError` (transient) so the **staged-queue retries** it with backoff — the transform stays **pure**
(message in → message out), and the SMTP send is the **side effect** that lives in the transport, retried
at-least-once like every other one-way destination ([CLAUDE.md](../../CLAUDE.md) §2, [ADR 0001](0001-staged-pipeline-architecture.md)).

> **At-least-once / idempotency.** A retry **re-sends** the email, so a transient failure *after* the server
> accepted but *before* the connector saw success can produce a duplicate message — the standard one-way
> at-least-once caveat (identical to REST/MLLP/File: "the receiving endpoint must be idempotent",
> [rest.py](../../messagefoundry/transports/rest.py) module docstring). A mailbox has no idempotency key, so
> this is **documented, accepted** — operators size their alerting/reports accordingly; a rare duplicate
> email is preferable to a dropped one, and dropping would break the count-and-log invariant.

### D3 — STARTTLS by default + the existing `insecure_tls` escape; no credentials over cleartext

`use_tls=True` is the **default**, so the connector issues `STARTTLS` before `AUTH`/data — the same posture
`send_plain_email` already takes (`if use_tls: smtp.starttls()`) and the same TLS-by-default stance every HTTP
destination takes. Disabling TLS (`use_tls=false` / plaintext) is **refused unless** the explicit, project-wide
dev escape `MEFOR_ALLOW_INSECURE_TLS` is set (`insecure_tls_allowed()` /
[config/settings.py](../../messagefoundry/config/settings.py) `INSECURE_TLS_ESCAPE_ENV`), and is **logged
loudly** when allowed — byte-identical to the `verify_tls=false` / `refuse_cleartext_credentials` handling in
`RestDestination`. In particular, **SMTP `AUTH` credentials are never sent over an un-encrypted channel**: a
`username`/`password` with `use_tls=false` and no escape raises at construction (the
`refuse_cleartext_credentials` rule, lifted in spirit). Port `465` (implicit TLS) maps to `smtplib.SMTP_SSL`
in place of `SMTP`+`STARTTLS`; both honour the same escape.

### D4 — A new fail-closed `[egress].allowed_smtp` allowlist arm (deny-by-default aware)

Add `allowed_smtp: list[str] = []` to `EgressSettings` ([config/settings.py](../../messagefoundry/config/settings.py),
beside `allowed_mllp`/`allowed_http`/`allowed_db`/…), wire it into the `_split_list` `field_validator` (so
`MEFOR_EGRESS_ALLOWED_SMTP=host1,host2` works like the siblings), and **arm the gate** in
[pipeline/wiring_runner.py](../../messagefoundry/pipeline/wiring_runner.py):

- `_allowlist_for(ConnectorType.EMAIL, egress)` returns `egress.allowed_smtp` (so `deny_by_default` refuses an
  EMAIL destination with no allowlist, exactly as it does for every other type).
- `check_egress_allowed` grows an `elif dest.type is ConnectorType.EMAIL and egress.allowed_smtp:` branch that
  reads `host` (+ optional `port`) and refuses (raises `WiringError`) a destination whose SMTP host is not on
  the list — the `_mllp_egress_allowed(host, port, egress.allowed_smtp)` host[:port] matching the MLLP/TCP/DB
  branches already use. Empty list = unrestricted (today's opt-in default), checked against the resolved
  (`env()`-substituted) destination at config load/reload/start.

*(Amended 2026-10-02: this gates the host only. The recipients are gated by the deny-by-default
`[egress].allowed_recipient_domains`; see the amendment at the top of this ADR.)*

This makes EMAIL a **first-class egress citizen**: an SMTP destination is bounded by the same fail-closed,
opt-in, deny-by-default-aware allowlist as MLLP/HTTP/DB egress, so a fat-fingered or hostile mail host can't
exfiltrate PHI to an arbitrary relay ([PHI.md](../PHI.md); the `EgressSettings` contract). The connector's own
construction-time `host` check (the `allowed_hosts` parameter `send_plain_email` already carries) is the
defense-in-depth inner gate; `[egress].allowed_smtp` is the authoritative config-load gate, consistent with
how the alert SMTP sink keeps its own `[alerts].smtp_allowed_hosts` separate from the data-plane allowlist.

### D5 — `test_connection` = connect + EHLO + NOOP (no message sent)

Override `test_connection` (the `RestDestination._probe` analog, off-loop via `asyncio.to_thread`) to probe
the server **without delivering**: open `smtplib.SMTP(host, port, timeout=...)`, `STARTTLS` if `use_tls`,
optionally `login(...)` so a credential error surfaces, then `EHLO`/`NOOP` and quit. Reachability/auth success
returns; a connect/TLS/auth failure raises `DeliveryError` for `POST /connections/{name}/test`. (It does **not**
fall back to `TestNotSupportedError` — an EMAIL destination is a dial-out with a real resource to probe, like
REST/MLLP, not a listen source.) The probe sends **no** `MAIL FROM`/`DATA`, so no real email is ever sent by
a connection test.

### What this must not break

- **One-way dependency direction** ([CLAUDE.md](../../CLAUDE.md) §4). `transports/email.py` imports only
  stdlib (`smtplib`, `email.message`) + `transports/base.py` + `config/`; it **does not** import `pipeline/`
  (hence the *lift*, not an import, of `send_plain_email`). `pipeline/alert_sinks.py` keeps its own copy
  unchanged — the alert sink and the data-plane transport are deliberately independent.
- **No new dependency** ([CLAUDE.md](../../CLAUDE.md) §7). Pure standard library; `pyproject.toml` /
  `requirements.lock` are untouched.
- **Transforms stay pure; the side effect lives in the transport** ([CLAUDE.md](../../CLAUDE.md) §2). The
  Handler returns a `Send`; the SMTP exchange happens only in `EmailDestination.send`, off-loop, retried by
  the queue — at-least-once like every one-way destination.
- **Fail-closed egress is preserved, not regressed.** EMAIL plugs into the existing `EgressSettings` /
  `check_egress_allowed` / `_allowlist_for` machinery; it does not invent a parallel gate, and
  `deny_by_default` covers it automatically once `_allowlist_for` knows the type.
- **PHI safety** ([PHI.md](../PHI.md)). The email body is PHI (it is the message); it goes only on the wire to
  the allowlisted server, **never** to a log. Errors name the redacted host + SMTP failure class only — never
  the body, the recipients' PHI, or the `password`.

## Phase 2 — IMAP/POP inbound read + M365/Google XOAUTH2 (DEFERRED, out of scope)

Recorded here so the boundary is explicit; **nothing below is built in this slice.**

- **An inbound EMAIL *source*** (poll IMAP/POP, hand each message to the ingress path) needs the
  payload-agnostic inbound-poll machinery and is a **poll source** (`polls_shared_resource = True`,
  leader-gated like the DATABASE/REMOTEFILE poll sources) — and, for a request/response-free protocol, an
  ingress decode path. It rides whatever the ADR 0023 inbound-listener / ingress work settles, not this ADR.
- **XOAUTH2 for Microsoft 365 / Google Workspace.** Both have deprecated SMTP/IMAP *basic* auth; production
  use needs OAuth2 `XOAUTH2`. A future credential provider would follow `smart.py`'s **structural** shape
  (acquire → cache-with-expiry → inject per delivery off-loop, re-mint on a re-run so purity holds) but is a
  **different flow** (an OAuth bearer fed to SMTP/IMAP `AUTH XOAUTH2`, not a signed-JWT client assertion in an
  HTTP header) and would require its **own dependency dep-vet** (an OAuth/MSAL library, or a hand-rolled
  stdlib flow) — **explicitly out of scope here**, to be decided in its own ADR. Phase 1 ships username/
  password `AUTH` (over STARTTLS), which works against self-hosted/relay SMTP and any server still permitting
  basic auth.

## Consequences

**Positive** — Closes the Mirth/Corepoint email-destination gap (#23) with a small, additive,
**stdlib-only** connector that reuses already-reviewed SMTP logic and mirrors `RestDestination` line-for-line,
so there is one outbound mental model. EMAIL is a first-class egress citizen (the same fail-closed
`[egress].allowed_smtp` / `deny_by_default` gate as MLLP/HTTP/DB), TLS-by-default with the project-wide dev
escape, and queue-retried at-least-once. Zero change to existing connectors; `pyproject.toml` /
`requirements.lock` untouched.

**Negative / risks** — At-least-once means a retry can **duplicate** an email (no idempotency key on a
mailbox) — documented and accepted, the standard one-way caveat. A second copy of the `smtplib`/`email` core
now exists (`transports/email.py` lifted from `pipeline/alert_sinks.py`'s `send_plain_email`); the duplication
is **deliberate** (the one-way dependency rule forbids the transport importing `pipeline/`), and the two are
small and independently testable — but a future SMTP-protocol fix must touch both (a known, accepted
two-site coupling, like the alert-event lockstep set elsewhere). The new `allowed_smtp` arm must be wired into
`_split_list`, `_allowlist_for`, and `check_egress_allowed` together, or `deny_by_default` would fail-open for
EMAIL — pinned by the egress-parity tests.

**Out of scope / deferred** — IMAP/POP inbound read, M365/Google XOAUTH2, and the OAuth dependency dep-vet
(all Phase 2, their own ADR). HTML/multipart bodies and attachments (Phase 1 is plain-text `set_content`);
a per-message subject/recipients from the Handler (static config in Phase 1 — see below).

## Options considered

1. **Lift `send_plain_email` into a new `EmailDestination`, mirror `RestDestination`, gate via a new
   `[egress].allowed_smtp` arm — CHOSEN.** Smallest additive surface; reuses reviewed stdlib SMTP logic;
   one outbound mental model; first-class fail-closed egress. Matches #23's scope.
2. **Import `send_plain_email` from `pipeline/alert_sinks.py` into the transport.** Rejected: a transport
   importing `pipeline/` violates the one-way dependency rule ([CLAUDE.md](../../CLAUDE.md) §4) — the lift is
   the price of that boundary.
3. **Move the shared SMTP core down into `transports/` (or a neutral util) and have *both* the alert sink and
   the new destination import it.** Rejected **for this slice** (a larger refactor touching the reviewed alert
   path); a de-duplication follow-up could relocate the core to `transports/email.py` and have the alert sink
   import *up* into a transport util — left as a possible later cleanup, noted in "To resolve".
4. **Add EMAIL but skip the egress allowlist (rely only on the connector's own `host` check).** Rejected:
   leaves SMTP fail-open under `deny_by_default` and inconsistent with every other PHI-bearing egress; the
   `[egress]` gate is the authoritative one.
5. **Build IMAP/POP + XOAUTH2 now (full email integration).** Rejected for this slice: materially larger
   (an inbound poll source on the ADR 0023 path + an OAuth dependency dep-vet) — Phase 2, its own ADR.

## To resolve on acceptance

- [ ] **`465` implicit TLS vs `587` STARTTLS.** Confirm Phase 1 supports both (`SMTP_SSL` for `465`, default
  `587`+`STARTTLS`) and that `use_tls=false` + the `insecure_tls` escape are the only plaintext path.
- [ ] **Static vs per-message subject/recipients.** Phase 1 takes them from config; confirm whether a Handler
  may override `subject`/`recipients` per message (via the `Send` payload or a small structured payload
  contract) or whether that is a follow-up.
- [ ] **Plain-text only vs multipart/attachments.** Confirm Phase 1 is plain-text `set_content` only
  (HTML/multipart/attachments deferred), and whether the ADR 0028 base64 carriage is in scope for an
  attachment later.
- [ ] **De-duplication of the SMTP core (Option 3).** Decide whether to relocate the shared `smtplib`/`email`
  logic to `transports/email.py` and have the alert sink import *up* into it (a transport util the engine may
  import), or keep the two copies — and pin the decision so the two-site coupling is intentional.
- [ ] **`allowed_smtp` host[:port] semantics.** Confirm the SMTP egress entry matches on `host` (any port) or
  `host:port`, consistent with `allowed_mllp`/`allowed_tcp`, and that it is checked against the resolved
  (`env()`-substituted) `host`.
- [ ] **`test_connection` auth probe.** Confirm the probe should `login(...)` (surfacing a bad credential) vs
  EHLO/NOOP only (reachability without auth), and that it sends no `MAIL FROM`/`DATA`.
