# Security loosening guide (`[security]`)

> The inverse of a hardening guide. MessageFoundry ships **secure by default** — every `[security]`
> switch defaults to the protective position ([ADR 0118](adr/0118-secure-by-default-security-configuration-section.md)).
> This document is the deliberate-deviation register CISA *Secure by Design* prescribes: for each
> protection you can turn off, **what you lose**, **when it is acceptable**, and the **compensating
> controls**. Loosening a protection is warned at `serve` (a plain-language line naming the risk) and is
> surfaced read-only in the web console (`GET /security/posture`).

**Two invariants hold no matter what you set here** ([ADR 0092](adr/0092-posture-keyed-transport-hop-refusal-refuse-the-insecure-phi-hop.md) §5, the *No-loosen rule*):

1. **A PHI weakening under strict enforcement is still refused — with explicitly-acknowledged
   exceptions.** No `[security]` value — and no `--allow-insecure-bind` / `MEFOR_ALLOW_INSECURE_TLS` escape —
   can start a **PHI instance at `enforcement = enforce`** (the default) with a **cleartext off-box bind, no
   auth, or open egress**. Those three still fail closed (`serve` exits 2), unconditionally.
   At the default this is **byte-identical to the former production-PHI refusal** — [ADR
   0148](adr/0148-phi-default-posture-and-an-explicit-security-enforcement-level.md) (GIVEN 2) re-keyed the
   refuse/warn dial off the *derived* `production` tier and onto the *explicit* `enforcement` level;
   `enforcement = warn` reproduces the historical non-production warn-and-start (a loud loosening —
   see the `enforcement = warn` deviation below). **Unbounded PHI retention** on a classified window
   ([PHI.md](PHI.md) section 2 lists what no window reaches) fails closed the same way until a dedicated
   retention switch lifts it at `enforce`:
   [`allow_keeping_phi_indefinitely = true`](#delete_message_bodies_after_days--0--allow_keeping_phi_indefinitely--true--unbounded-phi-retention)
   for the auto-bounded windows, and each
   [`allow_keeping_<tier>_indefinitely`](#allow_keeping_tier_indefinitely--true--one-retention-tier-with-no-window)
   for its one tier. **At least two other controls may be lifted while staying at
   `enforce`, but only behind a dedicated acknowledgment switch that does nothing else** (the No-loosen
   carve-out, [ADR 0092](adr/0092-posture-keyed-transport-hop-refusal-refuse-the-insecure-phi-hop.md) §5 as amended, [ADR 0140](adr/0140-two-acknowledged-production-phi-no-loosen-carve-outs-single-factor-admin-at-exposure-keyless-phi-in-production.md)):
   `allow_single_factor_admin_when_exposed` (single-factor sign-in at exposure) and
   `allow_unencrypted_phi_under_strict_enforcement` (keyless PHI under strict enforcement, which *also*
   requires `allow_unencrypted_phi`). Each defaults `false` — byte-identical to today's refusal — and when set
   drops the refusal to a **loud, audited warning** (the same warn-and-start `enforcement = warn` takes
   globally, but scoped to exactly one control, plus a startup **AUDIT** line) and is surfaced read-only in
   `GET /security/posture`. Without its ack, each still fails closed under strict enforcement.
2. **ePHI access is always audited.** The tamper-evident audit hash-chain and the message-event compliance
   floor are unconditional — independent of every switch here (including `audit_all_authorization_decisions`).

Editing is **IDE-only** (the VS Code *Edit Security Settings* command, which shells `messagefoundry
security show|set`); the web console is **read-only**. See [CONFIGURATION.md](CONFIGURATION.md) for the
section reference.

---

## No escape sends a credential to an unverified peer

On the hops in the table below, the engine will not send a credential to a peer whose identity it
has not checked. The rule does not yet reach every hop or every kind of credential: at least the
cases in *The rule does not reach every hop yet*, below, still cross. So does a secret that is not
credential-shaped under a neutral header name, over plain `http` off this machine. That is an
[accepted limit](#accepted-limit-a-neutral-header-crosses-plain-http-off-this-machine), at the end
of this section. This section is the one statement of that rule; other pages link here.

A peer is unverified when the hop is cleartext, when the certificate check or the name check is off,
or when an SSH host key is unknown. The engine refuses each case below before the credential is
sent, at a point that depends on the hop. SFTP, for example: the host key is known only once the server
answers, so that refusal comes at connect, before the password is sent. The AI broker: the engine
builds it for each `POST /ai/chat`, so that request is refused and answers `503`, and the refusal
names `[ai].endpoint`. **No lever in this guide lifts a refusal in
the table below.** That covers `MEFOR_ALLOW_INSECURE_TLS`, `[security].enforcement = warn`,
`tls_hop_attested`, `cleartext_accepted` and a loopback host, with one exception: on the plain
`http` row a loopback host still carries a credential, since that hop never leaves this machine.
Each refusal offers only settings that can fix it. A verify-off refusal
names a header off the allowlist apart from any credential. Where such headers are all it lists, it
also offers removing them. The engine then judges the hop as one with no credential, under its own
levers. `Email` and `Direct`
check the credential before the cleartext and verify-off checks, so a credentialed hop is never
pointed at one of those levers.

| Hop | Refused when it carries a credential and | What fixes it |
|---|---|---|
| `Email`, `Direct` (SMTP AUTH) | the hop is cleartext, or `tls_verify` or `tls_check_hostname` is off | turn TLS and both checks on; pin a private CA with `tls_ca_file` |
| `Ftp` | it is plain FTP (`tls = false`) | use FTPS (`tls = true`) or `Sftp` |
| `Ftp` with `tls = true` (FTPS) | `tls_verify` or `tls_check_hostname` is off | turn both checks on; pin a private CA with `tls_ca_file` |
| `Rest`, `Soap`, `FHIR`, `DICOMweb`, `FhirLookup` | `verify_tls = false` on an `https` URL | turn `verify_tls` on; pin a private CA with `tls_ca_file` |
| `Rest`, `Soap`, `FHIR`, `DICOMweb`, `FhirLookup`, with their OAuth2, SMART and Digest logins | the URL is plain `http` to a host off this machine | use `https` |
| `Sftp` with a `password` | the server's host key is not in `known_hosts` | add the host key to `known_hosts` |
| `[auth]` AD binds over LDAPS | `ad_tls_verify = false` | turn it on; pin a private CA with `ad_tls_ca_cert_file` |
| `[auth]` AD binds | `ad_server` is a plain `ldap://` address, or a bare host (vault BACKLOG #3533) | use an `ldaps://` address; pin a private CA with `ad_tls_ca_cert_file` |
| `[alerts]` SMTP relay login (`email_username`) | `email_use_tls = false` or `email_tls_verify = false`, refused at load (vault BACKLOG #3533) | turn both on; pin the relay's CA with `email_tls_ca_file`; or remove the login |
| AI broker (`[ai].endpoint`) | the endpoint is plain `http` | use an `https` endpoint |
| The store login (`[store]`, SQL Server and PostgreSQL) | `trust_server_certificate = true` or `encrypt = false` (owner ruling 2026-11-14, vault BACKLOG #3533 item 2) | trust the server's certificate, or pin it with `[store].ssl_root_cert` |

A credential here means at least a password, a static or minted bearer token, an HTTP Basic or Digest
pair, a SOAP WS-Security UsernameToken or body secret, a credential-looking `url` query parameter
or `name=value` segment after a `;` or a second `?`, the same in a FHIR `conditional_query`, and
a static header that settings views would mask, such as `Authorization` or an API key, in any
letter case. On a `verify_tls = false` hop the engine also refuses any other static header,
unless its name is
`Accept`, `Content-Type`, `User-Agent` or `X-Request-ID`, in any case. The refusal names such a
header as outside the allowlist, not as a credential. That allowlist fails closed, so a
secret under a neutral name, such as `X-Session`, is refused without being recognized. A
credential-shaped value under an allowlisted name is still refused. A plain `http` hop off this
machine refuses the credentials only, not a header for its name. A header a Handler stamps per
message under `dynamic_headers` meets the same rule as the hop's static headers, when the
message is sent, after the hop's own send-time check. That refusal dead-letters the one
message and names neither the header nor its
value. The HTTP family reads its
auth-setting credentials from the same reader as the static-credential inventory. The inventory
does not count every kind this rule refuses: at least a credential in a `url` `;` segment, after
an earlier `#` or a second `?`, and one in a FHIR `conditional_query` are refused here and not
counted there, so for those kinds this rule is the wider of the two. A hop with no credential and no such header is not refused by this rule. Its own loosening entry
decides it.

An AD bind always carries a credential, because the service account must bind first. So
`ad_tls_verify = false` over LDAPS is refused in every case. The AI broker is the same: it refuses
an empty `[ai].api_key`, so every call sends the key, and a plain `http` endpoint is refused in
every case.

**The rule does not reach every hop yet.** At least these still send a credential to a peer the
engine has not verified, when the lever named beside each is set:

- an HTTP-family secret in the `url` that the refusal cannot see as a credential, on a
  `verify_tls = false` hop or over plain `http`, under that hop's own levers. That covers at least a
  query parameter with a neutral name, such as `?sid=`. The query test reads only names that look
  like a credential. A secret in the path crosses unrefused too, unless it is a `;name=` path
  parameter under a name that looks like a credential, such as `;jsessionid=`. A path secret cannot be
  told apart from a legitimate path, so the rule does not try (owner ruling 2026-10-26);
- a secret that is not
  [credential-shaped](#accepted-limit-a-neutral-header-crosses-plain-http-off-this-machine) under
  an allowlisted header name, such as an opaque token in `X-Request-ID`, on a `verify_tls = false`
  hop. The allowlist reads names, and the value test knows only the shapes that definition lists;
- a SQL Server `DATABASE` connection's login, under `trust_server_certificate = true` or
  `encrypt = false`, when the connection declares `tls_hop_attested` with its reason. Without that
  declaration the hop is refused at every posture, whatever `MEFOR_ALLOW_INSECURE_TLS` says (owner
  ruling 2026-11-14, vault BACKLOG #3533 item 2).

**The forward-proxy login is judged by different owner rulings.** A `proxy_user` login rides the
leg to the proxy, which the engine judges as cleartext whatever the proxy's scheme (vault BACKLOG
#3416). It is refused there unless the connection declares `cleartext_accepted` with a reason, or
the proxy is on this machine. `tls_hop_attested` does not admit it. No declaration lifts a
credential written in a proxy URL or the environment. [CONNECTIONS.md](CONNECTIONS.md) states the
rulings (vault BACKLOG #3007).

An SFTP login by private key to an unknown host key is outside this rule too. The key itself never
leaves the engine.

### Accepted limit: a neutral header crosses plain `http` off this machine

Over plain `http` to a host off this machine, an HTTP-family header with a neutral name, such as
`X-Session`, still crosses. That holds for a static header and for one a Handler stamps per
message. It crosses even when its value is a secret, if that secret is not credential-shaped, as
defined below. On that hop the no-escape rule refuses only the credentials it
recognizes, described above (vault BACKLOG #3533 item 4). A credential-shaped value is refused
under any name. The header allowlist applies on `verify_tls = false` hops only. The hop itself
crosses only under its own levers, such as `cleartext_accepted` or `tls_hop_attested`.

**Credential-shaped** means the engine's value test recognizes the value, whatever the header is
called. That test is `_looks_like_a_credential_value` in `messagefoundry/config/wiring.py`. It
trims surrounding whitespace, then recognizes two shapes only:

- a value that starts, in any letter case, with `Bearer`, `Basic`, `Digest` or `Negotiate` and
  white space, or with `AWS4-HMAC`, as in `AWS4-HMAC-SHA256`. One case is excluded: a scheme word
  followed by prose, such as `Basic metabolic panel`, is not credential-shaped. Prose there means
  at least two more words, each of at most 20 ASCII letters in one letter case (all lower, all
  upper or capitalized) with at most one `,`, `;`, `.` or `:` after them, and none that decodes as
  base64, padded or not, to a `user:password` pair (vault BACKLOG #4740). A digit, an `=` or other
  punctuation anywhere after the scheme word, or a word in mixed case, keeps the value
  credential-shaped. The limit of this test: a token of at most 20 letters in one letter case that
  decodes to no such pair, after another word, as in `Bearer token abcdefghij`, cannot be told
  from prose, so it is not credential-shaped either. Every credential the HTTP authentication standard (RFC 7235) defines is one
  token after the scheme word or a list of `name=value` parameters, so each one is still
  credential-shaped;
- a JWT: the whole value matches `^eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]+$`,
  three base64url segments joined by dots, the first starting `eyJ`.

Any other scheme word is not recognized. A value such as `Token abc123`, `SSWS abc123`,
`SharedAccessSignature sr=...` or `OAuth abc123` is not credential-shaped. Under a neutral name,
it crosses.

This limit is accepted, with no fix planned (owner ruling 2026-10-28). The owner was asked whether
the allowlist should also apply to declared plain-`http` hops. The answer was *"No, keep it as
decided"*. That confirmed decision `d20261027T133708514-b8b2ed`, made on 2026-10-27 under the
owner's delegation ([record](https://github.com/MEFORORG/MessageFoundry/pull/2576#issuecomment-6443284239)).

The reason differs by declaration.

- Under `cleartext_accepted`, the declaration says the hop is not secure.
  [ADR 0153](adr/0153-collapse-the-posture-gradient-no-data-label-may-allow-a-cleartext-hop.md)
  decision 2 accepts that declaration. The hop's body and headers are then readable on the path,
  by the operator's own choice. Refusing neutral headers would not protect the body, which that
  declaration already exposes.
- Under `tls_hop_attested`, the declaration says the hop is secure by means the engine cannot see
  (the table in ADR 0153 decision 2). The engine trusts that declaration for the body and the
  headers, except a credential the refusal recognizes. The owner's ruling of 2026-10-26 refuses
  that credential whatever the hop declares. A secret that is not credential-shaped, under a
  neutral name, rests on the declaration alone. If the declaration is false, that secret crosses
  in the clear.

Earlier versions of this guide called this an open owner question. The 2026-10-28 ruling answers it.

---

## The switches

| Group | Switch | Secure default |
|---|---|---|
| Network access | `local_access_only` | `true` (loopback bind) |
| | `listen_address` | `127.0.0.1` |
| | `require_encryption_for_remote` | `true` |
| | `serve_web_console` | `true` (on by default, ADR 0143 — *not* a loosening; disabling shrinks surface) |
| | `web_console_public_address` | `""` |
| | `allowed_client_networks` | `[]` (*conditional* — see below: empty is the SECURE position on a loopback bind, a loosening only once exposed) |
| Encryption | `encrypt_stored_data` | `true` |
| | `allow_unencrypted_phi` | `false` |
| | `allow_unencrypted_phi_under_strict_enforcement` | `false` |
| In-use data protection | `memory_encryption_operator_declared` | `false` (ADR 0152 — *not* a loosening: it ASSERTS a host property rather than giving one up. Its absence on an exposed PHI instance warns at every start) |
| | `require_memory_encryption_declaration` | `false` (*not* a loosening either — it TIGHTENS, turning that warning into a refusal. Opt-in because the property is a host property most Windows hosts cannot provide: a Windows guest gets it only as an Azure or Azure Local confidential VM ([SYSTEM-REQUIREMENTS.md](SYSTEM-REQUIREMENTS.md#hardware-memory-encryption--required-for-an-asvs-level-3-phi-deployment))) |
| Sign-in & identity | `require_mfa` | `true` |
| | `allow_single_factor_admin_when_exposed` | `false` |
| | `sign_out_after_idle_minutes` | `30` (a value above `30` is named. A value below `1` or above `525600` minutes is refused at load) |
| | `max_session_hours` | `12` (a value above `12` is named. A value below `1` or above `8760` hours is refused at load) |
| Alert transport | `allow_unverified_alert_smtp_tls` | `false` |
| Store principal | `allow_over_granted_store_principal` | `false` (ADR 0199: accept an over-granted store login under `enforce`, audited) |
| Vault token | `allow_over_granted_vault_token` | `false` (ADR 0216: accept a Vault token holding a refusing-class grant under `enforce`, audited) |
| Interpreter | `allow_remote_debugging` | `false` (vault BACKLOG #2700: lifts the start refusal under `enforce` while the interpreter's remote debugging is on; reported) |
| Backend credentials | `require_nonstatic_credentials` | `false` (*not* a loosening — it TIGHTENS, refusing backend hops on a static credential or none. Opt-in by owner decision, because several hops have no compliant kind in the product) |
| | `static_credential_accepted` | `{}` (each opt-out is a loosening while `require_nonstatic_credentials` is on, and is reported as `static_credential_accepted`; with the refusal off an opt-out does nothing and is not reported) |
| Data handling | `block_unlisted_outbound` | `true` |
| | `delete_message_bodies_after_days` | `30` (`0` = keep forever) |
| | `allow_keeping_phi_indefinitely` | `false` |
| | `allow_keeping_transform_state_indefinitely` | `false` |
| | `allow_keeping_search_presets_indefinitely` | `false` |
| | `allow_keeping_app_logs_indefinitely` | `false` |
| | `allow_keeping_backup_archives_indefinitely` | `false` |
| | `audit_all_authorization_decisions` | `true` (see note) |
| Enforcement dial | `enforcement` | `enforce` (refuse; `warn` = loud loosening) |
| Production tier | `production_instance` | *derived from environment* |
| Outside `[security]` | `[store].aad_bind` | `true` (at-rest values bound to their cell) |
| | `[store].allow_unmarked_ciphertext` | `false` (an unmarked value in an encrypted column is refused) |
| | `[store].secure_delete` | `true` (*conditional* — a loosening only on a file-backed SQLite store; `false` leaves a purged body's bytes in the file) |
| | `[auth].ad_session_recheck_seconds` | `300` s (*conditional* — a loosening only once `ad_enabled`; `0` turns the reconciler off, and an interval above `300` s is named) |
| | `[auth].ad_session_recheck_strikes`, `ad_session_recheck_max_users` | `2` / `200` (*conditional* — a loosening only while the reconciler runs; more strikes, or a smaller per-pass budget, is named) |
| | `[auth].ad_session_revoke_max`, `ad_session_revoke_max_fraction` | `5` / `0.34` (*conditional* — a loosening only while the reconciler runs; a value below its default aborts smaller waves of revocations, and is named. A higher one ends more sessions and keeps none, and is not named) |
| | `[auth].ad_reconcile_outage_passes` | `3` (*conditional* — a loosening only while the reconciler runs; a longer run before a directory outage pages is named. The load refuses a value outside `2` to `100`) |
| | `[auth].ad_connect_timeout`, `ad_receive_timeout`, `ad_group_search_deadline` | `10` s / `10` s / `120` s (*conditional* — a loosening only once `ad_enabled`; a value above its default is named. The load refuses `0`, a negative, `inf`, `NaN` and anything above `3600`) |
| | `[auth].admin_new_ip_step_up` | `true` |
| | `[auth].require_action_step_up` | `true` (`false` lets the action-bound step-up routes accept the session-wide step-up window) |
| | `[auth].password_check_breached`, `password_check_context`, `password_check_username` | `true` (each `false` turns off one screen of a local password) |
| | `[auth].login_rate_limit_enabled`, `login_rate_limit_per_ip`, `login_rate_limit_global`, `login_rate_limit_window_seconds` | `true` / `10` / `60` / `60` s (`false`, a count of `0` or above its default, or a window below `60` s is named, and `0` or a window of `0` turns a limit off; a negative count or window is refused at load) |
| | `[auth].lockout_minutes`, `lockout_threshold`, `lockout_max_minutes` | `15` / `5` / `1440` (minutes below `15` or a ceiling below `1440` is named, and so is a threshold above `5`; minutes of `0` or less means no lock ever holds) |
| | `[auth].phi_read_rate_limit_enabled`, `phi_read_rate_limit_per_actor`, `phi_read_rate_limit_window_seconds` | `true` / `120` / `60` s (`false`, a count of `0` or above `120`, or a window below `60` s) |
| | `[auth].monitoring_read_rate_limit_enabled`, `monitoring_read_rate_limit_per_actor`, `monitoring_read_rate_limit_window_seconds` | `true` / `600` / `60` s (`false`, a count of `0` or above `600`, or a window below `60` s) |
| | `[auth].admin_write_rate_limit_enabled`, `admin_write_rate_limit_per_actor`, `admin_write_rate_limit_window_seconds`, `admin_write_min_interval_seconds` | `true` / `12` / `15` s / `0.15` s (`false`, a count of `0` or above `12`, a window below `15` s, or a gap below `0.15` s) |
| | `[auth].mfa_verify_min_elapsed_seconds`, `oidc_callback_min_elapsed_seconds` | `1.0` s / `1.0` s (*conditional* — the second a loosening only with OIDC on; a floor below `1.0` s, and `0` turns it off) |
| | `[auth].oidc_callback_floor_exempt_amr` | `[]` (*conditional* — a loosening only with OIDC on and the callback floor on; any value listed) |
| | `[auth].max_sessions_per_user` | `5` (`0` means unlimited, and so is named, as is any cap above `5`; a negative cap is refused at load) |
| | `[auth].oidc_flow_cache_max` | `512` (*conditional* — a loosening only while OIDC is on; a cap above `512`. The load refuses a cap below `1`, which would refuse every flow) |
| | `[auth].step_up_max_age_seconds` | `300` s (a window above `300` s is named. `0` or less is stricter: it passes no session, except briefly after the system clock steps back) |
| | `[auth].totp_skew_steps` | `0` (`1` or `2` is named. The load refuses any other value) |
| | `[auth].initial_password_expiry_hours` | `72` h (a life above `72` h is named, and `0` or less means a temporary password never expires) |
| | `[auth].mfa_recovery_code_count` | `10` (more codes is named. `0` mints none, which is stricter. The load refuses a value outside `0` to `50`) |
| | `[auth].password_min_length` | `15` (a shorter floor is named, and `0` sets none; a negative floor is refused at load) |
| | `[auth].oidc_clock_skew_seconds`, `oidc_jwks_ttl_seconds`, `oidc_flow_ttl_seconds`, `oidc_max_age_seconds` | `60` s / `3600` s / `300` s / `43200` s (*conditional* — a loosening only while OIDC is on; a value above its default is named) |
| | `[auth].oidc_jwks_min_refetch_seconds` | `300` s (*conditional* — a loosening only while OIDC is on; a value below `300` s, or above the default JWKS lifetime of `3600` s, is named, and `0` removes the bound; what the load refuses is in [SECURITY.md](SECURITY.md#the-documented-protection-set-asvs-611), control 9) |
| | `[approvals].min_dwell_seconds`, `expiry_hours` | `2.0` s / `72` h (*conditional* — a loosening only while `[approvals].enabled` holds at least one operation; a floor below `2.0` s or an expiry above `72` h, and `0` turns either off) |
| | `[approvals].operations` | `["connection_purge", "dead_letter_replay"]` (*conditional* — a loosening only while `[approvals].enabled` is on; a list that leaves out either default operation is named, and so is an empty list, which holds nothing; named as `approvals.operations`) |
| | `[api].trusted_proxies` | `[]` (any network covering more than one address is named, once, a `/31` or `/127` included, because every host inside it may set `X-Forwarded-For`. Entries covering every address, such as `0.0.0.0/0` or `::/0`, trust it from every peer, as the refused `*` would, and get their own wording) |
| | `[secret_rotation].enforce_store_key_expiry` | `true` (a calendar-overdue store DEK refuses to start) |
| | `[cert_monitor].warn_days`, `[secret_rotation].warn_days` | `30` / `14` (`0` turns that credential reminder off, and a smaller value makes it later; named as `cert_monitor.warn_days` and `secret_rotation.warn_days`) |
| | `[cert_monitor].check_interval_seconds`, `[secret_rotation].check_interval_seconds` | `43200` / `86400` s (a longer interval makes that credential reminder later, and is named while the reminder is on, as `cert_monitor.check_interval_seconds` and `secret_rotation.check_interval_seconds`) |
| | `[[alerts.rules]]` | `[]` (a rule that can send a credential reminder to no transport: `mute = true`, `transports = []`, or an `escalate` tier with `transports = []`; named as `alerts.rules`) |
| | `[alerts].security_signals`, its five detector counts and `security_window_seconds` | `true`, each count's default, `300` (`false` turns the security-signal layer off and is named as `alerts.security_signals`; with the layer on, a count at `0` turns that one detector off, a count above its default needs a larger burst, a shorter window lets a burst spread past it raise nothing, and each is named as `alerts.<setting>`, the window only while any count is above `0`) |
| | `[api].plaintext_upstream_hop_acknowledged` | `false` (*conditional* — a loosening only while `[api].tls_terminated_upstream` is set with no `[api].tls_cert_file`, the one topology where the engine serves the proxy-to-engine hop in plaintext) |
| | `[api].expose_docs` | `false` (`true` serves at least `/docs`, `/redoc` and `/openapi.json` with no sign-in) |
| | `[api].tls_min_version` | `"1.3"` (*conditional* — `"1.2"` is named only where the engine serves TLS on its API bind, not behind a declared terminator with no `[api].tls_cert_file`) |
| | `[backup].allow_unencrypted` | `false` (`true` lets a keyless instance write a cleartext backup archive; named as `backup.allow_unencrypted`) |
| | `[store].vault_revocation_attested`, `[secrets].vault_revocation_attested` | `false` / `false` (`true`, with its mandatory reason, lifts the revocation refusal on that section's Vault hops; named as `store.vault_revocation_attested` and `secrets.vault_revocation_attested`) |
| | `[alerts].email_tls_revocation_attested`, `[alerts].webhook_tls_revocation_attested` | `false` / `false` (`true`, with its mandatory reason, lifts the revocation refusal on the `[alerts]` SMTP relay when it carries a login, or on the https webhook (BACKLOG #2193); named as `alerts.email_tls_revocation_attested` and `alerts.webhook_tls_revocation_attested`) |
| | `[ai].endpoint_revocation_attested` | `false` (`true`, with its mandatory reason, lifts the revocation refusal on the AI-broker endpoint hop; named as `ai.endpoint_revocation_attested`) |
| Process environment | `MEFOR_ALLOW_INSECURE_CONFIG_SOURCE` | unset (*conditional* — an environment variable, not a setting. Honoured only with `MEFOR_SECURITY_ENFORCEMENT=warn` in the same environment, and refused under `enforce`. See its entry below) |
| Per-connection | `cleartext_accepted` | `false` on every outbound / `FhirLookup` (*connection-scoped* — see below) |
| | `tls_allow_expired` | `false` on all six outbound connectors that take it, and on an `Ftp` (FTPS) poller (*connection-scoped*) |
| | `tls_check_hostname` | `true` on every connection whose TLS context reads it (*connection-scoped*; `false` is the loosening) |
| | `tls_hop_attested` | `false` on every inbound / outbound / `FhirLookup` / `DatabaseLookup` / `DatabaseRef` (*connection-scoped*) |
| | generic-ODBC `DATABASE` TLS | an `odbc_params` TLS mode that verifies the server, such as psqlODBC `SSLmode=verify-full` or MySQL `SSLMODE=VERIFY_IDENTITY` (*connection-scoped*; inbound **and** outbound). The engine cannot check that a mode verifies; its gate refuses only a missing or no-TLS mode |
| | `tls_revocation_attested` | `false` on every inbound / outbound / `FhirLookup` (*connection-scoped*) |
| | `ech_sidecar` | no `ech_egress`, or an `https://` sidecar, on every `REST` outbound (*connection-scoped*; an `http://` sidecar is the loosening, named as `ech_sidecar`) |
| | `update_url_form` | `"transaction"` on every `FHIR()` outbound (*connection-scoped*; `"path"` is the loosening, named as `update_url_form`) |
| | `trusted_proxies` on an HTTP listener | `[]` on every `Http()` inbound (*connection-scoped*; any non-empty list is the loosening, named as `listener_trusted_proxies`, because each listed proxy, and every host inside a listed range, may key the failed-attempt budget on any address it writes. BACKLOG #5525; [CONNECTIONS.md](CONNECTIONS.md) has the walk and the range floor) |
| | `url_query_credential` | no credential-like parameter in an outbound or `FhirLookup` `url`'s query string (*connection-scoped*; not a flag, a property of the URL) |

**At least thirty of these do not live in `[security]`.** `[store].aad_bind`,
`[store].allow_unmarked_ciphertext`, `[store].secure_delete`, `[auth].ad_session_recheck_seconds`,
`[auth].ad_connect_timeout`, `[auth].ad_receive_timeout`,
`[auth].ad_group_search_deadline`, `[auth].admin_new_ip_step_up`, `[auth].require_action_step_up`, the three
`[auth].password_check_*` keys, the four `[auth].login_rate_limit_*` keys, the three `[auth].lockout_*`
keys, the three named `[auth].phi_read_rate_limit_*` keys, the three named
`[auth].monitoring_read_rate_limit_*` keys, the four `[auth].admin_write_*` keys,
`[auth].mfa_verify_min_elapsed_seconds`, `[auth].oidc_callback_min_elapsed_seconds`,
`[auth].oidc_callback_floor_exempt_amr`,
`[auth].max_sessions_per_user`, `[auth].oidc_flow_cache_max`,
`[auth].step_up_max_age_seconds`, `[auth].totp_skew_steps`, `[auth].initial_password_expiry_hours`,
`[auth].mfa_recovery_code_count`, `[auth].password_min_length`, the four other
`[auth].ad_session_*` reconciler keys, `[auth].ad_reconcile_outage_passes`, the five `[auth].oidc_*` lifetime and skew keys,
`[approvals].min_dwell_seconds`, `[approvals].expiry_hours`, `[approvals].operations`,
`[secret_rotation].enforce_store_key_expiry`, `[secret_rotation].warn_days`,
`[cert_monitor].warn_days`, both `check_interval_seconds`, `[[alerts.rules]]`, `[alerts].security_signals`, its counts and
`security_window_seconds`, `[api].trusted_proxies`,
`[api].plaintext_upstream_hop_acknowledged`, `[api].expose_docs`, `[api].tls_min_version`,
`[backup].allow_unencrypted`,
`[store].vault_revocation_attested`, `[secrets].vault_revocation_attested`,
`[alerts].email_tls_revocation_attested`, `[alerts].webhook_tls_revocation_attested` and
`[ai].endpoint_revocation_attested` sit in their own sections for cohesion, and the per-connection rows are per-**connection** facts, not service
settings at all. They are listed here anyway, because the rule is *one shipped
posture, loosen only* — a deviation the registry cannot see is a second posture by the back door. The
section settings are named by `security_loosenings()` from the loaded
`[store]`/`[auth]`/`[approvals]`/`[secret_rotation]`/`[cert_monitor]`/`[alerts]`/`[api]`/`[backup]`/`[secrets]`/`[ai]` sections; the per-connection
rows are resolved from the loaded connection graph and passed in by name (see their entries below for
exactly which surfaces see them, and which cannot).

**One row is not a setting at all.** `MEFOR_ALLOW_INSECURE_CONFIG_SOURCE` is an environment variable.
`security_loosenings()` reads it from the environment of the process that renders the report, and
names it only while the loader honours it. At least four other process-wide variables are still not
reported here: `MEFOR_ALLOW_INSECURE_TLS` (the `enforcement = warn` entry names it),
`MEFOR_TLS_REVOCATION_ATTESTED`, `MEFOR_ALLOW_UNVERIFIED_WEBCONSOLE` and
`MEFOR_WEBCONSOLE_DISABLE_BROWSER_HARDENING`.

> **Scope, stated plainly.** The registry covers *every* `[security]` switch (a completeness floor in
> `tests/test_security_posture_defaults.py` fails on an unreported, unexempted one), the connection
> factories' TLS-shaped parameters (a second floor in the same file censuses the factory signatures,
> because a per-connection deviation is outside `model_fields`' reach by construction) and the
> enumerated deviations above. It is
> **not yet** an exhaustive register of every security-relevant
> switch in every section: `[store].encrypt` / `trust_server_certificate` and
> `[auth].ad_tls_verify` are gated by their own serve-time refusals and are **not** reported here.
> `[auth].enabled` is no longer a config key: `serve` always requires sign-in and refuses the key at
> load (vault BACKLOG #2719). `[auth].oidc_require_mfa_claim` is not reported either, and it has
> no serve-time refusal of its own. Load refuses it off only beside an `oidc_acr_values` request,
> which nothing would then check (BACKLOG #2325). Turned off, it mints every OIDC session with no factor met. While
> `[security].require_mfa` is on, that session then owes an engine factor at the access gate.
> `require_mfa` itself is reported: see its entry below.
> That gap is enumerated in the floor test's exemption set, so it is a written decision rather than an
> accident, and a *new* switch in either section cannot join it silently. Closing it is owed work.
> The `[api]` bools have a floor of their own in the same file (vault BACKLOG #2385): each one is
> named here or sits on that floor's exemption list with its reason.

`enforcement` (ADR 0148 GIVEN 2) is the serve-gate **refuse/warn dial** + the [ADR 0092](adr/0092-posture-keyed-transport-hop-refusal-refuse-the-insecure-phi-hop.md)
escape-clamp key, defaulting to `enforce` (byte-identical to the former production-tier refusal). It is
**decoupled** from `production_instance` — a PHI *staging* box is now strict by default too. `enforcement`
gates every "still refused" clause below; `enforcement = warn` downgrades them all to loud warnings. The
dial itself is named by `security_loosenings()`, whose list the start's `config_loaded` audit row records.
That row is best-effort: at least some of those rows record no list, such as a start whose snapshot step
failed, and a failed write logs an ERROR and the start goes on. A gate's own `AUDIT:` line is per gate: at
least the global body-window retention gate writes none at `warn`, as its entry below says.

`production_instance` defaults to the value **derived from the active environment name** (`dev` →
non-prod, `staging` → non-prod, `prod` → prod); a custom-named environment must declare it or `serve`
fails closed. It is the production **tier** — it drives the AI data-scope ceiling and the DEBUG-log
refusal, not the serve-gate dial.

**There is no data-class lever on this page any more.** `handles_real_patient_data` sat beside it and
was retired in [ADR 0186](adr/0186-retire-the-synthetic-data-declaration-every-instance-carries-patient-data.md): **every instance carries patient data**, and the PHI gates apply
unconditionally. It is refused at load. Each gate it used to relax now has to be reached by its own
switch, which is the point — the retired lever reached all nineteen without naming any of them, and
`security_loosenings()` never named it either, so the serve-time warning that fires for every
deviation on this page did not fire for the widest one the product shipped. **Not all nineteen have a
heading below**; the retired lever's own section names the two that do not, and where to reach them.

`audit_all_authorization_decisions` **changed sides on 2026-09-02** (BACKLOG #1277). It used to default
`false` and this page called that "a deliberate secure-and-usable default, not a loosening", on the
ground that full authz tracing would flood the hash-chained audit log through console polling and the
`/ws/stats` feed. **That named a surface the switch cannot reach:** the web console is server-rendered
in-process and never traverses `require()`, and `authorize_ws` fires once per *connection*. The default
is now `true`, turning it **off** is a deviation, and it has its own entry below. The owner delegated
the call to the Console on 2026-09-02; the Console decided ([ADR 0118](adr/0118-secure-by-default-security-configuration-section.md)
§5, amended).

---

## Deliberate deviations

### `local_access_only = false` — expose the operator API/console off this machine
- **What you lose:** the API + web console become reachable from the network, not just this host.
- **When acceptable:** a real remote-operations need, on a trusted/segmented network, with TLS.
- **Compensating controls:** keep `require_encryption_for_remote = true` (TLS required); front with a
  revocation-checking reverse proxy (`[api].tls_terminated_upstream` + `trusted_proxies`) for the
  browser's hop; it does not clear the [API revocation gate](SECURITY.md#api-revocation-gate). A managed admin host / mTLS
  (OFF-LOOPBACK-DEPLOYMENT.md).
- **Still refused:** an off-box bind with no operator certificate.
  The engine's self-signed placeholder does not count. Under the default `enforce`, nothing lifts this.
  With no declared proxy, under `[security].enforcement = warn`, `require_encryption_for_remote = false`
  (below) or `--allow-insecure-bind` lets the bind serve on the placeholder. With a declared proxy,
  [Plaintext proxy hop](SECURITY.md#plaintext-proxy-hop) applies instead.
- **`serve --host <non-loopback>` counts as this deviation**, even with no `[security]` block in the file.
  The flag is merged after the `[security]` desugar so it wins over the config, and the loader then folds
  the effective bind back into the posture view: `local_access_only` reads `false` and `listen_address`
  names the host actually bound. The exposure is therefore reported wherever loosenings are. The fold is
  **one-way**: it only ever adds this deviation, so a declared `local_access_only = false` keeps
  reporting even when the socket ends up on loopback.

### `allowed_client_networks = []` (empty) **while the console is exposed** — no source-network allow-list
> **Conditional, unlike every other entry here.** An empty list is the **secure** position on the default
> loopback bind (there is nothing off-box to restrict) and is reported as a loosening **only once the
> surface is actually exposed** — `local_access_only = false`, *or* a set `web_console_public_address`.
> That second term matters: the recommended off-box topology keeps the **loopback bind** behind a reverse
> proxy, so a bind-only test would never fire in the most-exposed supported posture.
- **What you lose:** every host that can route to the bind — or to the proxy in front of it — may reach the
  sign-in page. The engine asserts nothing about *which* networks may reach the operator surface, so the
  restriction exists (if at all) only in firewall config that `GET /security/posture` cannot see.
- **When acceptable:** whenever the host firewall (or the proxy's own `allow`/`deny`) already enforces the
  restriction — which is the **stronger** placement, at SYN rather than after TLS. Leaving this empty is a
  perfectly defensible choice; it is listed so the absence is *visible*, not to push you into setting it.
- **Compensating controls:** the host-firewall `-RemoteAddress` rule
  ([ANTIVIRUS-FIREWALL.md](ANTIVIRUS-FIREWALL.md)); nginx/Caddy `allow`/`deny`; network segmentation.
- **Before setting it:** read the section in
  OFF-LOOPBACK-DEPLOYMENT.md — it is **inert behind an undeclared
  proxy or NAT**, it tightens `[api].trusted_proxies` to single hosts, and a lockout costs a service
  restart ([ADR 0151](adr/0151-operator-surface-source-network-allow-list-security-allowed-client-networks.md)).
- **Still refused:** nothing — this is advisory only. An exposed bind with an empty list starts normally.

### `require_encryption_for_remote = false` — accept off-machine access without an operator certificate
- **What you lose:** it differs by surface. This is the config-file twin of the `--allow-insecure-bind`
  dev escape.
  - **The API** still serves TLS, on the engine's generated self-signed placeholder
    ([ADR 0172](adr/0172-the-engine-always-serves-tls-minting-a-self-signed-certificate-on-first-run.md)).
    No trust store vouches for it, so a remote client can authenticate the engine only by pinning that
    exact certificate. Any other client cannot tell the engine from an on-path attacker.
  - **An inbound MLLP, HTTP, DICOM SCP, raw-TCP or X12 listener** without `tls` binds in cleartext, so
    PHI crosses the network unencrypted.
- **When acceptable:** a lab/loopback-adjacent trusted, firewalled segment; never for real remote PHI.
- **Compensating controls:** network isolation; prefer an operator certificate (`[api].tls_cert_file`)
  or a TLS-terminating proxy in front of a loopback-bound engine instead.
  [SECURITY.md, Plaintext proxy hop](SECURITY.md#plaintext-proxy-hop) and
  [API revocation gate](SECURITY.md#api-revocation-gate) say what each one needs.
- **Still refused:** either bind under `[security].enforcement = enforce`, the shipped default — the
  [ADR 0092](adr/0092-posture-keyed-transport-hop-refusal-refuse-the-insecure-phi-hop.md)
  clamp cannot be relaxed by this switch or by `--allow-insecure-bind`. In every mode it also leaves at
  least the [Plaintext proxy hop](SECURITY.md#plaintext-proxy-hop) refusals, the
  [API revocation gate](SECURITY.md#api-revocation-gate) and the off-loopback `/ui` certificate refusal
  in place.

### `serve_web_console = false` — do **not** mount the browser ops console at `/ui` (surface-reducing opt-out)
> **Not a loosening — the inverse.** The console is **on by default** ([ADR 0143](adr/0143-web-console-on-by-default-disableable-with-loopback-secure-context-browser-hardening.md))
> because it is the operator UI, effectively core. Setting `serve_web_console = false` **removes** the `/ui`
> HTML/session-cookie attack surface, leaving a smaller JSON-only deployment — a surface-*reducing* opt-out
> (a hardening), listed here only for completeness. It does **not** appear in `security_loosenings()`.
- **When to disable:** a headless JSON-only deployment, or a hardened bastion where the browser console is
  not wanted.
- **Off-box note:** the default-on applies to **local loopback** binds only. On an **exposed** instance
  (a non-loopback host, a declared TLS-terminating proxy, a set `[api].trusted_proxies`, or a set
  `web_console_public_address`) a
  *default-on* console **auto-degrades to JSON-only** — serving it off-box is a deliberate opt-in
  (`serve_web_console = true` with TLS + `web_console_public_address`). The `/ui` surface stays *stricter*
  than the JSON API: an explicitly-enabled console off-loopback is refused without an operator
  `[api].tls_cert_file`, and that refusal holds even under
  `--allow-insecure-bind`. `serve` refuses a missing `web_console_public_address` behind a declared
  terminator (`[api].tls_terminated_upstream`). Under `enforce` it also refuses one behind a proxy named
  in `[api].trusted_proxies` alone, for the ASVS 12.1.1 probe (vault BACKLOG #3538; the
  `trusted_proxies` row of [CONFIGURATION.md](CONFIGURATION.md#api) has the rule). With an operator
  certificate, no proxy and no address, this check only warns: the `/ui` origin checks then use the
  request Host, and passkeys fail closed until the address is set. Other gates can still refuse that
  start, at least the [API revocation gate](SECURITY.md#api-revocation-gate) and MFA-at-exposure.

### `encrypt_stored_data = false` — let a PHI instance start with no encryption key
- **What it does:** it sets the **same** keyless-PHI opt-out that turning on `allow_unencrypted_phi` sets. The
  settings loader folds both into one internal switch, `[store].allow_unencrypted_phi`, and the refusals
  read that switch, not this key. So everything the next entry says about `allow_unencrypted_phi` applies
  here too, with one wording gap: the startup AUDIT line, the warning and the strict-enforcement refusal
  all name `[security].allow_unencrypted_phi` even when this key is the one you set. Search for both
  names.
- **What you lose:** the keyless-PHI refusal. A PHI instance with **no** key starts, and its message bodies,
  summary/metadata (MRN + patient name) and error columns are stored **unencrypted** at rest (only volume
  encryption would protect them). A configured key **still encrypts**: this key does not turn encryption off.
- **When acceptable:** the same cases as `allow_unencrypted_phi` below. Prefer that name, which says what the
  switch does.
- **Compensating controls:** OS/volume encryption; restricted DB file permissions.
- **Still refused:** the same refusals as `allow_unencrypted_phi` below, and nothing more.
  `[store].require_encryption = true` still wins, and under **strict enforcement** (`enforcement = enforce`,
  the default) a keyless start also needs `allow_unencrypted_phi_under_strict_enforcement = true`. This
  bullet used to say a PHI instance still refuses **unless `allow_unencrypted_phi` is also set**. The code
  never did that; it treats this key as that opt-out (BACKLOG #1906).
- **The audit chain:** a store that runs keyless also writes a keyless audit chain, and adding a key later
  does not key it. The rule is stated once, in [ASVS-L2-PHASE0-CHANGES.md](ASVS-L2-PHASE0-CHANGES.md)
  section 4, the *Audit chain* row.

### `allow_unencrypted_phi = true` — start a PHI instance with no encryption key
- **What you lose:** the keyless-PHI refusal; a PHI instance boots and stores PHI unencrypted at rest.
- **When acceptable:** a deliberate, audited operational choice on a host where volume encryption protects
  the data path, pending key provisioning.
- **Compensating controls:** volume encryption; a startup **AUDIT** line records the override.
- **Still refused:** `[store].require_encryption = true` (the plumbing "force a key even on synthetic") wins
  over this; and under **strict enforcement** (`enforcement = enforce`, the default) this flag alone is **no
  longer enough** — keyless start additionally requires `allow_unencrypted_phi_under_strict_enforcement = true`
  (below), otherwise `serve` exits 2.

### `require_sign_in` — RETIRED, and refused at load
This section is kept rather than deleted, because the compensating control it named rested on a
false premise.
- **It said:** turning sign-in off was acceptable for a loopback-only embedding or dev harness, with
  *"a loopback bind with no declared TLS terminator"* as the compensating control.
- **Why it went (vault BACKLOG #2719):** a loopback bind limits who can reach the API, not who did.
  Every request ran as one shared system identity, so each audit row named the same actor and the
  same address, and one local user could not be told from another or from a process. Every
  instance carries patient data (ADR 0186), so the mode had no in-scope use. It could not repair
  an account either: with no auth service, creating an account, unbinding one and reading the audit
  log all answered 503.
- **What replaced it:** nothing. Sign-in is always on, on every bind, at any `enforcement` level,
  and no setting turns it off. A config or environment that still sets `[security].require_sign_in`, or the
  `[auth].enabled` key it had replaced, is refused at load as REMOVED. For a site whose every
  Administrator signs in through an outside service, the answer is a local Administrator made
  before the outage ([SECURITY.md](SECURITY.md#keep-a-local-administrator)).
- **For embedders and tests only:** the app factories still take `allow_no_auth=True`. `serve` never
  passes it.
- **Where the open mode is reported:** `GET /security/posture` on such an app names it as
  `allow_no_auth`, with no auth service attached. It is an app opt-in, not a setting, so it is not
  in the registry (`security_loosenings()`) and has no row in the tables on this page. So
  `messagefoundry security show` would never name it: that command reads settings, and no
  setting holds it. `create_managed_app` also logs one WARNING at build; `create_app` does not.

### `require_mfa = false` — single-factor sign-in
- **What you lose:** every account with no second factor enrolled, Administrators included,
  authenticates with a single factor. The one exception is an OIDC sign-in that carries an amr/acr
  claim checked while `[auth].oidc_require_mfa_claim` is on. Directory accounts are in that set
  (BACKLOG #1144): a Kerberos session mints MFA-pending, and this knob is the only thing that lets it
  through the gate without an engine factor. An enrolled account owes its factor only while it keeps
  one, and its holder may remove the last.
- **When acceptable:** a loopback single-operator box where the second factor adds friction without a
  network exposure.
- **Compensating controls:** keep the bind loopback; enable `admin_new_ip_step_up` if exposed.
- **Still refused:** an **exposed PHI** bind with `require_mfa` off refuses to start under **strict
  enforcement** (`enforcement = enforce`, the default; warns at `enforcement = warn`) — unless
  `allow_single_factor_admin_when_exposed = true` (below) explicitly lifts that refusal to the same audited
  warning while staying at `enforce`.

### `sign_out_after_idle_minutes` / `max_session_hours` — longer sessions
- **What you lose:** a longer idle/absolute session window widens the hijack replay window.
- **When acceptable:** operational ergonomics on a trusted host.
- **Compensating controls:** keep them bounded; shorter is safer.
- **Where it is reported:** `security_loosenings()` names a value above `30` minutes or `12` hours
  (vault BACKLOG #2600), so the serve-time warning, `messagefoundry security show` and
  `GET /security/posture` list it. A value below `1`, or above a year (`525600` minutes or
  `8760` hours), is refused at load (BACKLOG #5772). `messagefoundry security show` and the `security set` preview read
  both limits from the file's `[security]`, the authored values `show` prints. When a
  `MEFOR_SECURITY_*` variable in the operator's shell sets a limit to a value other than the
  file's, and that value is itself a loosening, it is named too, after the authored entries and
  beside any entry for the file's own value, with a risk that starts by naming the variable. Where
  the load and the `[security]` read disagree with no such variable set, as a concurrent edit
  between the two reads leaves them, the entry says the two reads disagreed instead. A
  variable equal to the file's value, or one whose value is no loosening, adds no entry. Only the
  two session limits get this: a `MEFOR_SECURITY_*` variable for another switch, at least
  `require_mfa` and `block_unlisted_outbound`, is not named. It needs a whole-file load that ran
  and succeeded, so a report the failed load left partial names none, and so does `security show` on a file that does
  not exist yet; `security set` on a new file loads what it wrote, and names it, except a `set`
  that changed no key where no file exists, which writes none and names none. The variable also
  feeds that load, so one the load refuses makes the report partial, or refuses the edit. The IDE
  security editor marks a value above the default it is shown.

### `block_unlisted_outbound = false` — allow-any outbound egress
- **What you lose:** deny-by-default egress; a transform may send to **any** destination (PHI exfiltration
  risk) once a transport's `[egress].allowed_*` list is empty.
- **When acceptable:** a synthetic/dev instance, or where every destination is otherwise controlled.
- **Compensating controls:** enumerate `[egress].allowed_*` per transport; network egress filtering.
- **Still refused:** a **PHI** instance with fully-open egress refuses to start under **strict enforcement**
  (`enforcement = enforce`, the default; warns at `enforcement = warn`). Leaving this unset keeps
  deny-by-default **on**; [CONFIGURATION.md `[egress]`](CONFIGURATION.md#egress) says what that does.
- **Not opened by it:** at least `[egress].allowed_proxy`, `allowed_ech_sidecar` and
  `allowed_recipient_domains` stay deny-by-default under this opt-out, so an empty one still refuses
  the forward proxy, the ECH sidecar or the `Email()` destination it gates.

### `delete_message_bodies_after_days = 0` / `allow_keeping_phi_indefinitely = true` — unbounded PHI retention
- **What you lose:** PHI message bodies accumulate at rest without bound (data-minimization failure).
- **When acceptable:** a documented retention requirement that genuinely needs keep-forever, accepted in
  writing.
- **Compensating controls:** a bounded window (e.g. 30 days). Under `enforcement = enforce`, a startup
  **AUDIT** line records the override. Under `enforcement = warn` the gate writes no **AUDIT** line for it:
  with no opt-out it prints a plain `warning:` line to stderr, and with `allow_keeping_phi_indefinitely = true`
  it prints nothing about the window. At least `security_loosenings()` still carries it, and what that names
  depends on when it is read. The start's posture warning runs before the gate, on the settings as written: it names the
  switch, and `delete_message_bodies_after_days` only on an explicit `0`. `serve` then folds the effective
  window back into `[security]`, so at least `GET /security/posture` and the list the start's
  [best-effort](#the-switches) `config_loaded` audit row records read the effective value: with the switch set
  and that window unset, they name `delete_message_bodies_after_days` too, though nobody wrote `0`.
  `messagefoundry security show` runs no gate and reads the file as written, so it does not.
  `security_loosenings()` does not read the other auto-bounded windows: at least `dead_letter_days`,
  `reference_snapshot_days` and `processed_archive_days` can stay at `0` with no entry in any
  `security_loosenings()` reading.
- **Still refused:** a **PHI** instance whose PHI-body window is set **explicitly to `0`** refuses under
  **strict enforcement** (`enforcement = enforce`, the default) unless `allow_keeping_phi_indefinitely = true`
  (which downgrades the refusal to a loud audited warning). This bullet used to say the 30-day auto-bound of
  an *unset* window happened only at `enforcement = warn`. It happens on **both** dials, so the refusal above
  is reached only by an explicit `0` — or by the opt-out itself, which suppresses the auto-bound and therefore
  leaves an unset window unbounded.

### `allow_keeping_<tier>_indefinitely = true` — one retention tier with no window
- **What it covers:** one tier each, never several. `allow_keeping_transform_state_indefinitely`,
  `allow_keeping_search_presets_indefinitely`, `allow_keeping_app_logs_indefinitely` and
  `allow_keeping_backup_archives_indefinitely` acknowledge `state_max_age_days`, `search_preset_days`,
  `app_log_days` and `[backup].retention_keep` at `0` (BACKLOG #1967, owner ruling 2026-09-24).
- **What you lose:** that tier accumulates without bound. Transform state and search presets are PL-2;
  app logs and backup archives are PL-1.
- **When acceptable:** for transform state, until state has an eviction key that a read moves. A window
  there deletes by write time and can remove a correlation entry a Handler still reads. For the other
  three, a documented reason to keep the tier.
- **Compensating controls:** a window on the tier. Each honoured switch writes a WARNING-level startup
  **AUDIT** line naming the tier.
- **Still refused:** under `enforcement = enforce`, a tier with neither a window nor its own switch.
  `allow_keeping_phi_indefinitely` does not count here.

### `audit_all_authorization_decisions = false` — narrow the authorization trail to the sensitive surface
- **What you lose:** every authenticated **read** is authorized and **not recorded**. Only the fixed
  state-changing / configuration / user-management set leaves an `auth.permission_granted` row, so the
  trail can no longer answer *what did this account actually reach*. The loss is silent and cannot be
  repaired afterwards: the rows were never written, and nothing anywhere reports the gap.
- **When acceptable:** a measured audit-volume problem on a busy JSON-API deployment, taken as an interim
  step. The volume this switch adds is one row per authenticated request per `require()`-gated route,
  bounded by your API clients' polling cadence — the browser console contributes none of it, because it
  never traverses `require()`.
- **Compensating controls:** ePHI access stays audited either way (the tamper-evident chain and the
  message-event compliance floor are unconditional), and `auth.permission_denied` is still written on
  every refusal at either value. Prefer slowing the polling client, or ask for the rate/sampling bound on
  read grants, over turning the trail off.
- **Still refused:** nothing. This switch is advisory-only — it changes what is recorded, never what is
  permitted, so no serve gate keys on it at any posture.

### `allow_single_factor_admin_when_exposed = true` — lift the strict-enforcement single-factor-at-exposure refusal
- **What you lose:** on a **PHI** instance under **strict enforcement** (`enforcement = enforce`, the default)
  whose admin surface is exposed (an off-loopback bind, or a declared reverse proxy: `[api].tls_terminated_upstream`
  or a set `[api].trusted_proxies`, vault BACKLOG #2251) with `require_mfa` off,
  MessageFoundry normally **refuses to start**. Every account with no second factor enrolled,
  Administrators included, would then sign in over the network with a single factor. The one
  exception is an OIDC sign-in that carries an amr/acr claim checked while
  `[auth].oidc_require_mfa_claim` is on. This ack **downgrades that refusal to a loud warning with a startup
  AUDIT line** (the warn-and-start `enforcement = warn` takes, scoped to this one control, plus that line,
  which this gate does not write under `enforcement = warn`), so the instance boots single-factor while
  staying at `enforce`.
- **Scope correction ([BACKLOG #326](BACKLOG.md)):** "a declared reverse proxy" above means
  `[api].tls_terminated_upstream` or a set `[api].trusted_proxies` — the bind-and-proxy posture,
  **independent of the browser console**. The
  shipped predicate additionally required the console to be *served*, which the ADR 0143 auto-degrade had
  already turned off, so a loopback-behind-a-declared-proxy instance would not have reached this refusal at
  all on first deployment and this ack would have had nothing to lift there. The wording in this section was
  already the intended scope; the code now matches it, and the ack itself is unchanged. An **undeclared**
  proxy (a set `web_console_public_address` with neither `tls_terminated_upstream` nor `trusted_proxies`)
  stays outside the predicate
  — nothing was declared, so exposure there is an inference, and an inference must not refuse. It has its
  own startup **warning**, which names single-factor sign-in directly on a PHI instance with `require_mfa`
  off; read that arm, not the ADR 0068 §8 undeclared-proxy warning, as the control for this case (§8 is
  about the `/ui` cookie and HSTS, and the ADR 0143 auto-degrade suppresses it in the same posture).
- **Corrected by vault BACKLOG #2251:** the scope correction above read "means exactly
  `[api].tls_terminated_upstream`". A loopback bind naming only `[api].trusted_proxies`, a proxy
  re-encrypting to an operator `[api].tls_cert_file`, therefore did not reach this refusal. It does now,
  and the refusal names `[api].trusted_proxies` as the trigger.
- **When acceptable:** a production exposure where the second factor is supplied by a **compensating control
  outside MessageFoundry** — an authenticating reverse proxy / mTLS admin gateway. AD/Kerberos MFA
  delegated to the directory is **no longer** one of them: BACKLOG #1144 retired that delegation, so
  this flag reaches every account with no second factor enrolled, directory ones included, and not
  only Administrators. The OIDC exception above still applies.
- **Compensating controls:** front the admin surface with an MFA-enforcing proxy; prefer `require_mfa = true`
  (native TOTP); enable `admin_new_ip_step_up`. A startup **AUDIT** line records the override and the posture
  view (`GET /security/posture`) names it.
- **Still refused:** every **other** strict-enforcement PHI floor item (cleartext off-box bind, open egress,
  unbounded retention) — this ack lifts **only** the single-factor-at-exposure refusal,
  and only at exposure. `require_mfa` off on a **loopback** bind with no declared proxy is not refused
  (no exposure), so this ack is a no-op there.

### `allow_unencrypted_phi_under_strict_enforcement = true` — permit keyless PHI under strict enforcement
- **What you lose:** a **PHI** instance under **strict enforcement** (`enforcement = enforce`, the default)
  may start **keyless**, storing PHI unencrypted at rest. This ack is required **in addition to**
  `allow_unencrypted_phi` (which alone permits keyless PHI only once `enforcement = warn`); with both set, the
  strict-enforcement keyless refusal drops to a loud audited warning while staying at `enforce`.
- **When acceptable:** a deliberate, audited choice on a host where **volume/disk encryption** protects the
  data path, pending application-key provisioning — the same rationale as `allow_unencrypted_phi`, raised to
  strict enforcement where it must be stated twice.
- **Compensating controls:** volume encryption; restricted DB file permissions; provision
  `MEFOR_STORE_ENCRYPTION_KEY` and drop both acks. A startup **AUDIT** line records the override.
- **Still refused:** `[store].require_encryption = true` still wins (unconditional); and
  `allow_unencrypted_phi_under_strict_enforcement` **alone**, without `allow_unencrypted_phi`, does **not**
  permit keyless PHI — both are required at `enforce`.
- **Note (behaviour change):** before this switch existed, `allow_unencrypted_phi` alone booted a
  production keyless instance (the keyless gate had no production branch). Requiring the second ack under
  strict enforcement is a deliberate, slight **tightening** ([ADR 0140](adr/0140-two-acknowledged-production-phi-no-loosen-carve-outs-single-factor-admin-at-exposure-keyless-phi-in-production.md);
  the ack was renamed from `allow_unencrypted_phi_in_production` by [ADR 0148](adr/0148-phi-default-posture-and-an-explicit-security-enforcement-level.md) when the dial moved from the `production` tier to `enforcement`).

### `allow_unverified_alert_smtp_tls = true` — permit an unauthenticated `[alerts]` SMTP hop
- **What you lose:** the hop carrying operator alert bodies and **every per-user security-event email**
  (lockout, password/roles change, new-IP admin action) no longer authenticates the mail relay. It
  covers **both** unauthenticated shapes: `[alerts].email_use_tls = false` (cleartext) and
  `[alerts].email_tls_verify = false` (encrypted, but any certificate is accepted). It covers a hop
  with **no login** only: with `[alerts].email_username` set, either shape is refused at load, at
  every posture, so the SMTP AUTH password never crosses (vault BACKLOG #3533). CORRECTED
  2026-10-27: this entry said the switch also let the SMTP login credential cross. An
  on-path attacker who can answer for the relay reads all of it — and, since stream 12 is the ASVS
  6.3.5/6.3.7 out-of-band channel, can also *deny* a user the notice that their account was just taken over.
- **When acceptable:** a lab/dev relay with a self-signed certificate you cannot re-issue, on a trusted
  network. Prefer pointing `[alerts].email_tls_ca_file` or `[tls].internal_ca_file` at that relay's CA —
  that keeps verification on and needs no deviation at all.
- **Compensating controls:** trusted-network placement; a relay on the same host; a startup **AUDIT** line
  records the override, `security_loosenings()` names it, and `messagefoundry check`'s `alert-smtp-tls`
  advisory prints the hop's posture and whether it is acknowledged.
- **Why an acknowledgment and not the clamped escape:** the EMAIL/DIRECT connectors key their verify-off
  refusal on `MEFOR_ALLOW_INSECURE_TLS` read through the **clamped**
  `weakened_tls_escape_permitted_here()`, which reads the construction-time hop posture. The alerts
  notifier is built in the API lifespan, **outside** `build_check_registry`'s `active_hop_posture` scope,
  where that clamp reads no posture. It used to degrade to the *unclamped* escape there and provide no
  refusal at all; since vault BACKLOG #2354 a missing posture fails closed instead, which would refuse
  the hop with no way across. Either way the clamp cannot express an acknowledgment, so this cell
  gets an explicit `[security]` acknowledgment instead — the first verify-off hop governed that way.
- **Still refused:** nothing here relaxes the connectors. This switch reaches the `[alerts]` cell only.

### `static_credential_accepted` — a backend hop runs on an unchanging credential while the refusal is on
This deviation exists only while `require_nonstatic_credentials = true`. With the refusal off, nothing
is refused, so an opt-out does nothing and is not reported.

- **What you lose:** for each hop you name, ASVS 13.2.1's ask that a backend hop use a service
  account, a short-term token or a certificate. The named hop presents a password, an API key, a static
  bearer token or a Vault token, or presents nothing at all. Whoever holds that credential can use it
  until someone rotates it by hand.
- **When acceptable:** the hop has no compliant credential kind in the product. Each hop's
  `compliant_kind` says so, and the table in
  [`CONNECTIONS.md`](CONNECTIONS.md#static-credentials-on-every-backend-hop) is the one list of
  those hops. Where a compliant kind exists, move the hop to it rather than opting out.
- **Compensating controls:** every opt-out needs a written reason, and a blank one is refused at load.
  Serve logs each honoured opt-out at WARNING with the hop name and the reason, and it also logs an
  opt-out that matches no hop. `security_loosenings()` names the opt-outs.
  `GET /security/posture` marks each opted-out hop `accepted`, and `messagefoundry check` marks it
  `[opted out]`.
- **What the reports show:** each hop's detail names what it presents and its peer, as scheme, host
  and port only. It never shows the credential, a URL path or a query.

### `enforcement = warn` — warn instead of refuse on the PHI serve-gate floor
- **What you lose:** the serve-gate **refuse/warn dial** flips from *refuse* to *warn-and-continue*, and the
  [ADR 0092](adr/0092-posture-keyed-transport-hop-refusal-refuse-the-insecure-phi-hop.md) blunt escapes
  (`--allow-insecure-bind` / `MEFOR_ALLOW_INSECURE_TLS`) are **honoured** again, only where the
  code knows this posture and only in the cells each escape reaches. What `MEFOR_ALLOW_INSECURE_TLS`
  opens, and what it never opens, the store hop among them, is stated once in
  [DEPLOYMENT.md](DEPLOYMENT.md#the-mefor_allow_insecure_tls-escape-hatch). A plain `ldap://` AD
  bind is not: it is refused at every posture, and the opt-in that this dial used to release,
  `[auth].ad_allow_insecure_ldap`, was removed (vault BACKLOG #3533). A check that reads no posture
  refuses the escape whatever the dial says (vault BACKLOG #2354).
  `MEFOR_ALLOW_INSECURE_CONFIG_SOURCE` is honoured again too, but only when this dial is set in the
  environment and not only in the settings file (its own entry below says why). This reproduces the
  historical **non-production** PHI behaviour on a box that is otherwise strict-by-default: the cleartext
  off-box bind, open-egress, and single-factor-at-exposure refusals downgrade to loud warnings,
  and an explicitly-zeroed PHI retention window warns rather than refusing. (The 30-day auto-bound of an
  **unset** window is not part of this dial — it applies under `enforce` too.) Named once by
  `security_loosenings()` and in `GET /security/posture`.
- **When acceptable:** a PHI **staging / pre-prod** box that must mirror production's *config* (so the
  encryption / egress / retention paths are exercised, not first met in production) but is deliberately run at
  warn severity during bring-up; or a custom PHI-loopback env. A stock production instance never needs it (it
  is `enforce`-equivalent already).
- **Compensating controls:** return to `enforce` before carrying real patient traffic; the warnings, the
  posture view and the start's best-effort `config_loaded` audit row keep the deviation visible. A startup
  **AUDIT** line is a gate's own, and not every gate writes one at `warn`: [*The switches*](#the-switches)
  says so.
- **Still refused (even at `warn`):** running without sign-in. No setting turns it off, on any bind,
  loopback included (vault BACKLOG #2719), so `enforcement = warn` cannot open it. The unconditional ePHI audit floor is untouched. So are the [Plaintext proxy hop](SECURITY.md#plaintext-proxy-hop) refusals, the [API revocation gate](SECURITY.md#api-revocation-gate) and the off-loopback `/ui` certificate refusal, which read no enforcement level. `enforcement` is **binary** (no `off`), and **nothing silences a
  cleartext hop entirely any more**: [ADR 0153](adr/0153-collapse-the-posture-gradient-no-data-label-may-allow-a-cleartext-hop.md)
  removed the data label from that decision and [ADR 0186](adr/0186-retire-the-synthetic-data-declaration-every-instance-carries-patient-data.md) removed the label itself. The
  per-connection `cleartext_accepted` declaration is the way to cross one, recorded per hop.

### `handles_real_patient_data = false` — RETIRED, and refused at load
This section is kept rather than deleted, because the claim it used to make is the reason the lever went.
- **It said:** *"it is a loud, audited opt-out — named by `security_loosenings()`, surfaced in
  `GET /security/posture`, and warned at `serve`"*. **Measured, the first and third were false.**
  `security_loosenings()` contained no reference to it, and the serve-time loosening warning reads that
  registry — so the widest relaxation the product shipped produced no warning line. The posture view did
  carry it, in a separate field the console rendered one style-class quieter than a real loosening.
- **What replaced it:** nothing, deliberately. Relax the one you mean — `allow_unencrypted_phi`,
  `block_unlisted_outbound`, `allow_keeping_phi_indefinitely`,
  `allow_single_factor_admin_when_exposed`, `allow_unverified_alert_smtp_tls`, a per-connection
  `cleartext_accepted`, or the `enforcement` dial. **That list is at least, not every:** the retired
  lever reached nineteen gates and this page does not carry a heading for each of them. Two it reached
  are named here because they have no heading of their own —
  `[alerts].security_notifications_required` accepts the pull-only security-event feed instead of a
  configured channel, and revocation is attested either **per connection** with
  [`tls_revocation_attested`](#tls_revocation_attested--true-on-a-connection--revocation-checked-outside-the-engine)
  or **process-wide** with the environment variable `MEFOR_TLS_REVOCATION_ATTESTED`, which no longer
  crosses an enforcing outbound hop.
- **Setting it now fails the start**, with a message naming those switches. See [ADR 0186](adr/0186-retire-the-synthetic-data-declaration-every-instance-carries-patient-data.md).

### `[store].aad_bind = false` — at-rest values are no longer bound to their cell
- **What you lose:** the per-value GCM tag stops covering the `(table, column, row)` cell the value lives
  in, so a ciphertext **cut and pasted from one cell into another decrypts successfully** instead of
  failing its auth tag. An attacker (or a bug) with write access to the store can move a body, a TOTP
  secret or an audit detail into a different row and have the engine accept it as that row's content.
  Confidentiality is unchanged; what is lost is at-rest **integrity binding** (ASVS 11.3.3).
- **When acceptable:** when you need the frozen `mfenc:v1` at-rest format specifically — a byte-identical
  restore target, an external tool that parses the v1 marker, or a forensic comparison against a v1
  backup. It is also a no-op either way with **no `[store].encryption_key`**: the identity cipher has no
  tag to bind, so on a keyless store this switch changes nothing. The registry still *reports* it (the
  key is env-only and not on `[store]`, so `security_loosenings()` cannot gate on it) — the risk text
  carries the caveat instead, so a keyless dev box reads "no effect without a store key" rather than a
  weakness it does not have.
- **Compensating controls:** database-level access control (the cell-move attack needs store write
  access); `[store].cipher_provider = "vault_transit"`, which binds the AAD **unconditionally**
  (`mfenc:v3`) regardless of this switch; the tamper-evident audit chain, which detects reordering of
  audit rows independently.
- **Reversible:** yes, in both directions. Legacy `v1` rows always decrypt (dual-read) and
  `messagefoundry rotate-key` upgrades them `v1`→`v2` in place, so turning it back on does not strand an
  existing store. See [ADR 0019](adr/0019-pluggable-keyprovider-hsm-kms-vault.md) (2026-07-28 amendment).

### `[store].allow_unmarked_ciphertext = true` — an unmarked value in an encrypted column reads back as plaintext
- **What you lose:** the refusal that protects an encrypted column against a **downgrade**. On a keyed
  store, a non-blank value with no `mfenc:` marker is a stripped marker or a planted plaintext row, and
  with this off it is refused (`CipherError`) and alerted (`integrity_drift`, subject `store-cipher`).
  With it on, that value is returned as the row's content, and the next keyed open or `rotate-key`
  seals it into genuine ciphertext, after which no evidence of the substitution survives. Cell binding
  (`aad_bind`) does not cover this: a moved ciphertext has a tag to fail, and a plaintext value has none
  (ASVS 11.3.3, BACKLOG #1169).
- **When acceptable:** a store that holds legitimate unmarked values in a column that is already
  sealed. One example is rows written by a keyless run of a store that was keyed before. Since
  BACKLOG #3383, a keyed open records each column in `keyed_surface`. A recorded column stays sealed
  even with no ciphertext in it, so this covers a table that had emptied out too. Turn it on for one
  keyed open to seal them, then turn it back off. It does not seal a blank on a column that is
  already sealed: an empty body such a run left on a live queue row there stays refused at the
  claim, as a plant would be (BACKLOG #3495). A blank is sealed only by the open that first seals
  `queue.payload`, a column with no `keyed_surface` record and no ciphertext, and only on a
  `pending` or `inflight` inline row outside the `response` stage. That open seals it whether or not
  this is on. It is a no-op with **no `[store].encryption_key`**.
- **Compensating controls:** database-level access control, because planting a row needs store write
  access. Nothing in the engine detects the plant once this is on.
- **Reversible:** yes. Turning it back off refuses unmarked values again from the next read; anything
  it sealed while on stays sealed.
- **Uploads too:** on a keyed store a plaintext uploaded file is refused until `rotate-key` seals it
  (owner ruling 2026-09-23), alerting under its own subject `upload-cipher`. With this on, it is served as plaintext instead. Under
  `cipher_provider = "vault_transit"` uploads pass through either way; [PHI.md](PHI.md) §3 says why.
- **Not covered either way:** the DIRECT S/MIME connector's enveloped body.

### `[store].secure_delete = false` — a purged body's bytes stay in the SQLite file
- **What you lose:** SQLite stops overwriting what a delete frees. A retention purge blanks a body,
  and a consumed queue row is deleted, but the old bytes stay in the file's free space. Anyone who can
  read the file can carve them out until SQLite reuses the page or a `VACUUM` rebuilds the file. On a
  keyed store a sealed body stays sealed, so reading it also needs the key (vault BACKLOG #2619).
- **When acceptable:** a throughput measurement, or a store whose file nobody but the engine's own
  account can read and that is never copied off the machine. The cost of leaving it on is extra write
  I/O for each page a delete frees; `docs/CONFIGURATION.md` gives one measurement.
- **Compensating controls:** the store file's ACL; `[store].encryption_key`, which keeps a sealed
  body sealed in free space too; a scheduled `[retention].vacuum_at`, which rebuilds the file.
- **Reported only on a file-backed SQLite store.** The server backends ignore the switch, and an
  in-memory store has no file, so `security_loosenings()` names neither.
- **Reversible:** yes, from the next open. Pages freed while it was off keep their bytes until SQLite
  reuses them or a `VACUUM` runs.

### `[secret_rotation].enforce_store_key_expiry = false` — the store DEK's calendar expiry stops the engine no more
- **What you lose:** the **hard stop** on a calendar-expired data-encryption key. With it on, a DEK past
  `store_key_max_age_days + enforce_grace_days` (365 + 30 as shipped) aborts engine start under
  `[security].enforcement = enforce`, and so does a DEK whose age cannot be determined at all. With it
  off, that same key keeps encrypting PHI at rest indefinitely and the only remaining signal is a
  `secret_rotation_due` alert — which nobody has to answer. The engine documents an annual DEK cadence
  (ASVS 13.3.4); this switch is what makes that cadence a control rather than a suggestion.
- **What you keep:** the alert. The opt-out suppresses the refusal and nothing else, deliberately — an
  operator who accepted the risk still needs to be told the key is stale. The same key's **usage** axis
  is also untouched: it still refuses unconditionally at 2^32 encrypts, with no opt-out at all.
- **When acceptable:** a scheduled maintenance start where rotating first is genuinely impossible, or a
  restore/forensic bring-up against an old store whose key you must not rotate. Both are bounded windows.
  Leaving it off permanently means the annual cadence is unenforced.
- **Compensating controls:** none that substitute. Route `event_type = "secret_rotation"` to a transport
  somebody reads and treat `enforced = true` as an incident; the alert is the whole remaining signal.
  `GET /security/posture` and the `serve` warning name the switch on every boot, so at least the gap is
  visible.
- **Reversible:** yes, immediately — set it back to `true` (or delete the line) and restart. Nothing
  about the key or the store changes either way; only whether the engine agrees to start.

### `[cert_monitor].warn_days` or `[secret_rotation].warn_days` at `0`, or below its default — a credential reminder is off or late
Named as `cert_monitor.warn_days` and `secret_rotation.warn_days` (ASVS 6.4.5, BACKLOG #2227). A
value below the shipped default (`30` and `14` days) is named too, as the sign-in limits are when looser
than theirs: a reminder one day ahead leaves no time to renew.
- **What you lose:** the renewal reminder, or the time it gives. At `0`, the cert monitor raises no
  `cert_expiry` alert for any certificate or CRL file it watches, and a service caller's client
  certificate is never flagged as near expiry. At `0`, the periodic rotation reminder is off:
  nothing reminds anyone ahead of a due date, or later while a secret runs overdue. Before this
  entry, each showed only as a debug line from its runner.
- **What you keep:** at least the start-time expiry checks, whatever `warn_days` is, and only where
  they can run. Under `enforcement = enforce`, on a store that tracks its key, a store key past
  `store_key_max_age_days + enforce_grace_days`, or of an age that cannot be determined, raises a
  `secret_rotation` alert and refuses to start under `enforce_store_key_expiry`. An expired class
  listed in `enforce_secret_expiry_classes` does the same. On a keyless or `vault_transit` store
  these checks find nothing, so with `warn_days = 0` no `secret_rotation` alert of any kind fires
  there. The `[alerts]` recipient gate counts each reminder separately, so turning one off does not
  hide the others.
- **When acceptable:** an instance where something outside the engine tracks the same certificates or
  secrets and reminds a person in time.
- **Compensating controls:** that outside tracker, and a calendar entry per credential.
- **Reversible:** yes. Set the default or more, or delete the line, and restart.

### `[cert_monitor].check_interval_seconds` or `[secret_rotation].check_interval_seconds` above its default — a credential reminder is later
Named as `cert_monitor.check_interval_seconds` and `secret_rotation.check_interval_seconds` (ASVS
6.4.5, BACKLOG #2008). Each runner scans once at start, then once per interval, so a longer interval
than the shipped default (`43200` and `86400` seconds) is named while that reminder is on. Using the
default as the bound is a judgment, not a measured threshold, made as the sign-in limits are read
against theirs. With `warn_days = 0` the reminder is already named as off, so its interval is not
named as well. A value that is not a finite number above `0` is refused at load.
- **What you lose:** time. A certificate, CRL file or secret that enters its warn window after start
  waits up to one interval plus up to two scans' duration for its first reminder, which spends part
  of the lead `warn_days` gives.
  The lead counts whole days, so the window opens `warn_days + 1` days before a certificate or CRL
  expires or a secret's due day ends, and an interval of at least that can put the first reminder
  after that point,
  and at an interval of a year nothing is reminded until the next restart. `[cert_monitor]`'s
  interval also throttles the handshake alert for a service caller's expiring client certificate,
  so that alert repeats no more often than once per interval.
- **What you keep:** the scan at each start, and the first handshake alert for each expiring client
  certificate, which fires immediately whatever the interval. For `[secret_rotation]`, also the start-time expiry
  checks the entry above describes; `[cert_monitor]` has no start-time check beyond its first scan.
- **When acceptable:** an instance that restarts more often than the interval, or where something
  outside the engine tracks the same credentials.
- **Compensating controls:** a scheduled restart, that outside tracker, or a calendar entry per
  credential.
- **Reversible:** yes. Set the default or less, or delete the line, and restart.

### `[[alerts.rules]]` that send a credential reminder to no transport — the reminder is recorded but nobody is told
Named as `alerts.rules`, with each rule's position, its `id`, and the reminder events it can match
(ASVS 6.4.5, BACKLOG #2008).
- **What you lose:** the notice. A rule whose `event_type` is `any`, `initial_credential_expiring`,
  `cert_expiry` or `secret_rotation`, and which sets `mute = true` or `transports = []`, or has an
  `escalate` tier with `transports = []`, sends a matching reminder to no transport. The `[alerts]`
  recipient gate has already passed by then, so nothing else says so. The engine still records the
  alert instance; it notifies nobody.
- **What the check cannot see:** it reads each rule alone. A rule whose `connection` glob or `schedule`
  never matches a reminder, or one an earlier rule always matches first, is still named. It errs toward
  naming a rule that silences nothing.
- **When acceptable:** a reminder already reaches people some other way, and the rule exists to stop a
  duplicate.
- **Compensating controls:** route the reminder events to a transport somebody reads, ahead of the
  silencing rule, since the first matching rule wins. The entry stays listed even so, because the check
  reads each rule alone.
- **Reversible:** yes. Remove the rule or narrow its `event_type`, and restart. Giving it a transport
  is not enough on its own: `mute = true` sends nothing whatever `transports` holds, and an
  `escalate` tier with `transports = []` overrides the base rule once it is reached.

### `[alerts].security_signals = false`, or a detector looser than its default — a security signal raises no alert, or a later one
Named as `alerts.security_signals`, or, with the layer on, as `alerts.security_signin_failures`,
`alerts.security_denials`, `alerts.security_body_views`, `alerts.security_export_messages`,
`alerts.security_peer_refusals` or `alerts.security_window_seconds`, the window only while any
count is above `0` (vault BACKLOG #2613).
- **What you lose:** the alert, or an early one. Refused sign-ins, refused requests, stored-body
  reads and exports still leave audit rows. A refused connection leaves no audit row, and on some
  paths no log line or `connection_event` row either, so this detector may be its only record.
  With the layer off a DEBUG log level raises no alert either. The `[alerts]` table of
  [CONFIGURATION.md](CONFIGURATION.md) says what each detector counts.
- **What stays:** the posture detector. With the layer off it still runs, so a start that records
  its loosenings raises `posture_loosened`. Its list of names can be cut before this one, as
  [SECURITY.md](SECURITY.md#audit-1) states, and the start's `config_loaded` row holds them all.
- **When acceptable:** a SIEM already reads the audit stream and pages on the same patterns. It
  does not see refused connections, and with the layer off nothing counts them, so a site that
  turns the layer off accepts losing that alert. With the layer on, a SIEM on the audit stream is
  no reason to zero or raise `security_peer_refusals`, since that detector covers what the SIEM
  cannot see. Raising it is acceptable for a listener that ordinary load holds at a connection
  cap, which the `security_peer_refusals` row of [CONFIGURATION.md](CONFIGURATION.md) describes.
  It is one setting for every inbound listener, so on every listener a larger value delays the
  refusal alert, and suppresses it outright for any burst below the raised threshold. To quiet
  one listener instead, add an `[[alerts.rules]]` row with `event_type = "peer_refused_burst"`,
  `connection = "inbound:IB_BUSY"` and `mute = true`. The rule's glob is matched against the
  alert's subject, so `connection = "IB_BUSY"` never matches `inbound:IB_BUSY`, and that rule
  loads with no warning. Neither rule is named as a loosening. A muted listener still takes one
  of the five subjects a window can name, and past those five its alert's subject is `inbound:*`,
  which that rule does not match, so it pages. Each listener counts its own refusals; the `[alerts]`
  table of [CONFIGURATION.md](CONFIGURATION.md) says when alerts share a subject.
- **Reversible:** yes. Remove the line, or set the default, and restart.

### `[auth].ad_session_recheck_seconds = 0` **with `ad_enabled`** — directory revocation stops propagating
> **Conditional**, like `allowed_client_networks`. With no directory to reconcile against, `0` is not a
> weaker choice — it is the only meaningful one — so it is reported as a deviation **only** when
> `[auth].ad_enabled` is true. The shipped `300` default is inert on a non-AD box (the reconciler also
> requires an LDAP client), which is why it does not break one.
- **What you lose:** an AD account that is **disabled or deleted keeps its live engine sessions**. The
  only remaining bound is the `[security].max_session_hours` cap (12 h) and idle timeout — so a
  terminated employee can hold an authenticated operator session, with PHI access, for up to half a day
  after the directory says otherwise. The same loop also revokes on **group-membership change**, so role
  removals stop propagating too.
- **When acceptable:** a directory whose service-account bind budget genuinely cannot absorb one bind per
  signed-in user per interval; a deployment where operator sessions are already short-lived by policy; or
  a break-glass window while a DC problem is diagnosed. Prefer **raising the interval** (it is floored at
  60 s, not capped) over turning it off.
- **Compensating controls:** lower `[security].max_session_hours` and `sign_out_after_idle_minutes` so an
  orphaned session expires sooner; revoke sessions manually on offboarding; keep the audit trail
  (`auth.ad_session_revoked`) under review. The reconciler is **fail-open** on DC unavailability by
  design, so it was never a substitute for these.
- **See:** [ADR 0079](adr/0079-kerberos-idp-session-coordination.md) (2026-07-28 amendment).

### The directory reconciler's knobs looser than their defaults **while it runs** — revocation arrives later, or a pass aborts it
> **Conditional** on the reconciler running: `[auth].ad_enabled` with a non-zero
> `ad_session_recheck_seconds` (vault BACKLOG #2600). With it off nothing reads these, and the `0`
> interval is named by the entry above. Each is named alone, with its value or its default.
- **What you lose:** a revocation the directory calls for arrives later when
  `ad_session_recheck_seconds` is above `300` s, when `ad_session_recheck_strikes` is above `2` (a pass
  revokes only after that many in a row find the account absent or disabled), or when
  `ad_session_recheck_max_users` is below `200` (a larger estate takes more passes to cover). A
  longer interval also delays the outage page, in the next bullet. The strike count delays at least an account found absent or disabled, or one whose account control
  cannot be read; a role or scope change revokes on the first pass. The mass-revoke circuit breaker
  aborts a pass that would revoke more than **both** `ad_session_revoke_max` accounts and
  `ad_session_revoke_max_fraction` of the accounts it probed, and an aborted pass revokes nothing.
  A value below either default aborts a smaller wave of genuine offboarding or demotions, and keeps
  aborting while those accounts stay as they are. So does a smaller per-pass budget, since fewer
  accounts probed is a smaller denominator. Each abort writes an ERROR and an audit row. The two
  breaker thresholds are named only while the budget is above the cap, since otherwise the breaker
  cannot trip at all.
- **What you lose, the outage page:** every pass that reads the directory unreachable revokes nothing,
  so while an outage lasts no directory disable or deletion reaches a signed-in session. The engine
  pages on the pass that brings the count of such passes to `ad_reconcile_outage_passes` (vault
  BACKLOG #3709); a pass that asks nothing, or whose every probe failed or faulted with one fault at
  least, neither counts nor ends the run. A value above `3` delays that page. One less than the
  value, times `ad_session_recheck_seconds`, after the first outage pass is only the least delay:
  the passes are an interval apart plus each pass's own run, and an outage pass waits out a directory
  timeout for each account it probes, so a larger estate, a larger per-pass budget or a longer
  `ad_connect_timeout` stretches it too. Each outage pass still logs a WARNING and writes an
  `auth.ad_reconcile_skipped` audit row; only the page waits. The table row above gives the load's
  bound.
- **What you lose, the unreachable-account page:** the page about one account the directory keeps
  failing for (vault BACKLOG #3100) counts that account's own probes, not outage passes: it pages
  once `ad_reconcile_outage_passes` of its last `2 * ad_reconcile_outage_passes - 1` probes fail,
  in a row or alternating with answers (vault BACKLOG #3709). Its time runs from that account's
  first failing probe, not from the first outage pass. A value of `ad_reconcile_outage_passes`
  other than `3` changes which failure patterns raise this page, and when. It does not simply
  delay it: a pattern that pages at one value may never page at another. A longer
  `ad_session_recheck_seconds`, or an `ad_session_recheck_max_users` below `200` in an estate
  larger than the budget, spaces this account's probes further apart, which changes which failures
  that vary over time raise this page, and when. A failure bounded in time can end before it pages
  at all. The
  `ad_reconcile_outage_passes` row of [CONFIGURATION.md](CONFIGURATION.md) states when it comes.
- **Not named:** fewer strikes, a larger budget, or a higher brake threshold. Each ends sessions
  sooner or ends more of them, and none keeps a session the directory withdrew, though a larger
  budget can stretch the outage page, as the bullet above says. Nor is a shorter
  outage run: it pages sooner and changes no revocation. A higher brake
  threshold costs availability instead: a misconfigured search base, or a lost read right, signs out
  a wider wave before the brake holds. Load refuses a fraction of `1.0` while the reconciler runs,
  and warns of a budget at or below the cap (BACKLOG #3085).
- **When acceptable:** a directory that cannot absorb the bind load of the defaults, or an estate whose
  ordinary offboarding waves trip the default brake. For a longer outage run: a directory whose
  routine maintenance makes it unreachable for longer than the default run, where the page would
  otherwise fire on every window.
- **Compensating controls:** keep `[security].max_session_hours` and `sign_out_after_idle_minutes`
  short, and revoke sessions by hand on offboarding. Against a longer outage run, alert on the
  per-pass `auth.ad_reconcile_skipped` audit rows or their WARNING instead of waiting for the page.
- **Reversible:** yes, immediately — restore the default (or delete the line) and restart.

### `[auth].ad_connect_timeout`, `ad_receive_timeout` or `ad_group_search_deadline` above its default **with `ad_enabled`** — a stalled directory call holds a thread longer
> **Conditional** on `[auth].ad_enabled`, since nothing reads the timeouts with no directory (vault
> BACKLOG #2567, ASVS 13.1.3). Each is named on its own once it is above its default: `10` s for the two timeouts, `120` s for the deadline (vault BACKLOG #3696). A shorter timeout
> fails a stalled call sooner, which is stricter, and is not named. None has an off value: the
> row in the table above gives what the load refuses.
- **What you lose:** each directory call runs in a worker thread until the domain controller answers
  or a timeout ends. That covers at least a sign-in, a step-up and a session recheck. One call can
  wait on several connects and reads, each bounded on its own. With a longer timeout, a controller
  that has stopped answering holds each thread longer, so stalled calls tie up the thread pool that
  sign-in shares for longer. A longer `ad_group_search_deadline` holds the thread while a slow
  controller keeps sending pages of the nested group search, since each page is still bounded by
  `ad_receive_timeout`.
- **When acceptable:** a directory reached over a slow link, where `10` s is measured to be too short
  for a healthy round trip, or `120` s too short for a healthy nested group search of the largest
  account. A search refused at the deadline fails that directory call, a sign-in for example, and
  the reconciler pages for that account rather than re-reading its roles and scope.
- **Compensating controls:** none bounds how many calls stall at once. The sign-in rate limit paces
  how many start per window, not how many are held, and a session recheck does not pass it. So
  raise the timeout only as far as the measured round trip, or the measured group search, needs.
- **Reversible:** yes, immediately — restore the default, `10` for the two timeouts and `120` for the
  deadline (or delete the line), and restart.

### `[auth].require_action_step_up = false` — the action-bound step-up falls back to the session window
> Reported whenever it is `false` (vault BACKLOG #2600). The default is `true`
> ([ADR 0077](adr/0077-action-bound-step-up.md)).
- **What you lose:** a fixed set of routes asks for a fresh proof bound to that one action, used
  once. The `require_action_step_up` row of [CONFIGURATION.md](CONFIGURATION.md), under `[auth]`, lists them.
  With the switch off, those routes accept the session-wide step-up window instead. At least a
  local sign-in that owes no further factor, unless the first-seen address check withholds the
  window, a combined sign-in (a passkey one included) from any address, a TOTP
  or recovery code on any session but an `oidc` one, and a passkey assertion that
  completes a pending factor with the user-verification flag, on any session but an `oidc` one,
  can open that window; that flag is
  the authenticator's own report ([ADR 0068](adr/0068-browser-webauthn-passkeys-offloopback.md),
  2026-11-14 amendment). The `step_up_max_age_seconds` row of [CONFIGURATION.md](CONFIGURATION.md)
  says when that check withholds the window, and that it fails open, so the window opens, when the
  sign-in carries no client address or the known-address record cannot be read. So a session taken over inside it can, with no fresh proof, at
  least bind an authenticator, disable MFA where `[security].require_mfa` does not refuse the
  disable, end the account's other sessions, reset another
  account's password or factor, inject a message, export bodies in bulk, purge a queue or reload
  config. CORRECTED 2026-11-26 (vault BACKLOG #8391): this read "At least a sign-in" and gave the
  three consequences "bind an authenticator, inject a message or export bodies in bulk" as the
  whole list.
- **When acceptable:** a site that has chosen the earlier session-window behaviour, for example
  while a client that cannot send the bound proof is updated.
- **Compensating controls:** keep `[auth].step_up_max_age_seconds` short, keep
  `[auth].admin_new_ip_step_up` on, and restrict the operator surface with
  `[security].allowed_client_networks`.
- **Where it is reported:** `security_loosenings()` names it, so the serve-time warning,
  `messagefoundry security show` and `GET /security/posture` list it. Nothing refuses it.
- **Reversible:** yes, immediately. Set it back to `true`, or delete the line, and restart.

### `[auth].password_check_breached`, `password_check_context` or `password_check_username` `= false` — a local-password screen is off
> Each is reported whenever it is `false` (vault BACKLOG #2600), under its own name. All three
> default to `true`. They screen local passwords.
- **What you lose:** with `password_check_breached` off, a password is not checked against a
  common and breached password list when it is set: neither the bundled list nor a site list in
  `[auth].password_breach_corpus_file`. With `password_check_context` off, it
  is not checked for context words, neither the shipped terms nor
  `[auth].password_extra_context_words`. With `password_check_username` off, it may contain the
  account's own username.
- **When acceptable:** `password_check_breached = false` is the documented way to start when the
  bundled list cannot be read and the wheel cannot be reinstalled yet.
- **Compensating controls:** keep `[auth].password_min_length` at its default or longer, and keep
  `[security].require_mfa` on.
- **Where it is reported:** `security_loosenings()` names each, so the serve-time warning,
  `messagefoundry security show` and `GET /security/posture` list it. Nothing refuses one.
- **Reversible:** yes. Set it back to `true` and restart. Passwords set while a screen was off are
  not re-screened.

### `[auth].admin_new_ip_step_up = false` — a new client address mid-session goes unchallenged
> Reported whenever it is `false`. No sign-in condition applies, since no setting turns sign-in off
> (vault BACKLOG #2825). The default is `true` since BACKLOG #288
> (owner ruling 2026-09-26); before that it shipped off, with an exposure-time advisory.
- **What you lose:** a session token presented from a **client address it has not verified from**
  can perform a sensitive admin action on the strength of the ordinary step-up window alone, and can
  read message bodies and call the paced writes with no step-up at all (vault BACKLOG #2620). Nothing
  writes `auth.new_address_reverify_required`, nothing notifies the account holder, and nothing forces a fresh
  step-up. A stolen token replayed from another host is the case this signal exists for.
- **When acceptable:** a deployment whose operators reach the console through a pool of egress
  addresses that rotates between requests (some NAT and VPN concentrators do). With the signal on,
  each change of address would re-prompt the sensitive actions, and would refuse at least the
  message reads and the paced writes until the session re-verifies from the new address (on the
  console, by sending the browser to `/ui/reauth`; vault BACKLOG #2620). Declaring `[api].trusted_proxies` correctly fixes the proxy case
  and is preferred over turning this off.
- **Compensating controls:** keep `[auth].step_up_max_age_seconds` short and `require_action_step_up`
  on, restrict the operator surface with `[security].allowed_client_networks`, and review the
  `auth.login_new_ip` rows the sign-in signal still writes. That signal has no switch.
- **Reversible:** yes, immediately — set it back to `true` (or delete the line) and restart.

### `[auth].login_rate_limit_enabled = false`, or a limit looser than its default — sign-in attempts go less paced
> Reported whenever set, since no setting turns sign-in off (vault BACKLOG #2825). Each of these
> values is reported under its own key
> ([BACKLOG #1131](BACKLOG.md), ASVS 6.1.1). The owner ruled on 2026-09-27 that a silent weakening here
> keeps ASVS 6.1.1 at partial.
>
> | Value | What loosens |
> |---|---|
> | `login_rate_limit_enabled = false` | Both sign-in limits, per address and across all clients, and the per-user limit on credential ceremonies. None is built. |
> | `login_rate_limit_window_seconds` of `0` | The same three are off. The limiter ages every attempt out before it counts it, while the enable switch still reads as on. |
> | `login_rate_limit_window_seconds` below `60` | The same three admit their counts once per that window instead of once per minute. A tiny window, such as `1e-6`, admits nearly every attempt. |
> | `login_rate_limit_per_ip = 0`, or above `10` | The per-address sign-in limit, and the per-user ceremony limit, which reads the same number. `0` turns both off. |
> | `login_rate_limit_global = 0`, or above `60` | The all-clients sign-in limit. `0` turns it off. |
>
> Each value above also loosens, the same way, the two audit-row budgets built on these keys:
> the repeated-credential budget and the IdP step-up return's (controls 10 and 11 of the
> [6.1.1 protection set](SECURITY.md#the-documented-protection-set-asvs-611), BACKLOG #2454,
> #3965). Control 11's row states what each value does to the step-up return's budget, its
> backstop and page included. The report names only the limits in the table.
>
> The **credential ceremonies** are re-auth, password change, MFA enrolment, and the console's
> second-factor step at sign-in (`POST /ui/mfa`); [SECURITY.md](SECURITY.md) lists the routes. With the
> limiter off, a count or window changes nothing, so only `login_rate_limit_enabled` is named, and a
> window of `0` likewise stands in for its counts. A short window is not named when every count
> it paces is `0`, since it then paces nothing; each zeroed count is named instead. **The cutoff is the shipped default, not a
> judged threshold.** Any value looser than the default is named, so a huge count or a tiny window is
> reported like an off value, with text that says *looser than the default of* rather than *off*. A
> value at or stricter than the default is not reported. A **negative** count or window does not load
> (BACKLOG #5318): a negative per-address count refused every attempt after an address's first in a
> window, a negative all-clients count refused every attempt, the first included, and a negative window aged
> every attempt out, as `0` does. A window that is not a number, or is infinite, does not load
> (vault BACKLOG #2466): a `NaN` or `+inf` window never ages an attempt out, so once the count filled
> the limiter would refuse every sign-in until a restart. A window above `86400` s (one day) does
> not load either, since a huge finite one does the same in practice. Both rules hold for
> `phi_read_rate_limit_window_seconds` and `admin_write_rate_limit_window_seconds` too.
- **What you lose:** a password spray across many usernames never trips one account's lockout, and these
  limits are what slow it. With the per-address limit off, one client may try as fast as the all-clients
  limit allows. With the all-clients limit off, a spray spread across many addresses grows with the number
  of addresses the attacker holds. With the ceremony limit off, a session holder guessing a password at
  re-auth meets no rate limit, only the per-session cap and the account's lockout (each failed re-proof
  counts toward it), and a second factor at the console's sign-in step is guessed at no set rate. An
  AD re-bind the engine does not count, such as one the DC ends busy or answers with a referral, is
  charged to neither the per-session cap nor the lockout, so with the ceremony limit off nothing in
  the engine bounds those re-binds (BACKLOG #3169). That holds for each value in the table above that
  turns the ceremony limit off, not only `login_rate_limit_enabled = false`, and a looser value
  bounds them only as far as it still paces the ceremonies.
- **When acceptable:** load testing on a host no untrusted client can reach. A reverse proxy or web
  application firewall in front of the engine can replace the per-address and all-clients limits, but it
  cannot replace the per-user ceremony limit, which keys on the signed-in user. A modest raise for a
  site whose operators share one address behind NAT is the usual case; it is still named, so the
  posture review sees it. Prefer **raising** a limit to turning it off.
- **Compensating controls:** front the API with a proxy or WAF limiter, restrict the sign-in surface with
  `[security].allowed_client_networks`, keep `lockout_minutes` above `0`, and watch the
  `auth.login_failed` audit rows.
- **Reversible:** yes, immediately — restore the default (or delete the line) and restart.

### `[auth].lockout_minutes`, `lockout_threshold` or `lockout_max_minutes` looser than its default — the account lock protects less
> No sign-in condition applies, as above ([BACKLOG #1131](BACKLOG.md)). Each key is named when it is looser
> than its shipped default, and each says whether it is off or only looser.
>
> | Value | What loosens |
> |---|---|
> | `lockout_minutes` of `0` or less | No lock holds. A lock is still set at `lockout_threshold` failures, but it ends the moment it is set, on the sign-in and the second-step counter alike. |
> | `lockout_minutes` below `15` | Each lock is shorter, so a run of wrong guesses resumes sooner. |
> | `lockout_threshold` above `5` | More wrong guesses are checked before a lock is set. Above the **100** consecutive failures NIST SP 800-63B allows (SP 800-63B-4 section 3.2.2, rev. 3 section 5.2.2), the text says so: a threshold that large never arms in practice. |
> | `lockout_max_minutes` below `1440` | An escalating lock ([ADR 0197](adr/0197-cap-repeated-lock-cycles-on-one-account-without-making-malicious-lockout-cheaper.md)) stops doubling sooner. Equal to `lockout_minutes`, escalation is off, and the text says so. |
>
> No `lockout_threshold` is read as off, since `0` or less locks on the *first* failure, which is
> stricter. With no lock holding, the ceiling changes nothing, so it is not named beside a
> `lockout_minutes` of `0` or less. A ceiling at `1440` or above is not named even when it equals
> `lockout_minutes`, because every lock then lasts at least as long as the default's longest.
- **What you lose:** at `lockout_minutes` of `0` or less, a run of wrong guesses at one account's password
  or second factor is never refused by a lock. The failures are still counted and audited. Each session is
  still revoked after `lockout_threshold` failed re-proofs, because that cap does not read
  `lockout_minutes`. A shorter lock shortens the wait between runs of guesses, and a lower ceiling
  shortens the longest lock that repeated runs can reach. A higher
  threshold lets that many wrong guesses through before any lock is set, and a session may fail that many
  re-proofs before it is revoked.
- **When acceptable:** rarely. A site whose own sign-in front end already locks accounts may prefer the
  engine not to set a second lock that a stranger could trigger on purpose. Under
  [ADR 0197](adr/0197-cap-repeated-lock-cycles-on-one-account-without-making-malicious-lockout-cheaper.md)
  a local account with TOTP enrolled can already sign in past a sign-in lock a stranger set, and an
  engine-generated credential arms no sign-in lock at all, so check whether that answers the concern first.
- **Compensating controls:** keep the sign-in limits on, enroll every account in MFA, and review
  `auth.login_failed` and `auth.mfa_failed` rows.
- **Reversible:** yes, immediately — restore `15`, `5` and `1440` (or delete the lines) and restart.

### `[auth].phi_read_rate_limit_*` looser than its default — PHI reads go less paced
> No sign-in condition applies ([BACKLOG #1131](BACKLOG.md), ASVS 2.4.1). Named: `phi_read_rate_limit_enabled
> = false`; a `phi_read_rate_limit_window_seconds` of `0` (off) or below `60` s (looser); a
> `phi_read_rate_limit_per_actor` of `0` (off) or above `120` (looser). The same parts rule applies as for
> sign-in: with the limiter off, or its window at `0`, its count is not named again.
> `phi_read_rate_limit_global` ships **off** (`0`), so no value of it is looser than the default and it is
> never named.
- **What you lose:** the per-account pace on the PHI-read routes and console views
  ([SECURITY.md](SECURITY.md) lists them). A stolen session, or a script with a real one, reads message
  bodies and dead letters faster, up to as fast as the engine answers. Every PHI read is still audited.
- **When acceptable:** a bulk export or migration run by one known account, on a host no untrusted
  client can reach. Prefer a modest raise to turning it off, and put it back afterwards.
- **Compensating controls:** keep sessions short, restrict the operator surface with
  `[security].allowed_client_networks`, and review the PHI-access audit rows.
- **Reversible:** yes, immediately — restore the default (or delete the line) and restart.

### `[auth].monitoring_read_rate_limit_*` looser than its default — monitoring reads go less paced
> No sign-in condition applies (vault BACKLOG #1191, ASVS 15.2.2). Named:
> `monitoring_read_rate_limit_enabled = false`; a `monitoring_read_rate_limit_window_seconds` below
> `60` s; a `monitoring_read_rate_limit_per_actor` of `0` (off) or above `600`. The window cannot be
> `0` or less (the load refuses it). With the limiter off, its parts are not named again.
> `monitoring_read_rate_limit_global` ships **off** (`0`), so no value of it is looser than the
> default and it is never named.
- **What you lose:** the per-account pace on six `monitoring:read` GETs of the JSON API
  ([SECURITY.md](SECURITY.md), *Monitoring-read pacing*, names them). One signed-in account can make
  the engine rebuild the wiring graph and scan the store through those routes faster, up to as fast
  as it answers. With the pace on, some of that work stays reachable unpaced: the `/ws/stats`
  socket runs the outbox counts on every frame, and where the web console is served
  (`[security].serve_web_console` on) that socket also runs the `GET /connections` dashboard read,
  and the console's in-process reads reach the paced handlers uncharged. That section, *What it
  does not charge*, says how.
- **When acceptable:** a monitoring tool on one known account that polls faster than the default
  allows, on a host no untrusted client can reach. Prefer a modest raise to turning it off.
- **Compensating controls:** keep sessions short, and restrict who reaches the API with
  `[security].allowed_client_networks`.
- **Reversible:** yes, immediately — restore the default (or delete the line) and restart.

### `[auth].admin_write_*` looser than its default — state-changing admin actions go less paced
> No sign-in condition applies ([BACKLOG #1131](BACKLOG.md), ASVS 2.4.2). Named:
> `admin_write_rate_limit_enabled = false`; an `admin_write_rate_limit_window_seconds` below `15` s; an
> `admin_write_rate_limit_per_actor` of `0` (off) or above `12`; an `admin_write_min_interval_seconds` of
> `0` (off) or below `0.15` s. The window cannot be `0` or less (the load refuses it), but a tiny one,
> such as `1e-6`, loads and admits nearly every write, and the gap must then be shorter still. With the
> limiter off, its parts are not named again.
- **What you lose:** the per-actor pace on purge, replay, config deploy and reload, and every other non-GET
  sensitive action. Both the count and the minimum gap are provisional human-timing floors; see
  [SECURITY.md](SECURITY.md). Looser values let a script holding a session spend them faster than a
  person could. Step-up and RBAC still apply to each action.
- **When acceptable:** a scripted maintenance run by a known account. Prefer a modest raise to turning it
  off, and put it back afterwards.
- **Compensating controls:** keep `require_action_step_up` on, keep `[auth].step_up_max_age_seconds`
  short, and review the admin-action audit rows.
- **Reversible:** yes, immediately — restore the default (or delete the line) and restart.

### `[auth].mfa_verify_min_elapsed_seconds` or `oidc_callback_min_elapsed_seconds` below `1.0` s — a second step may come at machine speed
> No sign-in condition applies ([BACKLOG #1131](BACKLOG.md), ASVS 2.4.2). The callback floor is named only while
> `[auth].oidc_enabled` is on. These are the BACKLOG #2301 time floors, beside
> `admin_write_min_interval_seconds` above. Each refuses an action that comes sooner than the floor and
> skips the check at `0`, so a floor below its default of `1.0` s is named as looser and `0` as off. A
> higher floor refuses more and is not named.
- **What you lose:** the MFA floor refuses a code or passkey that completes an MFA-pending session too
  soon after sign-in. It applies to any account with a factor, whether or not `require_mfa` is on. It
  also refuses a first TOTP or passkey enrolment that would complete a pending session that soon
  ([BACKLOG #2389](BACKLOG.md)). Below the default, a script holding only a password may enrol its
  own authenticator on a covered account at machine speed. The
  callback floor refuses a federated step-up, or a sign-in whose `auth_time` falls inside the flow, that
  returns too soon after it started. Below the default, a script holding a password, or driving a flow,
  may finish the second step faster than a person could read the prompt and answer it. The floors bound
  only the first moments after sign-in; they do not pace guessing after that.
- **When acceptable:** rarely; the floors cost a person nothing at the default. An automated test
  harness on a host no untrusted client can reach is the usual case.
- **Compensating controls:** keep the sign-in limits and the lockout at their defaults, and review the
  audit rows with `reason=too_early` (under `auth.mfa_failed`, `auth.webauthn_failed`,
  `auth.login_failed` and `auth.reauth`).
- **Reversible:** yes, immediately — restore `1.0` (or delete the line) and restart.

### `[auth].oidc_callback_floor_exempt_amr` set — a callback whose `amr` names a listed value skips the federated floor
> Named while `[auth].oidc_enabled` is on and `oidc_callback_min_elapsed_seconds` is above `0`
> ([BACKLOG #2388](BACKLOG.md), ASVS 2.4.2). Any value listed is named, and the entry quotes none.
> The setting exists for an identity provider that re-authenticates with no human step, such as
> integrated Windows sign-in or a client certificate. Such a provider answers every step-up faster
> than the floor, so without it every step-up is refused.
- **What you lose:** the callback floor, for every sign-in and step-up whose signature-verified `amr`
  names a listed value. Such a flow may complete at machine speed. The `amr` proves a device or a
  stored credential answered the identity provider. It does not prove a person acted. The floor
  still holds for every other `amr`, which is why this is narrower than setting
  `oidc_callback_min_elapsed_seconds` to `0`. An opted-in site also redeems a too-early step-up's
  code before it refuses it, because only the exchange yields the `amr`.
- **When acceptable:** at a site whose identity provider signs people in with no prompt, where
  turning the whole floor off is the only other way to make step-up work. List only the methods
  that provider really uses with no human step.
- **Compensating controls:** keep `oidc_callback_min_elapsed_seconds` at its default, so every other
  method stays floored. Each exempted pass records the matched values on its audit rows, failed
  attempts included, and a too-early step-up whose code exchange then failed records only that the
  floor waited for it; [SECURITY.md](SECURITY.md), *What these floors do not do*, says which rows
  and which fields. Review those rows. One of them, the directory lock refusal, is shown by the trail's
  read routes (at least `GET /audit`, the exports and `/ui/audit`) only to a reader holding
  `users:manage`, such as an Administrator; the account holder's own `/me/security-events` feed is
  unfiltered. An Auditor reading the trail does not see it (owner ruling 2026-09-28),
  so a review that must include exempted attempts against locked accounts needs an Administrator.
  Load refuses a value `oidc_mfa_amr_values` also accepts while the claim gate is
  on, since that value would exempt every token the gate admits by it.
- **Reversible:** yes, immediately — empty the list (or delete the line) and restart.

### `[auth].max_sessions_per_user` of `0` or above `5` — more live sessions per user
> No sign-in condition applies ([BACKLOG #1131](BACKLOG.md), ASVS 7.1.2). `0` means unlimited, so it
> is named as off; any cap above `5` is named as looser. A negative cap does not load (BACKLOG #5318).
- **What you lose:** a new sign-in beyond the cap revokes the user's oldest live session. With a higher
  cap, or none, a stolen or forgotten session stays live beside the owner's for longer.
- **When acceptable:** an account used from more devices or console instances than five, where each is
  known.
- **Compensating controls:** keep the idle and absolute session limits short, and revoke sessions on
  offboarding.
- **Reversible:** yes, immediately — restore `5` (or delete the line) and restart.

### `[auth].oidc_flow_cache_max` above `512` — more pending federated sign-ins held in memory
> **Conditional** on `[auth].oidc_enabled`, since the cache is built only with federation on
> ([BACKLOG #1131](BACKLOG.md)). The cache refuses a new flow once it holds this many, so a cap of `0`
> would refuse **every** federated sign-in; the load refuses a cap below `1` (BACKLOG #5318). A cap above
> `512` is named. A very large one, such as `1e9`, removes the engine-wide bound in practice.
- **What you lose:** each abandoned login start holds a slot until its time-to-live ends. A higher cap lets
  a flood of starts hold more memory before new ones are refused; the per-address cap still bounds one
  address.
- **When acceptable:** a large site where many people start a federated sign-in within one flow lifetime.
- **Compensating controls:** keep `[auth].oidc_flow_ttl_seconds` short, and front the sign-in routes with
  a proxy limiter.
- **Reversible:** yes, immediately — restore `512` (or delete the line) and restart.

### `[auth].step_up_max_age_seconds` above `300` s — a re-verified session runs sensitive operations for longer
> No other setting gates it (vault BACKLOG #2600, ASVS 7.5.3). A window above `300` s is named, with
> the configured value. A window of `0` or less is stricter and is not named. It passes no
> session, except briefly after the system clock steps back.
- **What you lose:** a sensitive operation asks whether the session re-verified its credential within
  this many seconds. A local sign-in can count as that first verification; the
  `step_up_max_age_seconds` row of [CONFIGURATION.md](CONFIGURATION.md) says when. With a longer
  window, a session taken over after sign-in can run those operations for longer with no fresh
  proof. An action-bound proof that was issued and not used also stays usable for the same time.
- **When acceptable:** a site that has measured that five minutes interrupts real operator work, and
  accepts the longer exposure.
- **Compensating controls:** keep `[auth].require_action_step_up` and `[auth].admin_new_ip_step_up`
  on, and keep the idle session limit short.
- **Where it is reported:** `security_loosenings()` names it, so the serve-time warning,
  `messagefoundry security show` and `GET /security/posture` list it. Nothing refuses it.
- **Reversible:** yes, immediately — restore `300` (or delete the line) and restart.

### `[auth].totp_skew_steps` of `1` or `2` — a TOTP code is accepted outside its own step
> No other setting gates it: an account may hold a TOTP factor whatever `[security].require_mfa`
> says (vault BACKLOG #2600, ASVS 6.5.5). The default `0` accepts the current 30 s step only. The
> load refuses a value outside `0` to `2`. The entry does not quote the configured value.
- **What you lose:** the tightest replay window. At `0` a captured code is usable for at most the
  rest of its own step. At `1` or `2` a code from a neighbouring step is accepted too, so a captured
  code stays usable for at least one more step.
- **When acceptable:** authenticators or hosts whose clocks drift, where strict verification is
  measured to refuse honest codes.
- **Compensating controls:** none that substitute; fix the clock source instead. Above `0` a code
  can also verify a second time, and [SECURITY.md](SECURITY.md) says when, where it describes
  `totp_skew_steps`.
- **Where it is reported:** `security_loosenings()` names it, so the serve-time warning,
  `messagefoundry security show` and `GET /security/posture` list it. Nothing refuses it.
- **Reversible:** yes, immediately — restore `0` (or delete the line) and restart.

### `[auth].initial_password_expiry_hours` of `0`, or above `72` — a temporary password lasts longer, or forever
> No other setting gates it (vault BACKLOG #2600, ASVS 6.4.1 and 6.4.5). `0` or less means no expiry
> and is named as off. A life above `72` hours is named as longer. The entry quotes the default and
> not the configured value.
- **What you lose:** an administrator-issued temporary password that nobody claims stops working
  after this many hours. With a longer life, or none, it admits whoever learns it for longer, and
  what it permits includes setting the account's password. At `0` the
  `initial_credential_expiring` reminder and its two notices never run either.
- **When acceptable:** a site whose onboarding really takes longer than three days. There is no
  good case for `0` on an instance that carries PHI.
- **Compensating controls:** issue the temporary password at the moment the user is ready to claim
  it, and reset it again if it goes unclaimed.
- **Where it is reported:** `security_loosenings()` names it, so the serve-time warning,
  `messagefoundry security show` and `GET /security/posture` list it. Nothing refuses it.
- **Reversible:** yes, immediately — restore `72` (or delete the line) and restart. Restoring it
  expires every temporary password already older than the restored life.

### `[auth].mfa_recovery_code_count` above `10` — more standing ways past the second factor
> No other setting gates it: any account may enrol TOTP (vault BACKLOG #2600). `0` mints no recovery
> code, so an administrator's reset is the only way back, which is stricter and is not named. The
> load refuses a value outside `0` to `50`. The entry does not quote the configured value.
- **What you lose:** each recovery code passes the second factor on its own, once. More codes means a
  copied or photographed list carries more ways past it, and a guess has more codes to match. Each
  recovery-code attempt also runs one password-hash check per code the setting allows, so a run of
  wrong attempts costs the engine more.
- **When acceptable:** a site whose users lose authenticators often and cannot reach an administrator.
- **Compensating controls:** none that substitute; enrol a second authenticator or a passkey instead.
- **Reversible:** yes, for new enrolments — restore `10` and restart. Codes already minted stay valid
  until used or regenerated.

### `[auth].password_min_length` below `15` — a shorter local password
> No other setting gates it: sign-in is always on, and every local account has a password (vault
> BACKLOG #2600). `0` sets no length floor at all, and is named as off; a negative floor does not
> load (BACKLOG #5318). The entry does not
> quote the configured value.
- **What you lose:** the password policy refuses a local password shorter than this when it is set. A
  lower floor leaves a guessing attack fewer candidates to try.
- **When acceptable:** a legacy standard that mandates a shorter floor, with composition rules beside
  it.
- **Compensating controls:** keep the three `password_check_*` screens and `[security].require_mfa`
  on.
- **Reversible:** yes, for passwords set afterwards — restore `15` and restart. A password already set
  is not re-checked.

### `[auth].oidc_*` lifetimes and skew looser than their defaults **with OIDC on** — federated sign-in accepts more
> **Conditional** on `[auth].oidc_enabled` (vault BACKLOG #2600). With it off nothing reads these.
> Each is named alone. Every entry but the `0` refetch one quotes the configured value and a
> default.
- **What you lose:**
  - `oidc_clock_skew_seconds` above `60` s accepts an expired id_token for that much longer, and lets
    an IdP step-up answer that was not freshly re-authenticated pass from further back.
  - `oidc_jwks_ttl_seconds` above `3600` s keeps a signing key the identity provider withdrew, such
    as one rotated out after a compromise, verifying id_tokens for longer. The key cache also serves a
    cached key until it may fetch again, so `oidc_jwks_min_refetch_seconds` above `3600` s does the
    same. Below its own default of `300` s it weakens the bound on how often an unknown key id can
    make the engine fetch the key set, and `0` or less removes that bound.
  - `oidc_flow_ttl_seconds` above `300` s keeps a pending sign-in's staged state, nonce and PKCE
    verifier redeemable for longer, and holds an abandoned start's flow-cache slot for longer.
  - `oidc_max_age_seconds` above `43200` s accepts a sign-in whose last identity-provider
    authentication is older.
- **Not named:** `oidc_session_max_hours`. The sign-in takes the earlier of it and the id_token's
  own expiry, so any value only ends a session sooner.
- **When acceptable:** an identity provider whose clock, key rotation or sign-in flow is measured to
  need it.
- **Compensating controls:** fix the clock source, and ask the identity provider to rotate keys on a
  schedule shorter than the cache lifetime.
- **Reversible:** yes, immediately — restore the default (or delete the line) and restart.

### `[approvals].min_dwell_seconds` below `2.0` s, or `expiry_hours` above `72` h — a held action is released sooner, or later
> **Conditional** on `[approvals].enabled` with at least one operation in `[approvals].operations`
> ([BACKLOG #2489](BACKLOG.md), ASVS 2.3.5 and 2.4.2). Dual control ships off, so turning it off is the
> shipped posture and is not named. The dwell is a floor: a floor below `2.0` s is named as looser, and
> `0` as off. The expiry is a ceiling: one above `72` h is named as looser, and `0`, which never
> expires, as off. A longer dwell or a shorter expiry refuses more and is not named.
- **What you lose:** the dwell refuses an approve that comes before a second approver could read the
  held purge, replay or reload. Below the default, a second approver, or a script holding that
  approver's session, may release it at machine speed. A longer expiry keeps a held action releasable
  after what it acts on has changed. The approver must still be a distinct user holding
  `approvals:approve`.
- **When acceptable:** an automated test harness on a host no untrusted client can reach, for the dwell.
  A site whose approvers are not on shift within three days, for the expiry.
- **Compensating controls:** compare each `approval.approved` audit row's time with its
  `approval.requested` row, since a looser floor writes no `approval.too_early` row. Review the open
  approval queue, and reject a stale request rather than leave it pending.
- **Reversible:** yes, immediately — restore the default (or delete the line) and restart.

### `[approvals].operations` without a default operation — that action runs on one caller's authority
> **Conditional** on `[approvals].enabled` (vault BACKLOG #3123, ASVS 2.3.5). Dual control ships off,
> so a list written while it is off is not named. With it on, the default list holds
> `connection_purge` and `dead_letter_replay`. A list that leaves either out is named as
> `approvals.operations`, and the entry names each operation left out. An **empty** list loads and
> holds nothing, so it is named too, with its own wording. Adding `config_reload` holds more and is
> not named, and it does not make up for a default operation left out.
- **What you lose:** the second approver for each operation left out. A purge or a dead-letter replay
  left out of the list runs at once, on the caller's own authority. With an empty list every action
  does, as it would with dual control off.
- **When acceptable:** a site that has decided one of the two does not need a second person, such as
  a replay its on-call operator must be able to run alone. There is no good case for an
  empty list with dual control on: turn dual control off instead, so the setting says what the
  engine does.
- **Compensating controls:** nothing here supplies the second person. An operation left out still
  needs its own permission and step-up, and the route table in [SECURITY.md](SECURITY.md) lists
  both. Those limit who may run it and guard a stolen session; one person can still pass both.
  Review the audit rows for the action itself, since a call that is not held writes no
  `approval.requested` row.
- **Where it is reported:** `security_loosenings()` names it, so at least the serve-time warning,
  `messagefoundry security show`, `GET /security/posture` and the start's `config_loaded` audit row
  list it. Nothing refuses it. On an exposed instance the serve-time dual-control advisory names it
  too, in the same words, as it names dual control off (vault BACKLOG #3474). That advisory only
  warns.
- **Reversible:** yes, immediately — restore the default (or delete the `operations` line) and
  restart. [SECURITY.md](SECURITY.md#dual-control-approval-for-high-value-actions-wp-l3-04-asvs-235)
  says what happens to a request that was already held when its operation left the list.

### `[api].trusted_proxies` covering more than one address, up to every address — a host that is not the proxy may set its own source address
> **Not conditional on sign-in** ([BACKLOG #1131](BACKLOG.md)): a forged source address poisons the audit
> trail either way. **Any network covering more than one address is named**, IPv4 or IPv6, however small:
> a `/31` or `/127` holds two hosts, and a range of any size trusts every host inside it. A cutoff above
> one address would leave some range silent. A bare address, `/32` or `/128` is the proxy itself and is
> not named. The check is advisory: it refuses nothing.
>
> **Entries that cover every address get their own wording.** The load refuses `*`, but an entry of
> `0.0.0.0/0` or `::/0` loads and does the same thing for its address family. So do ranges whose union
> covers a whole family, such as the two `/1` halves of `0.0.0.0/0` listed separately. The entry names
> every range of that family as trusting every peer, so a `10.0.0.0/8` beside `0.0.0.0/0` gets that
> wording too. A range in the other family gets the range wording, unless that family is whole
> too, counting the IPv4 and IPv4-mapped entries described below.
>
> The check reads each entry with the same parser as the load, and skips an entry the load
> refuses. Those forms, a host-bits CIDR such as `10.1.2.3/0` among them, are listed in the
> `trusted_proxies` row of [CONFIGURATION.md](CONFIGURATION.md). An IPv4-mapped entry counts as
> the IPv4 range it names, so `::ffff:0:0/96` gets the whole-family wording. An IPv4 entry counts
> toward IPv6 as its mapped twin (the same row says why), so `0.0.0.0/0` beside ranges covering
> the rest of `::/0` gets the whole-family wording for those ranges.
>
> **Each network is named once, under the first spelling the list gives it.** Within each wording
> the networks keep list order; the whole-family wording comes first. A later spelling of the same
> network is named in parentheses beside the first, as in
> `10.0.0.0/8 (also written as ::ffff:10.0.0.0/104)` (BACKLOG #3393). To clear a named range,
> remove every spelling of it from the list.
- **What you lose:** uvicorn trusts `X-Forwarded-For` from every host an entry covers, so each of those
  hosts can declare its own source address. For a whole family, that is any client. That poisons the
  audit source address, the per-address sign-in limit and the new-client-IP step-up signal. With
  `[security].allowed_client_networks` set, the load already refuses any range wider than one host.
- **When acceptable:** a range, only when every host in it is a proxy you run, such as a fixed pool of
  load-balancer egress addresses. A whole family, never in production.
- **Compensating controls:** none replace it. List each proxy's exact address, one entry per host.
- **Reversible:** yes, immediately — list the proxy's own address and restart.

### `[api].plaintext_upstream_hop_acknowledged = true` — a plaintext proxy-to-engine hop, taken on by the site
> **Conditional**, like `allowed_client_networks`. It is reported **only** while `[api].tls_terminated_upstream`
> is set and no `[api].tls_cert_file` is. With an operator certificate the engine serves that hop over TLS,
> so the acknowledgement is inert and is not reported. It is refused at load without
> `tls_terminated_upstream`.
- **What you lose:** a reverse proxy terminates TLS, and the engine mints no certificate behind it
  ([ADR 0172](adr/0172-the-engine-always-serves-tls-minting-a-self-signed-certificate-on-first-run.md)
  decision 3). So the hop from the proxy to the engine is **plaintext**, and the engine does nothing to
  protect it. At least sign-in credentials, session tokens and PHI reads cross that hop unencrypted.
- **When acceptable:** only on a same-host loopback hop, with the proxy on the engine's machine and
  the engine bound to loopback. [SECURITY.md, Plaintext proxy hop](SECURITY.md#plaintext-proxy-hop)
  states when `serve` refuses it.
- **Compensating controls:** set `[api].tls_cert_file` so the engine serves that hop over TLS, and point
  the proxy at https with that certificate trusted; off loopback the
  [API revocation gate](SECURITY.md#api-revocation-gate) then applies. Short of that, the
  same-host proxy that `serve` already requires is the only isolation. Isolation limits who can read the hop; it does not
  encrypt it.
- **Visibility:** each start with the acknowledgement honoured writes a WARNING-level startup **AUDIT**
  line, and `GET /security/posture` names it. That makes the loosening visible; it protects nothing.
- **Reversible:** yes. Supply `[api].tls_cert_file` and restart; the acknowledgement then does nothing
  and may stay. To drop the terminator instead, remove `tls_terminated_upstream`, the acknowledgement
  and `trusted_proxies` together, or the load refuses.

### `[api].tls_min_version = "1.2"` — the API also accepts TLS 1.2
> **Conditional** (BACKLOG #8725). It is reported **only** where the engine serves TLS on its API
> bind. Behind `[api].tls_terminated_upstream` with no `[api].tls_cert_file` the engine serves
> plaintext, the floor governs no hop, and the acknowledgement above names that hop instead.
- **What you lose:** the shipped floor is TLS 1.3. At `1.2` the API listener accepts TLS 1.2
  handshakes as well. A TLS 1.2 handshake sends the server certificate unencrypted, and the client
  certificate too where `[api].tls_client_ca_file` asks for one, and on TLS 1.2 forward secrecy
  rests on the engine's suite list, not the protocol ([PHI.md section 4](PHI.md#4-data-in-transit)).
  NSA advisory PP-26-4956 (December 2026, version 1.0) asks that TLS 1.2 be kept
  only where TLS 1.3 is not possible.
- **When acceptable:** for a client of the API that cannot speak TLS 1.3, or a site bound to NIST
  SP 800-52r2, which asks a server to support TLS 1.2. At least a client on
  the Windows TLS stack (SChannel) of Windows Server 2019 or Windows 10 cannot, such as a
  re-encrypting proxy there ([SECURITY.md, The proxy-to-engine TLS
  floor](SECURITY.md#the-proxy-to-engine-tls-floor)). A health probe does not need it:
  [SERVICE.md, Verify it's running](SERVICE.md#verify-its-running) gives one that speaks 1.3.
- **Compensating controls:** the approved suite list still applies on TLS 1.2, and `[api].tls_ciphers`
  can narrow it but never widen it. Move the client to a host whose TLS stack offers 1.3.
- **Visibility:** the start's loosening WARNING names it, and `GET /security/posture` lists it.
- **Reversible:** yes. Delete the line, or set it to `"1.3"`, and restart.

### `[api].expose_docs = true` — the API schema is served with no sign-in
> **Not conditional** (vault BACKLOG #2385). The documentation routes exist only while the switch is
> on, and none of them asks for sign-in, on a loopback bind or off it.
- **What you lose:** the engine serves at least `/docs`, `/redoc` and `/openapi.json` to anyone who
  can reach the API socket. They show every route, parameter and response shape. They hold the schema, not
  message data.
- **When acceptable:** a development engine on a loopback bind, while you write a client against it.
- **Compensating controls:** keep the bind loopback, or list only trusted networks in
  `[security].allowed_client_networks`. Neither hides the schema from a client that is allowed in.
- **Reversible:** yes, immediately. Delete the line, or set it to `false`, and restart.

### `[backup].allow_unencrypted = true` — a keyless instance writes its backup archive in cleartext
> **Not conditional on the data** (vault BACKLOG #2302). The flag reads no synthetic or non-PHI
> condition, and every instance carries patient data
> ([ADR 0186](adr/0186-retire-the-synthetic-data-declaration-every-instance-carries-patient-data.md)).
> It does not ask `[security].enforcement` either, so `enforce` does not refuse it.
- **What you lose:** with no store key, the backup runner writes a `.mfbak.plain` archive instead of
  refusing. On a SQLite store that archive holds a full snapshot, message bodies included, and the
  config bundle, with nothing encrypting it. With a store key the engine still writes a sealed
  `.mfbak`, so the flag then changes nothing a backup writes.
- **When acceptable:** the backup destination is itself encrypted and access-controlled, and the site
  has accepted that the archive is cleartext. Prefer configuring a store key.
- **Compensating controls:** encrypt the destination volume, and restrict who can read it. Treat
  every `.mfbak.plain` file as PHI.
- **Where it is reported:** `security_loosenings()` names it as `backup.allow_unencrypted`
  whenever the flag is `true`, with or without a store key. So the serve-time loosening warning,
  `messagefoundry security show` and `GET /security/posture` name it. The `dr_backup` audit row of each cleartext backup also carries
  `encrypted: false`. Nothing refuses the flag, and `messagefoundry check` has no line for it.
- **Reversible:** yes. Configure a store key, set the flag back to `false` (or delete the line) and
  restart. Archives already written in cleartext stay cleartext; delete them once a sealed one exists.

### `[store].vault_revocation_attested = true` or `[secrets].vault_revocation_attested = true` — revocation of a Vault certificate is taken on trust
> **Settings-scoped, one pair per Vault** (vault BACKLOG #2983, owner ruling 2026-10-13). The
> `[store]` pair covers both store hops, the `vault` key provider and the `vault_transit` cipher,
> which read one address. The `[secrets]` pair covers the connector secret provider. Each flag
> needs its own `vault_revocation_attested_reason`.
- **What the engine refuses without it:** each of the three Vault hops verifies the Vault server's
  certificate, and its handshake checks no CRL and no OCSP. So the client build refuses a Vault
  that is off the box. On the box means a loopback host reached with no proxy, decided on the
  address the client will really dial, which is the hop's `MEFOR_*_VAULT_ADDR`. A loopback Vault
  behind a proxy is not on the box. The refusal applies under `[security].enforcement = enforce`,
  and wherever a client is built without a known posture, which counts as enforcing.
- **Which callers know the posture:** at least `serve`, `check-privileges` and
  `provision-admin` hand it to the guard. On an instance at `enforcement = warn` they cross an
  unattested off-box Vault with a WARNING. **A command that holds no posture refuses that
  Vault even on a `warn` instance.** That includes at least `support-bundle`, `restore` and
  `restore-verify`. The commands that open the store under BACKLOG #2532, at least `rotate-key`,
  `backup`, `audit-verify`, `audit-anchor`, `admin-unlock`, `admin-set-notify-email`,
  `admin-reset-totp` and `store attest-transit-bound` / `withdraw-transit-bound`, pass the
  instance posture only at `enforce`, where it refuses as no posture does. So does
  `admin-revoke-sessions` (BACKLOG #2614), which came later. At `warn` they pass none, so they
  refuse that Vault there too. For the #2532 commands that keeps what they did before #2532, and
  `admin-revoke-sessions` has refused that way since it was added: no command loosens (Manager
  decision d20261031T021248404-699a64, under the owner's delegation of 2026-10-22).
  **`verify` passes no posture to either of its Vault hops, on
  purpose:** its store opens and its OIDC client-credential read are judged by one rule. So on a
  `warn` instance `verify` dials neither unattested off-box Vault. Its store rows FAIL there,
  on a hop `serve` crosses with a WARNING. Its `fed.client_secret` or `fed.client_key` row reads
  the posture only to classify that refusal. On `warn` that row is MANUAL and says `serve` would
  cross, and the credential stays unchecked (vault BACKLOG #3619). `warn`
  alone therefore does not make an off-box Vault usable by every command: set the pair. This
  bullet is the one place the docs name callers. `tests/test_vault_posture_census.py` is the list itself: what
  each call passes.
- **`check-privileges` follows the same rule.** It builds each Vault client with that hop's own
  pair and its own posture. So it probes an off-box Vault only where `serve` would reach it, and
  otherwise reports the token as not observed, with the refusal.
- **What you lose:** that refusal. A revoked but unexpired Vault certificate is then accepted
  unless something outside the engine stops it. These hops carry the key that unwraps the store
  DEK, every at-rest cell under `vault_transit`, and connector credentials.
  **Setting the flag adds no check on the wire.**
- **What the attestation can truthfully rest on:** not on the engine. No CRL lever is built for
  these hops, so the flag is the only way across. The main honest basis is a **short-lived Vault
  server certificate**: a lifetime short enough that expiry does the work revocation would. Put
  that lifetime in the reason.
- **Know which CA the hop trusts before you attest.** With `MEFOR_STORE_VAULT_CA_FILE` or
  `MEFOR_SECRETS_VAULT_CA_FILE` set, the hop trusts only that file. With it unset, hvac and
  requests choose the anchor. It may come from at least `VAULT_CACERT` or `VAULT_CAPATH`,
  `REQUESTS_CA_BUNDLE` or `CURL_CA_BUNDLE`, or the public certifi bundle. Then there is no single
  PKI to review, and a reason that names "our PKI" may not describe the certificate the hop
  accepts. Set the CA file first.
- **What it cannot do:** it never lifts the hop's other refusals: an `http://` Vault off the
  box, proxy credentials sent in cleartext, or a hop that verifies no peer. It is also not the
  process-wide `MEFOR_TLS_REVOCATION_ATTESTED`. That variable does **not** cross a Vault hop
  under an enforcing or unknown posture, because it cannot say which hop's certificate was
  reviewed (BACKLOG #299). **On an instance at `enforcement = warn` it does change something:**
  where the posture reaches the guard, it turns the warning into a silent crossing, and no line
  is logged. The shared rule every revocation guard decides by ranks it so.
- **The proxy leg is guarded too, and this attestation covers it (vault BACKLOG #3561):** through
  an `https://` proxy the hop has a second TLS leg, to the proxy. The Vault leg's own TLS, inside
  the tunnel, still protects the token. But proxy credentials and the Vault host name cross the
  proxy leg, and nothing on the wire checks revocation of the proxy's certificate either. That
  leg is judged under the same rule as the Vault leg, before its socket opens. So when you set
  the flag on a hop that goes through an `https://` proxy, the reason must cover the proxy's
  certificate as well as the Vault server's. A proxy on a loopback address does not lift this:
  the Vault leg still counts any proxied hop as off the box. Under `warn` an unattested leg
  crosses with a WARNING of its own, unless `MEFOR_TLS_REVOCATION_ATTESTED` is set, which makes
  that crossing silent.
- **How it is reported:** at least five ways. `security_loosenings()` names it as
  `store.vault_revocation_attested` or `secrets.vault_revocation_attested`, with the reason, so
  `messagefoundry security show` and `GET /security/posture` list it. The serve-time loosening
  WARNING prints that entry, reason included, at each start. The start's `config_loaded` audit
  row lists the switch name. `messagefoundry check` lists each set pair, with its reason, on its
  `vault-revocation-attested` line. And a hop that crosses an enforcing or unknown posture on
  its attestation logs a WARNING that carries the reason. That line is written **once per
  process for each hop**, not at each crossing: the secret provider builds a client on every
  read. The key provider and the Transit cipher share one line.
  **None of these is an `audit` table row that carries the reason**: all three clients can be
  built before the store opens.
  The entry is named whenever the flag is set, whether or not a Vault provider is selected.
- **At load:** the flag without a reason, a blank reason, a reason without the flag, or a reason
  holding a control character or a lone surrogate is refused when the settings load.
  `messagefoundry security show` does not stop on a file that will not load: it marks its report
  partial and lists no attestation from that file.
- **Reversible:** yes. Delete both lines and restart. An off-box Vault hop then refuses again.

### `[alerts].email_tls_revocation_attested = true` or `[alerts].webhook_tls_revocation_attested = true` — revocation of an alert hop's certificate is taken on trust
> **Settings-scoped, one pair per hop** (BACKLOG #2193, owner ruling 2026-10-27). The `email`
> pair covers the `[alerts]` SMTP relay when `email_username` is set, for the alert notifier, the
> per-user security notifier and the alerts test send. The `webhook` pair covers the https
> `webhook_url`. Each flag needs its own `_reason`.
- **What the engine refuses without it:** each hop verifies the peer's certificate, and its
  handshake checks no OCSP. So under `[security].enforcement = enforce` the build refuses an
  off-box relay with a login, or an off-box https webhook. Under `warn` it builds with a WARNING.
  Each holds on a host its own hop's allowlist admits: `[alerts].smtp_allowed_hosts` for the
  relay, `[alerts].webhook_allowed_hosts` for the webhook. Which hosts a list admits, an unset or
  empty one included, is stated once, in [PHI.md](PHI.md) rows 10 and 11. A host off a non-empty
  list is refused at the build, at every posture and before this guard, so no attestation is
  asked for it.
  A relay with no login takes no guard at all, so the `email` pair does nothing there.
- **Which callers know the posture:** at least `serve`'s lifespan, the alerts test send, and the
  offline notifier that `provision-admin` and `admin reset-totp` build, which derives the
  instance's own posture. A build that holds no posture, such as an embedding that passes no
  `[ai]`, counts as enforcing, as on the Vault pairs above and the AI endpoint below. This
  differs from at least the LDAPS bind, the OIDC legs and the FTPS hops, which do not refuse with
  no posture.
- **What you lose:** that refusal. A revoked but unexpired certificate is then accepted unless
  something outside the engine stops it. The SMTP hop carries the login password; the webhook
  URL can carry its path token. **Setting the flag adds no check on the wire.**
- **What the attestation can truthfully rest on:** for the SMTP relay, `[tls].crl_file` reaches
  that hop and adds a real check, where you hold the relay issuer's CRL, the `[tls]` policy reaches
  the caller that builds the sink, and the relay's host is not loopback as `is_loopback_hop_host`
  in `config/tls_policy.py` reads it, under which at least `localhost.` reads as remote; the
  `alerts.email_tls_revocation_attested`
  entry `security_loosenings()` prints names which callers hand that policy over. It is instance-wide:
  every non-loopback hop the `[tls]` policy reaches then needs its issuer's CRL in that file, or
  its handshake fails. For the webhook no CRL can reach the hop, so the
  flag is the only way across, and the honest basis is the same as for the Vault hops: a
  short-lived certificate, with its lifetime in the reason. A public SaaS webhook host's
  certificate is issued by a public CA you do not run; say what you relied on.
- **What it cannot do:** it never lifts the cleartext or verify-off refusals, and a login is
  refused outright beside either. `MEFOR_TLS_REVOCATION_ATTESTED` does not cross these hops under
  `enforce`; under `warn` it turns the WARNING into a silent crossing.
- **How it is reported:** `security_loosenings()` names it as `alerts.email_tls_revocation_attested`
  or `alerts.webhook_tls_revocation_attested`, with the reason, so `security show`,
  `GET /security/posture` and the serve-time loosening WARNING list it. It is named whenever the
  flag is set, whether or not the hop it covers is configured. When a crossing on it logs a
  WARNING carrying the reason is stated once, in the `email_tls_revocation_attested` and
  `webhook_tls_revocation_attested` rows of [CONFIGURATION.md `[alerts]`](CONFIGURATION.md#alerts).
  That line names the setting as
  `[alerts].email_tls_revocation_attested` or `[alerts].webhook_tls_revocation_attested`, and no
  connection; its cell names the `[alerts]` hop. `messagefoundry check` has no line for these pairs.
- **At load:** the flag without a reason, a blank reason, a reason without the flag, or a reason
  holding a control character or a lone surrogate is refused.
- **Reversible:** yes. Delete both lines and restart.

### `[ai].endpoint_revocation_attested = true` — revocation of the AI endpoint's certificate is taken on trust
> **Settings-scoped** (BACKLOG #2193, owner ruling 2026-10-27, on the pattern of the Vault pairs
> above). It needs its `[ai].endpoint_revocation_attested_reason`.
- **What the engine refuses without it:** the engine AI broker sends `[ai].api_key` and the code
  sent for assistance over https that verifies the endpoint's certificate, and its handshake
  checks no OCSP. **It checks no CRL unless all three of these hold** (BACKLOG #5527):
  `[tls].crl_file` is set; the `[tls]` section reaches the app serving `POST /ai/chat`; and the
  endpoint's host, as `hop_url_host` takes it from the URL, is not loopback as
  `is_loopback_hop_host` reads it, both in `config/tls_policy.py`. `hop_url_host` lowercases the
  host and strips the brackets of an IPv6 host, so an endpoint URL holding `[::1]` reads as
  loopback, though `is_loopback_hop_host` reads a raw `[::1]` as remote. Otherwise the host is
  read as spelled, not where the endpoint runs: at least a spelling with a trailing dot, such as
  `localhost.`, or a shortened IPv4 address such as `127.1` reads as remote, so an endpoint on
  this machine spelled that way is judged below as any non-loopback endpoint is. In this entry,
  "loopback" means this reading.
  `messagefoundry serve`
  hands its app that section. An embedder's `create_managed_app` holds none unless it passes a
  `TlsSettings` as `tls_settings`. A direct `create_app` (the embedded path) holds none unless its
  embedder passes one as `tls_settings` or sets `app.state.tls_settings` to one.
  So at least these check no CRL, whatever `[tls].crl_file` says: a loopback endpoint, and an app
  the `[tls]` section never reached, such as a `create_managed_app` or a direct `create_app`
  whose embedder handed it none.
  Without such a CRL, an `[ai].endpoint` whose host is not loopback is refused under
  `[security].enforcement = enforce`, and wherever a broker is built without a known posture,
  which counts as enforcing. The broker is built for each `POST /ai/chat` request, so the refusal
  comes there, answered 503; `serve` starts, and `messagefoundry check` does not report it.
- **What you lose:** that refusal. Where no CRL is checked on the hop, a revoked but
  unexpired endpoint certificate is then accepted unless something outside the engine stops it, and the API key
  crosses to whoever holds it. **Setting the flag adds no check on the wire.**
- **What the attestation can truthfully rest on:** not on the engine. Since BACKLOG #5527 a set
  `[tls].crl_file` is checked on this hop where the first bullet says, for example a
  non-loopback endpoint on an engine started by `serve`, and there it is the other way across under
  `enforce`, so prefer it where you hold the CRL of the endpoint certificate's
  issuer. It is instance-wide: once set, a non-loopback endpoint it reaches whose issuer has no CRL
  in that file fails its handshake, and this flag does not change that.
  For an endpoint under a public CA you hold no CRL for, a short-lived endpoint certificate is the
  main honest basis; put its lifetime in the reason. A gateway on this machine that checks the
  upstream's revocation itself needs no attestation when the endpoint URL spells its host as
  loopback, in the first bullet's reading: a loopback endpoint is not refused. It is verified
  against the OS roots alone, since a loopback endpoint takes neither `[tls]` file. Spelled so
  that it reads as remote, it is judged like any non-loopback endpoint, and a proxy that applies
  can carry it off the box.
- **What it cannot do:** it never lifts the broker's other refusals, at least an `http` endpoint,
  an endpoint missing from `[ai].allowed_endpoints`, and credentials in the URL. The process-wide
  `MEFOR_TLS_REVOCATION_ATTESTED` does **not** cross this hop under an enforcing or unknown
  posture (BACKLOG #299). On a `warn` instance it turns the warning into a silent crossing.
- **How it is reported:** at least four ways. `security_loosenings()` names it as
  `ai.endpoint_revocation_attested`, with the reason, so `messagefoundry security show` and
  `GET /security/posture` list it. The serve-time loosening WARNING prints that entry, reason
  included, at each start. The start's `config_loaded` audit row lists the switch name. And a
  broker that crosses an enforcing or unknown posture on the attestation logs a WARNING that
  carries the reason, **once per process for each endpoint host**, not at each request.
  `messagefoundry check` has no line for this pair. The entry is named whenever the flag is set,
  whatever `[ai].mode` is.
- **At load:** the flag without a reason, a blank reason, a reason without the flag, or a reason
  holding a control character or a lone surrogate is refused when the settings load.
- **Reversible:** yes. Delete both lines and restart. A non-loopback endpoint then refuses again,
  unless a set `[tls].crl_file` is checked on it, where the first bullet says (BACKLOG #5527):
  that hop crosses on its CRL, with or without this pair.

### `MEFOR_ALLOW_INSECURE_CONFIG_SOURCE=1` **with `MEFOR_SECURITY_ENFORCEMENT=warn`** — config Python loads from a place others can write
> **An environment variable, not a setting, and refused under `[security].enforcement = enforce`**
> (vault BACKLOG #2599). It is honoured only when `MEFOR_SECURITY_ENFORCEMENT=warn` is set in the
> same environment. Under `enforce` it is inert: a safe config directory loads as usual, and an
> unsafe one is refused with an error that names the variable.
> **`warn` set only in the settings file does not unlock it.** The check runs in every process that
> loads config, and some of those read no settings file: at least the offline commands that load
> config before any settings. So the dial has to sit where the escape does. The sandbox worker is
> not one of them: it runs the config its parent read and checked, and neither variable reaches it.
> **The dial in the environment is the instance's dial, not a switch for this check alone.** A
> `messagefoundry check` run with both variables judges every posture gate at `warn`. To check a
> config at `enforce`, lock its directory instead.
> **"Refused under `enforce`" is about the environment's dial.** It holds for `serve`, `supervise`
> and every CLI command, whose settings come from that environment. A program that embeds the engine
> with settings it built itself has a dial this check cannot see; there the escape follows the
> environment.
- **What you lose:** the config-source check
  ([ADR 0036](adr/0036-windows-config-source-trust.md)). The engine runs every `*.py` in the config
  directory as its own account, which holds the store credentials and reads PHI. The check refuses
  a directory or module that a broad or low-privilege principal can write, one owned by any
  account other than root or the engine's own (only root when the engine runs as root), and on
  Windows one whose access list cannot be read. With the escape
  honoured, each of those is a WARNING and the load goes on, and so is at least the same fault on
  `connections.toml`, `__pycache__`, the `codesets` folder and its tables, and the target of a link
  among them. Whoever can write there would then run code as the engine's account, or change what
  it reads, at the next start, reload or worker respawn. The escape does not
  cover a link on the check's list that cannot be resolved or leads to nothing at check time: the
  load is still refused.
- **When acceptable:** a dev or CI checkout that is user-writable on purpose, with synthetic data.
  Never a deployment.
- **Compensating controls:** none that substitute. Lock the directory instead:
  `install-service.ps1 -LockConfigDir` on Windows, or on POSIX own it as root (safest) or as the
  engine's account and remove group and world write ([SERVICE.md](SERVICE.md)).
- **Visibility:** each load logs a WARNING for every path it let through. `serve` and
  `GET /security/posture` name the variable while it is honoured, and both read the engine's own
  environment. `messagefoundry security show` reads the shell it runs in, which may not be the
  service's. Honouring it writes no audit row of its own. A `GET /security/posture` read is
  audited, and that row lists it.
- **Reversible:** yes, immediately — unset the variable and restart.

### `cleartext_accepted = true` on a connection — a declared cleartext hop
> **Connection-scoped, unlike every other entry here.** It is not a `[security]` switch; it is a field on
> one connection — an `outbound(...)` or a `FhirLookup(...)` — declared next to the host it governs, with
> a mandatory `cleartext_reason` recorded for the audit trail.
> [ADR 0153](adr/0153-collapse-the-posture-gradient-no-data-label-may-allow-a-cleartext-hop.md).
- **What you lose:** the payload — and any credential that connection carries — crosses that hop
  **unencrypted and unauthenticated**, readable and modifiable by anything on the path. There is no
  partial protection here: it is plaintext PHI on the wire for that connection. The exception is an
  HTTP-family credential the refusal recognizes, to a host off this machine. It is refused whatever
  this says (vault BACKLOG #3533 item 4). A secret that is not credential-shaped, under a neutral
  header name, still crosses: an
  [accepted limit](#accepted-limit-a-neutral-header-crosses-plain-http-off-this-machine). A forward-proxy login is
  not in that exception: it crosses its cleartext leg under this declaration, as the
  [credential rule](#no-escape-sends-a-credential-to-an-unverified-peer) says.
- **When acceptable:** a peer that genuinely cannot do TLS — vendor firmware that predates it, or a
  transport with no TLS support at all. For MLLP / HTTP / DICOM / SMTP / FTP / TCP / X12 it should be **transitional** — it names work to
  be done, and it should disappear when the peer gains TLS.
- **Do not use it to describe a hop that *is* secure.** If a proxy terminates TLS in front of the hop, or
  the segment is genuinely isolated, that is a different claim entirely — `tls_hop_attested`, which ALLOWs
  the hop silently. The two are deliberately separate so the audit trail can tell a proxy-terminated hop
  from plaintext on a flat network. Writing an attestation about a hop that is not secure puts a false
  statement into the one field that exists to be trustworthy when audited. The attestation has its own
  entry, [next](#tls_hop_attested--true-on-a-connection--a-hop-attested-secure-by-means-the-engine-cannot-see).
- **Compensating controls:** network segmentation and physical/link-layer controls on that specific path;
  narrow the blast radius by declaring it on the single connection that needs it rather than broadly.
- **It is never silent:** WARN + a dedicated record at **every** connector construction, naming the
  declaring connection, the cell, the host and the reason; a `cleartext-accepted` line in
  `messagefoundry check` listing the **whole** accepted set (outbound connections *and* `FhirLookup`
  read connections); and a `cleartext_accepted` entry in `GET /security/posture`'s loosening list naming
  every declaring connection. The construction record is a distinct WARNING **log line**, not a
  tamper-evident `audit` table row — the hop decision is pure `config/`-level code and cannot reach the
  engine's store across the one-way dependency boundary. The ADR 0092 attestation record has the same
  shape for the same reason.
- **Where it is NOT reported, and why:** `messagefoundry security show` reads a settings file and never
  loads the connection graph, so it cannot see these declarations; it says so explicitly in its
  `loosenings_scope` output rather than reporting a settings-only list as if it were the whole posture.
  `GET /security/posture` carries the same `loosenings_scope` marker when it is blind, on an engine
  with no loaded graph (an embedding, or a query before start). It carries one too for a
  channel-scoped reader, whose list is narrowed to its own scope (BACKLOG #3189). It is `null` for an
  unscoped reader of a running engine.
  The `serve`-time loosening warning fires before the graph is loaded for the same reason — the
  construction gate's own per-connection WARN covers it moments later, at startup, with more detail.
- **What it cannot do:** it never yields ALLOW. An accepted hop is always a WARN, so it can never become
  invisible — an accepted risk that stops being visible has stopped being accepted and started being
  forgotten. It also cannot relax a hop ADR 0153 does not govern: inbound binds are still decided by the
  exposed-gates, and **revocation / weakened-TLS (`verify_tls = false`) refusals are unaffected** — a
  verify-off hop is encrypted-but-unauthenticated, not cleartext, so this declaration does not reach it.
  At least the connector verify-off cells keep the clamped `MEFOR_ALLOW_INSECURE_TLS` escape; the
  `[alerts]` SMTP hop is governed instead by the `allow_unverified_alert_smtp_tls` acknowledgment above
  (its construction sits outside the posture scope the clamp reads), so "the clamped escape" is not a
  universal statement about verify-off hops and should not be read as one. Nor does it lift a
  credential refusal: see [No escape sends a credential to an unverified peer](#no-escape-sends-a-credential-to-an-unverified-peer).

### `tls_hop_attested = true` on a connection — a hop attested secure by means the engine cannot see
> **Connection-scoped**, like `cleartext_accepted` above, and settable in both directions. It is a
> keyword on `inbound(...)`, `outbound(...)`, `FhirLookup(...)`, `DatabaseLookup(...)` or
> `DatabaseRef(...)`. It is also a top-level key on a `connections.toml` `[[inbound]]` / `[[outbound]]`
> table. It needs a mandatory `tls_hop_attested_reason`, and it cannot be combined with
> `cleartext_accepted`. Owner ruling 2026-09-24; the attestation itself is
> [ADR 0092](adr/0092-posture-keyed-transport-hop-refusal-refuse-the-insecure-phi-hop.md).
> It is **not** a transport setting: written into a connection's `settings`, it is refused at load.
- **What you lose:** the engine stops protecting that hop and takes your word that something else does.
  A cleartext or verify-off hop the enforcing gates would refuse is **allowed**: this is the one per-hop
  declaration that yields ALLOW rather than WARN. The crossing is logged, but the hop is recorded as
  secure, not as an accepted risk. That covers at least a non-loopback inbound bind without TLS, a cleartext egress hop, a weakened database TLS hop, and a verify-off HTTP-family
  egress hop that carries no credential (at least the MLLP, FTPS and email verify-off refusals do not
  read the attestation) and sets no `ech_egress` (why: the `refuse_verify_off` docstring in [`transports/rest.py`](../messagefoundry/transports/rest.py)). If the claim is false, the payload and any credential the connection carries cross in the
  clear, and nothing about the hop looks wrong afterwards. The exception is an HTTP-family
  credential the refusal recognizes over cleartext `http` to a
  host off this machine. It stays refused, attested or not (vault BACKLOG #3533 item 4). A secret
  that is not credential-shaped, under a neutral header name, rests on the attestation alone: an
  [accepted limit](#accepted-limit-a-neutral-header-crosses-plain-http-off-this-machine).
- **When acceptable:** the hop really is secure, and the engine cannot see why. A TLS-terminating proxy or
  sidecar in front of the connection is the usual case. An isolated, point-to-point segment with its
  own link-layer encryption is the other.
- **Do not use it for a hop that is not secure.** That is `cleartext_accepted`, which WARNs every time. An
  attestation about a plaintext hop on a flat network puts a false statement into the one field that
  exists to be trusted when audited.
- **Compensating controls:** whatever the reason names. Keep it true: when the proxy or the segment
  changes, the attestation has to change with it.
- **It is always reported, though not always logged:** at least the inbound bind gates and the
  raw-TCP/MLLP hop guard log a suppressed enforcing refusal at WARNING with the reason. The database
  weakened-TLS line does not put the reason on it, and a `DatabaseRef` source writes that same line.
  The OAuth2 and SMART token-endpoint seams no longer read it for cleartext: their credential is
  refused over off-box `http` either way (vault BACKLOG #3533 item 4). The complete record is the two reports. `messagefoundry check` prints a
  `tls-hop-attested` line listing the **whole** attested set, and `GET /security/posture` carries a
  `tls_hop_attested` loosening naming every attesting declaration of each kind above. Each gate and
  both reports read the attestation from the same place, so a hop cannot be crossed on an attestation
  the reports do not name.
- **Where it is NOT reported, and why:** the same two gaps as `cleartext_accepted` above.
  `messagefoundry security show` never loads the connection graph, and the `serve`-time warning fires
  before the graph loads. Both say so in their scope text.
- **What it cannot do:** it does not reach a revocation refusal. That is `tls_revocation_attested`, a
  different claim. It does not lift a credential refusal: see
  [No escape sends a credential to an unverified peer](#no-escape-sends-a-credential-to-an-unverified-peer).
  CORRECTED 2026-10-12 (vault BACKLOG #3230): it used to let a credentialed `verify_tls = false`
  HTTP-family hop cross.

### `tls_allow_expired = true` on a connection — an expired certificate accepted indefinitely
> **Connection-scoped**, like `cleartext_accepted` above: a parameter on one outbound connection —
> `MLLP`, `Rest`, `Soap`, `FHIR`, `DICOM` C-STORE SCU or `Ftp` (FTPS) — and on an `Ftp` (FTPS) inbound
> poller, which dials out through the same context. It is therefore also a `connections.toml`
> `[settings]` key. `FhirLookup` does not take it. CORRECTED 2026-10-01: this said no inbound takes it,
> which was false for that poller.
> [ADR 0094](adr/0094-granular-expiry-only-tls-relaxation.md).
- **What you lose:** the certificate **validity-period** check on that hop, and with it the CRL lever on
  the revocation guard. An expired server certificate is accepted **indefinitely** — the relaxation has
  no end date, and nothing removes it when the peer renews. The same flag also skips a CRL's own
  validity window, so a `[tls].crl_file` that reaches the hop earns it no credit with the revocation
  guard. Off the box on an enforcing instance such a hop is therefore refused unless the connection
  sets `tls_revocation_attested` with a reason: on REST, SOAP and FHIR, already refused on main; on
  both FTPS directions since vault BACKLOG #2193; and on MLLP and the DICOM C-STORE SCU since vault
  BACKLOG #2978
  ([ADR 0173](adr/0173-tls-peer-revocation-checking-and-ocsp-stapling-across-terminating-and-originating-surfaces.md)
  §13). A CRL that reaches the hop still refuses a leaf certificate it lists. CORRECTED 2026-10-30:
  this said the validity-period check was lost "and nothing else".
- **What you keep, and it is most of it:** the chain signature, name constraints, key usage / EKU, basic
  constraints and the hostname match all still apply — it ORs exactly one flag
  (`X509_V_FLAG_NO_CHECK_TIME`). The hostname match holds only while the same connection leaves
  `tls_check_hostname` on; see the next entry. CORRECTED (ASVS 12.3.2 re-read, 2026-10-01): this said
  the hostname match applies without condition, and the construction WARN said the same, which was
  false on a hop that also set `tls_check_hostname = false`. A wrong-host or broken-chain peer is still
  rejected on a hop that checks the name. This is genuinely
  narrower than `tls_verify = false`, which is the entire point of it: the alternative operators reach
  for otherwise is the blunt switch.
- **When acceptable:** a short bridge while a partner renews a lapsed certificate. It should be
  transitional, and the *only* thing that makes it transitional is you — see the last bullet.
- **Compensating controls:** none that the engine applies. The hop is still encrypted, and it is
  still authenticated to the named host unless the same connection sets `tls_check_hostname = false`.
  Where it is, the residual risk is a certificate whose issuer no longer stands behind it. Where it is
  not, any expired certificate from the trust anchor is accepted, whatever host it names.
- **It is never silent:** a WARN at each construction naming the host; a `tls-allow-expired` line in
  `messagefoundry check` naming every declaring connection and its peer; and a `tls_allow_expired` entry
  in `security_loosenings()`, and so in `GET /security/posture` on a running engine. **Not** the
  serve-time loosening warning — that fires before the graph is loaded, exactly as for
  `cleartext_accepted`, and the construction WARN covers the same ground moments later.
- **What it cannot do — and the one thing you must supply:** it is **advisory only** as a setting. No
  posture gate refuses the setting itself, `[security].enforcement = enforce` does not clamp it, and no
  `MEFOR_ALLOW_INSECURE_TLS` is needed to set it. Reported is not gated. What it does change is the
  revocation guard's answer, in either posture. Under an enforcing posture the hop is refused as *What
  you lose* says. On an instance that does not enforce, an MLLP or DICOM C-STORE SCU hop that sets it,
  which a CRL used to admit without the revocation WARNING, now logs that WARNING at each build, except at
  least when `MEFOR_TLS_REVOCATION_ATTESTED` is set, when the connection sets its own
  `tls_revocation_attested`, or on a loopback hop. CORRECTED 2026-10-30:
  this said "No posture gate keys on it", which was false once the call sites stopped giving such a
  hop CRL credit. At least MLLP, the DICOM C-STORE SCU and both FTPS directions pass
  `RevocationHopGuard.capture` the context they dial with and `expiry_relaxed=True`, which drops
  the credit whatever CRL the context loads (vault BACKLOG #5089); at least REST, SOAP and FHIR
  hand the guard no context or opener (ADR 0173 §4.3 and §13). CORRECTED 2026-11-03: this said
  `RevocationHopGuard.capture` was unchanged and that every call site handed the guard no context,
  which stopped being true when `capture` gained that flag. *(Note 2026-11-04: since vault BACKLOG
  #5086, `capture` also gives no CRL credit to a context it is handed that skips time validity when
  the flag is not passed, and names the `tls_allow_expired` remedy for a hop that passes no remedy
  of its own. So a hop handed its relaxed context is decided as above with or without the
  flag. `capture` reads only the context it is handed, so a call site that handed it some other,
  unrelaxed context with a CRL would still earn credit. `tests/test_revocation_guard_census.py`
  fails on such a call site among the ones that reach `relax_verify_expiry` by name, in at least
  the shapes its own controls pin. It reads call shapes by name, not what the code evaluates to, so
  some such call sites pass it; ADR 0173 §4.3's note of 2026-11-04 and the docstrings of that
  file's relaxed-hop census say what it reads. REST, SOAP
  and FHIR hand the guard no context there.)* *(Note 2026-11-17, vault BACKLOG #4912: on a
  context whose `verify_mode` is `CERT_NONE`, `capture` names a remedy that makes the context
  verify the peer, not the `tls_allow_expired` one, for a hop that passes no remedy of its own;
  `_DEFAULT_WAYS_ACROSS` in `config/tls_policy.py` maps each reason to its default remedy.)* The engine will tell you *which* connections have it set,
  for as long as they have it set; it has no notion of *until when*, so the removal date belongs in your
  own risk register. Where it is NOT reported is the same list as `cleartext_accepted` above —
  `messagefoundry security show` and a graphless `GET /security/posture` say so in `loosenings_scope`.

### `tls_check_hostname = false` on a connection — any certificate from the trust anchor is accepted
> **Connection-scoped**: a parameter on the `MLLP`, `Email` and `Direct` outbound factories. Only the
> `MLLP` one is also a `connections.toml` `[settings]` key, because `Email` and `Direct` are not
> `connections.toml` transports. `Ftp()` does not take it, so a `[settings]` table cannot set it on FTPS
> either, but the FTPS context honours it from a hand-built `ConnectionSpec`, so it is a loosening
> there too, for an anonymous login only. ASVS 12.3.2.
- **What you lose:** the check that the server certificate names the host the engine dialled. The
  chain is still verified, so the certificate must come from the hop's trust anchor. But any
  certificate from that anchor is accepted, whatever host it was issued to. On the public trust store
  that means a certificate any public CA issued to anyone. Whoever holds one, on the path, could
  impersonate the peer and read the payload.
- **What you keep:** the chain signature, expiry (unless `tls_allow_expired` is also set), key usage
  and the TLS floor. It is narrower than `tls_verify = false`, which drops the chain too.
- **When acceptable:** a partner whose certificate names a different host than the one you dial, such
  as an IP address, while they reissue it. Prefer a private trust anchor in `tls_ca_file`, which narrows
  "any certificate from the anchor" to the partner's own CA.
- **Compensating controls:** a private `tls_ca_file` is the one that matters. On a hop that carries
  a credential this loosening is not available at all: see
  [No escape sends a credential to an unverified peer](#no-escape-sends-a-credential-to-an-unverified-peer).
  CORRECTED 2026-10-06 (vault BACKLOG #2636): FTPS was warned and not refused here.
- **It is never silent:** a WARNING at each construction naming the connection and the host; a
  `tls-check-hostname` line in `messagefoundry check` naming every declaring connection and its peer;
  and a `tls_check_hostname` entry in `security_loosenings()`, and so in `GET /security/posture` on a
  running engine. The readers walk inbound and outbound, and inbound names are prefixed `inbound:`. An
  `env()` value counts as declared, because it cannot be read before it resolves. They list what is
  declared, so a key on a connection that dials nothing, such as an MLLP listener, is listed too. CORRECTED (ASVS
  12.3.2 re-read, 2026-10-01): before this, it was accepted with no line at all on MLLP, on Email and
  Direct without credentials, and on a hand-built FTPS spec, and the posture floor test exempted it as
  "gated by the ADR 0092 hop cell", which was false. **Not** the serve-time loosening warning, which
  fires before the graph is loaded, as for `tls_allow_expired`.
- **What it cannot do:** on a hop with no credential it is **advisory only**, on the
  `tls_allow_expired` precedent. No posture gate keys on it, and `[security].enforcement = enforce`
  does not refuse it. Where it is NOT reported is the
  same list as `cleartext_accepted` above: `messagefoundry security show` and a graphless
  `GET /security/posture` say so in `loosenings_scope`.

### `tls_revocation_attested = true` on a connection — revocation checked outside the engine
> **Connection-scoped**, both directions: an `inbound()`/`outbound()` keyword, or a **top-level**
> `connections.toml` key (not under `[settings]`), always paired with a mandatory
> `tls_revocation_attested_reason`. A `FhirLookup()` takes the same keyword pair.
> [ADR 0173](adr/0173-tls-peer-revocation-checking-and-ocsp-stapling-across-terminating-and-originating-surfaces.md)
> §1.5 item 4.
- **What you lose:** the engine's refusal of a *verifying* TLS hop that checks no certificate
  revocation. On an outbound hop that is the `RevocationHopGuard` refusal (stdlib `ssl` fetches no
  OCSP or CRL). On an mTLS listener it is the `check_inbound_revocation` refusal of a listener with
  `tls_ca_file` and no `tls_crl_file`. On an `Ftp(tls=True)` poller, the one inbound that dials out
  and verifies a server, it is the outbound `RevocationHopGuard` refusal (BACKLOG #2193). With the
  attestation set, a revoked but unexpired certificate on
  that hop is accepted **unless your PKI or terminator stops it**, because the engine will not.
  **On a `FhirLookup`, one declaration lifts two refusals** (BACKLOG #2193): the https read to the
  FHIR server, and the SMART token endpoint the lookup signs in to. Those are often two hosts, so
  the reason has to hold for both.
- **When acceptable:** a revocation-checking PKI or terminator really does cover this hop, and you can
  name it. That name belongs in the reason. On a listener, prefer `tls_crl_file`, which checks
  revocation in the engine and needs no attestation.
- **What it cannot do:** it never reaches a cleartext or verify-off hop, which keep their own
  refusals. It is a claim about one named connection, which is why it crosses an enforcing instance
  where the process-wide `MEFOR_TLS_REVOCATION_ATTESTED` does not (BACKLOG #299). That is one hop on
  a connection with no token endpoint. It is two on any connection that signs in to a SMART or
  OAuth2 token endpoint, a `FhirLookup` included, so the reason has to hold for both.
- **How it is recorded:** a flag without a reason, a blank reason, or a reason without the flag fails
  at load, on both authoring surfaces. Each time the attestation lets a hop through that an enforcing
  instance would otherwise refuse, the engine logs a WARNING naming the hop and your reason, at every
  construction. That record is a log line, not an `audit` table row, for the reason given under
  `cleartext_accepted` above.
- **It is never silent:** the WARNING above at each construction where it suppresses a refusal; a
  `tls-revocation-attested` line in `messagefoundry check` naming every attesting connection and its
  reason; and a `tls_revocation_attested` entry in `security_loosenings()`, and so in
  `GET /security/posture` on a running engine. All three walk inbound, outbound and `FhirLookup`
  connections; inbound names are prefixed `inbound:` and lookups `fhir_lookup:`. **Not** the
  serve-time loosening warning, which fires before the graph is loaded, exactly as for
  `cleartext_accepted`. Where it is NOT reported is the same list as `cleartext_accepted` above:
  `messagefoundry security show` and a graphless `GET /security/posture` say so in `loosenings_scope`.

### `update_url_form = "path"` on a FHIR connection — the resource id in the request URL
> **Connection-scoped**, like `tls_allow_expired` above: a keyword on one `FHIR()` outbound, which
> applies only to `interaction="update"` or `conditional="if-match"`. FHIR is not a `connections.toml`
> transport, so there is no data-authored form. Vault BACKLOG #2550, relaxing owner ruling R3 under
> ASVS 14.2.1 (vault BACKLOG #1965).
- **What you lose:** the shipped form sends an update as the one entry of a `transaction` `Bundle`, so
  no message-derived id appears in a request URL. The path form sends `PUT {base}/{ResourceType}/{id}`.
  Each message's resource id is then in the request line, and so in the receiving server's access logs
  and in any proxy log on the path. An id can be a medical record number or another identifier.
- **What you keep:** the id must still match the FHIR id grammar and must not be only dots, or the
  message is dead-lettered and nothing is sent. The hop's TLS, egress allow-list, redirect refusal and
  authentication are unchanged. Only update and if-match change form; `create` and the conditional
  searches never carried the id.
- **When acceptable:** the receiving server has no `transaction` interaction, so the shipped form cannot
  work there. On 2026-10-01 that was true of at least Epic and Oracle Health (Millennium);
  [CONNECTIONS.md](CONNECTIONS.md#vendor-compatibility-and-the-path-form-opt-in) gives the readings and
  sources. Set it on the one connection that needs it.
- **Compensating controls:** treat the server's access logs as PHI-bearing, with the access control and
  retention that implies, and confirm who can read any proxy log on the path.
- **It is never silent:** a WARNING at every construction naming the connection, never an id, a
  `fhir-update-path-form` line in `messagefoundry check` naming the connections listed below, and
  an `update_url_form` entry in `security_loosenings()`, which `GET /security/posture` shows with
  the connections its own reading names (vault BACKLOG #2571). The last two apply one reader. A value of
  `update_url_form`, `interaction`, `conditional` or a Bundle entry list supplied through `env()` is
  read too. The posture route resolves it against the engine's current environment values, and
  names the connection plainly only if it resolves to the path form on an update. `check` resolves
  none, so the two can name different sets. A connection with a value the reading cannot resolve is
  named and marked possibly. At least two kinds are left off instead. One is a connection whose
  known values rule the path form out: a form other than `"path"`, which puts no path form in
  force, or one of these, beside which the build refuses the path form: a `transaction` or `batch`
  interaction, a conditional other than `if-match`, an interaction other than `update` with no
  conditional, or Bundle entry lists that are set. The
  other is a `deployed=False` connection whose `update_url_form` is an `env()` value, because it is
  never built and that value is never read. A `deployed=False` connection with a literal `"path"`
  is named, marked possibly where its interaction, conditional or an entry list is an `env()`
  value.
- **What it cannot do, and where it is NOT reported:** it is **advisory only**, on the precedent of
  `tls_allow_expired`, the other per-connection interoperability relaxation. No posture gate keys on it,
  and `[security].enforcement = enforce` does not refuse it. It is not in the
  serve-time loosening warning, which fires before the graph is loaded, exactly as for
  `cleartext_accepted`. `messagefoundry security show` and a graphless `GET /security/posture`
  cannot see it either, and say so in `loosenings_scope`.

### `ech_sidecar` at an `http://` URL — the hop to the ECH sidecar is cleartext
> **Connection-scoped:** a `REST` outbound that sets `ech_egress` and points `ech_sidecar` at an
> `http://` listener. The keys are raw settings, written code-first as
> [`samples/ech-sidecar/README.md`](../samples/ech-sidecar/README.md) shows. ADR 0139.
- **What you lose:** the engine sends each request to the sidecar over cleartext http on this host,
  and the sidecar does the TLS to the partner. That hop carries the request body and every request
  header, any credential included. On a SMART or OAuth2 connection the token-endpoint request takes
  the same hop, with its client credential. A process on this host that can capture loopback
  traffic, or that binds the sidecar's port first, reads all of it.
- **What you keep:** the sidecar must be a loopback address. A sidecar anywhere else is refused at
  build, `http` or `https`, and no declaration lifts that refusal: neither `cleartext_accepted` nor
  `tls_hop_attested`. So this hop never leaves the host, which is why no cleartext-hop gate refuses
  it.
- **What else you keep, whatever the scheme:** the sidecar's `host:port` must be on
  `[egress].allowed_ech_sidecar` (BACKLOG #5528), a deny-by-default list rather than a loosening;
  [CONFIGURATION.md `[egress]`](CONFIGURATION.md#egress) states its rules. Loopback alone would not
  bound the hop: without the list a deploying site's connection could send this traffic to whatever
  listened on a port its author named.
- **Why it is listed when a loopback `http://` `url` is not:** an ECH connection's `url` is
  normally `https://`, so its config reads as TLS while the first leg under it is cleartext. A plain
  `http://127.0.0.1` `url` shows what it is. The list names every `http://` sidecar, whatever the
  `url`.
- **The fix:** run the sidecar's listener on `https://`, which encrypts the hop and takes it off
  this list. The two hops verify the listener's certificate against different stores. The delivery
  request reads the operating system's trust store alone, not the connection's `tls_ca_file` or
  the `[tls]` policy. On a SMART or OAuth2 connection the token-endpoint request reads the anchor
  its token URL resolves to, the connection's `tls_ca_file` included. So the certificate must name
  the loopback host the URL uses and chain to a CA every hop that takes it reads.
- **It is never silent:** a WARNING at every construction naming the connection, never a header
  value; an `ech-sidecar-cleartext` line in `messagefoundry check` naming every such connection;
  and an `ech_sidecar` entry in `security_loosenings()`, which `GET /security/posture` shows. The
  last two read one list. It leaves out a sidecar the build refuses, but it reads only
  `ech_egress` and `ech_sidecar`, so a connection the build refuses for another reason, such as a
  `proxy_url` beside them, can still be on it. An `env()` value is
  resolved where the reader has the instance's values: `GET /security/posture` on a running engine
  does, and `messagefoundry check` does not. One it cannot resolve is listed, marked possibly,
  unless the other key alone rules the hop out, as a literal `https://` sidecar does. A
  `deployed = false` connection with an `env()` value is left off, because it is never built.
- **Where it is NOT reported:** the serve-time loosening warning, which fires before the graph is
  loaded, exactly as for `cleartext_accepted`. `messagefoundry security show` and a graphless
  `GET /security/posture` cannot see it either, and say so in `loosenings_scope`.

### `url_query_credential` — a credential in a connection `url`'s query string
> **Connection-scoped**, and like the generic-ODBC entry below it is not a flag anyone sets. It is an
> outbound `url` (`Rest`, `Soap`, `FHIR`) or a `FhirLookup` `url` whose query string has a
> parameter named like a credential: `key`, `sig`, `signature`, most names ending in `token`,
> `secret`, `password` or `credential` (as `access_token` or `accessToken`), and the rest of the
> engine's credential vocabulary. A few such names are not named, at least `page_token` and
> `next_token`, because they usually carry a paging cursor; the detector never reads what a
> parameter carries, so a credential under one of them is missed. `secretscrub.py`
> `_QUERY_NOT_CREDENTIAL_TAILS` is the list. ASVS 14.2.1.
> A `DICOMweb` url is not listed: its build refuses any query or fragment (vault BACKLOG #5358),
> so no such hop exists to report.
- **What you lose:** the credential rides the request line. The partner's access log holds it, and so
  does the log of any proxy on the path. On an `https` hop TLS still encrypts it on the wire. The
  engine's own log lines drop the query, and `GET /metadata` and `graph --json` withhold the whole
  URL. The rule that decides which URL settings are withheld, and what a withheld one shows, is
  stated once, in `config/wiring.py` `_url_may_carry_a_credential`; it withholds more than this
  entry's URLs, and it does not reach a secret that is a bare path segment.
- **Where it is refused, and why it is only reported elsewhere:** the HTTP rows of
  [No escape sends a credential to an unverified peer](#no-escape-sends-a-credential-to-an-unverified-peer)
  refuse it with no escape, and that section says which hops they cover. There, a name that only
  looks like a credential is refused too: the peer is unverified, so a false refusal is the cost
  that rule accepts. Where those rows do not apply, it is reported. A credential in the URL's user
  part, `user:password@`, is refused at construction, because that shape never authenticated
  anything and its error text carried the password. A query credential does authenticate, and some
  partner APIs take it nowhere else, such as a shared-access `sig` or an API `key`. The detection is
  also a guess from the parameter name, so on a verified peer a refusal would remove a working hop,
  with no override, for a name that may not be a credential.
- **When acceptable:** the partner accepts the credential only in the query. If it takes a header, use
  `bearer_token`, basic auth, or a `headers` table supplied whole by `env()`.
- **Compensating controls:** keep the URL itself in `env()` so the credential is not in the config
  file, and treat the partner's and the proxy's access logs as holding a secret.
- **It is not silent once the connection is built:** a WARNING naming the connection and the
  parameter names, never a value. It is logged at least whenever a build check builds the connection
  (at least `messagefoundry check` when its `build-check` leg runs, and a reload, `dry_run`
  included) and whenever a connection is built without one (at least a start, an operator start and
  a connection test). A reload skips it on the builds it makes after its build check, which has
  already logged it, so a reload logs it once for each connection that check builds. That holds for
  a reload into an engine started without a graph as well as for one that replaces a running graph.
  A reload of a runner that exists but is not started makes no builds, so the later start logs it
  again. At a start that logs it, each outbound lane the start builds logs it in a step just before
  its own build, and every later build of an unbuilt lane through `start_outbound` does the same,
  at least an operator start and a schedule window's opening. After the outbound lanes and
  the `DatabaseLookup` executor, each `FhirLookup` logs it in the same step, before any lookup is
  built. So the URL is named while the connection is down, whether its build or another setting
  failed, at least on an unresolved `env()` value; its failure is recorded and alerted (BACKLOG
  #4997). A graph-wide failure before the lookups' step, at least a `DatabaseLookup` executor that
  fails to build, ends the start before any `FhirLookup` logs it. The exception is a
  connection whose warning step itself raises: a lookup is degraded and an outbound lane fails,
  with an ERROR line or a failure record and no WARNING. A connection whose `url` did not resolve
  has no URL to read and logs an INFO line saying so instead. Everywhere else the egress check
  logs it, before any of its refusals, so an outbound or a lookup that check refuses, for example
  over an unlisted forward proxy, has logged it. There, at least in a build check and a connection
  test, an outbound or a lookup that fails before that check logs none. An `env()` URL on a
  connection that logged none is in no WARNING until a later build or check logs it; the readers
  below may still name it. There is also a
  `url-query-credential` line in `messagefoundry check`, and a `url_query_credential` entry in
  `security_loosenings()`, and so in `GET /security/posture` on a running engine. All three walk
  outbound connections and `FhirLookup` connections. The WARNING labels a lookup
  `FhirLookup '<name>'`; the `check` line and the posture entry name it with a `fhir_lookup:`
  prefix. The WARNING reads the resolved URL. The posture entry reads an `env()` URL against the
  values the graph builds with, falling back to its literal `default=`. The `check` line reads it
  against the environment values `build-check` loads, falling back the same way, when a settings
  file or an environment declaration resolves and those values load. Otherwise it reads the
  `default=` only, and misses a URL that only the environment supplies; its detail says which
  reading ran. Both skip a URL whose value does not resolve, such as one whose cast fails. A lane the engine has not built (for example `auto_start=False`,
  or DR-parked) logs no WARNING until it is built or checked, though the posture entry and the
  `check` line still read its URL as above. A `deployed=False` outbound is never built or
  build-checked, so no WARNING fires for it, and both readers skip one whose `url` is `env()`, whose
  values are never resolved (ADR 0111); such a URL appears nowhere meanwhile.
- **What it cannot do:** it is a guess from names. It misses a credential under a name it does not
  know, and it will name a parameter that only looks like one, such as `primary_key`. OIDC's
  `response_mode=query` is a different matter and stays a recorded delta.

### A generic-ODBC `DATABASE` hop with TLS unenforced
> **Connection-scoped**, and unlike the flag entries above it is not a flag anyone sets — it is the *absence* of a
> TLS mode, or a mode pinned to no TLS. It applies to a `Database(...)` outbound **or** a `DatabasePoll(...)` inbound with
> `dialect='generic'`. [ADR 0092](adr/0092-posture-keyed-transport-hop-refusal-refuse-the-insecure-phi-hop.md)
> (2026-07-12 amendment).
- **What you lose:** on `dialect='generic'` MessageFoundry cannot introspect an arbitrary ODBC driver's
  TLS posture, so the posture-keyed weakened-TLS refusal does not apply and TLS is delegated entirely to
  the driver's own keyword. With no mode set — or with one pinned to a no-TLS value — the rows, and
  the credential in the DSN, may cross in plaintext.
- **Why a set mode stays a delegation:** the engine cannot tell whether an arbitrary driver's value
  verifies anything, and a guess-based refusal would break legitimate drivers. The delegation is
  correct; what was wrong, until #333, was that its only control was a log line.
- **When acceptable:** never, on a hop carrying PHI. Set the driver's verifying TLS mode —
  `SSLmode=verify-full` (psqlODBC), `SSLMODE=VERIFY_IDENTITY` (MySQL), or the equivalent — and treat it
  as a deployment requirement. The `dialect='sqlserver'` default is unaffected and keeps its refusal.
- **How it is detected, precisely:** the engine places the `odbc_driver` name in a driver family
  (BACKLOG #5053). The hop counts as owned only when the one mode keyword that family reads, at a
  spelling it reads, has a non-blank string value with no blank at either end, and no TLS-shaped
  `odbc_params` key (`ssl`/`tls`/`encrypt`) holds one of the known no-TLS spellings. A name off
  [the generic driver allowlist](CONNECTIONS.md#the-generic-driver-allowlist) is not a loosening
  here: the build refuses it on every posture, and no declaration lifts that (BACKLOG #5041). The
  families, their keywords and their spellings
  are tabled once, in [CONNECTIONS.md, *The `SSLmode` spelling*](CONNECTIONS.md#the-sslmode-spelling).
  The value check matters: matching the key alone read `SSLmode=disable` as TLS
  ownership. So did a lone key or certificate path, or a blank mode, none of which the engine counts
  as a mode (BACKLOG #2483). A passphrase-shaped key such as `sslpassword` is not
  TLS-shaped for this check, and its value is never classified or reported (BACKLOG #1352).
  **Known residuals:** an *encrypted-but-unverified* value
  (psqlODBC `require`) is not classified — the payload is not in plaintext, and the per-driver spellings
  for "verified" are not consistent enough to grade without guessing. An `encrypt` value outside
  the deny-list clears the check on Microsoft's driver however it is spelled. The family is read
  from the driver NAME, never the library it loads, so a name registered for another library is
  taken at its word. No MySQL driver was run for the MySQL spellings.
- **What reports it:** a WARN at each construction naming the connection and any keyword pinned to a no-TLS value;
  a `generic-db-tls` line in `messagefoundry check`; and a `generic_odbc_tls_unenforced` entry in
  `security_loosenings()` / `GET /security/posture`. Inbound names are prefixed `inbound:`. A
  `dialect` given as `env()`: `GET /security/posture` resolves it against the running engine's
  values, as the build does, and lists the hop only when it resolves to `generic`, or marks the
  name *possibly generic* when those values do not resolve it. `messagefoundry check` has no
  values, so it lists such a hop as possibly generic and names the reference's key, never its
  value.
- **What it cannot do:** the WARN and these reports refuse nothing. The refusal is
  `generic_cleartext_hop_guard` (BACKLOG #1178): an enforcing instance refuses this hop off-loopback,
  in both directions, unless a per-connection declaration relaxes it
  ([CONNECTIONS.md](CONNECTIONS.md#generic-odbc-postgresql--mysql)).

### `store_principal_over_granted` — the engine's database credential holds more than its runbook allows

> **An OBSERVATION, not a switch.** Nobody sets this; the serve-time preflight reads the store
> principal's *effective* privileges and compares them against the grant
> [`DEPLOY-SERVER-DB.md` §1.1/§1.2](DEPLOY-SERVER-DB.md) prescribes. BACKLOG #1008, ASVS 13.2.2.
- **What you lose:** the store credential can reach data and administrative operations the engine
  never uses. A `sysadmin` / `db_owner` login can read and alter every database on the instance; a
  Postgres `SUPERUSER`, database owner, or member of `pg_read_all_data` / `pg_execute_server_program`
  can do the equivalent. Any code path that reaches the store — an injection, a compromised process,
  a mistaken statement — inherits that reach, so the blast radius of every other store defect widens.
- **What the engine does about it:** under the shipped `[security].enforcement = enforce` it
  **refuses to start** ([ADR 0199](../docs/adr/0199-an-over-granted-store-login-refuses-start-under-enforce-with-an-audited-opt-out.md), owner ruling 2026-09-27). This entry then appears
  only under `enforcement = warn`, or beside `allow_over_granted_store_principal` below, which is the
  audited way to accept it.
- **When acceptable:** during bring-up, while a DBA reduces the grant. Not as a steady state.
- **It is never silent:** a WARN at every start naming each excess grant; a `store_privilege_preflight`
  audit row; a `store_principal_over_granted` entry here and in `GET /security/posture`, whose
  `store_privilege` field carries the observation's status, excess list and detail. When the probe
  also named grants it could not read, the entry lists them and says the excess list may be
  incomplete (BACKLOG #6015). An entry without that clause is not proof the list is complete: at
  least a failed SQL Server user-defined role enumeration is noted in the detail, and the audit
  row's, rather than in the entry, and a SQL Server read with a fixed role unread skips that
  enumeration without noting it.
- **How it refuses:** by default under `enforce`. `[store].require_least_privilege = true`
  ([`CONFIGURATION.md`](CONFIGURATION.md)) makes the refusal outrank the opt-out and extends it to an
  unobservable probe. The refuse/warn split is `[security].enforcement`.
- **`require_managed_identity` does NOT cover this.** It constrains the credential's *kind* — a
  `sysadmin` gMSA satisfies it clean. The two are orthogonal and a site needs both.
- **Before concluding it has misfired**, read [`DEPLOY-SERVER-DB.md` §1.3](DEPLOY-SERVER-DB.md): two
  entries surprise sites that are trying to do the right thing. A SQL Server **user-defined** database
  role is named even when it wraps exactly the three prescribed ones (the probe reads membership, not
  a role's contents), and a PostgreSQL role **attribute** is named when it sits on any role the
  principal may assume rather than on the principal itself (`CREATEROLE via role site_ops`) — reachable
  by `SET ROLE`, so held in practice. Both are real deviations from the prescribed grant, not noise.

### `allow_over_granted_store_principal = true` — start on an over-granted store login

> **A switch.** `[security].allow_over_granted_store_principal`, default `false`.
> [ADR 0199](../docs/adr/0199-an-over-granted-store-login-refuses-start-under-enforce-with-an-audited-opt-out.md), ASVS 13.2.2.
- **What you lose:** the refusal an over-granted store login earns under `enforce`. The engine starts
  with a credential that can reach more than it needs, with every consequence listed under
  `store_principal_over_granted` above.
- **When acceptable:** during bring-up, while a DBA reduces the grant, or on a lab box that logs in
  as a database superuser (the `ha` profile in `docker/compose.yaml` sets it for that reason).
- **It is never silent:** a WARNING line starting `AUDIT:` at every start it lets through,
  `over_grant_accepted: true` on the `store_privilege_preflight` audit row, and an entry here and in
  `GET /security/posture`. The warning and the `store_privilege_warning` alert still fire.
- **What it does not do:** it never lifts the refusal `[store].require_least_privilege = true`
  declares, and it has nothing to lift on an unobservable probe, which only warns.
- **How to turn it off:** remove it, after the grant matches [`DEPLOY-SERVER-DB.md`](DEPLOY-SERVER-DB.md)
  §1.1 or §1.2. `messagefoundry check-privileges` shows the grant and what `serve` would do with it.

### `allow_over_granted_vault_token = true` — start on a Vault token holding the gravest grants

> **A switch.** `[security].allow_over_granted_vault_token`, default `false`.
> [ADR 0216](../docs/adr/0216-the-gravest-vault-token-grants-refuse-start-under-enforce-with-an-audited-opt-out.md), ASVS 13.2.2.
- **What you lose:** the refusal under `enforce` that a Vault token the engine uses earns when the
  startup probe finds it holding a grant in the refusing class, which
  [SECURITY.md](SECURITY.md#each-backend-hops-least-privilege-the-engine-probes-the-store-vault-and-ldap) lists: at least the root policy, any
  grant on an administrative path, a Transit key's control, export, backup or restore path, a
  grant that creates, rewrites or deletes a Transit key, or any grant but `read` or `list` on a
  path that uses another hop's key. On an administrative, control, export,
  backup or restore path any grant but `deny` counts, a read included. A write there lets the token widen its own reach, or take the
  store key out of Vault, and any code path that reaches the token inherits that.
- **When acceptable:** on a lab box run with a Vault dev-server root token. Not as a steady state.
- **It is never silent:** a WARNING line starting `AUDIT:` at every start it lets through,
  `over_grant_accepted: true` on the `vault_privilege_preflight` audit row, and an entry here and in
  `GET /security/posture`. The warning and the `vault_privilege_warning` alert still fire, but the
  alert is keyed on the hop alone, so where engine processes share one store, another process's
  clean start can resolve it while this accepted over-grant still runs, so a closed alert does not
  prove the over-grant is gone (what an operator checks:
  [docs/SECURITY.md](SECURITY.md#each-backend-hops-least-privilege-the-engine-probes-the-store-vault-and-ldap)). The audit row of each start is the record that stays.
- **What it does not do:** it lifts that one refusal only. Every other Vault over-grant, such as a
  token shared by two hops or an extra capability on a path the engine calls, and a probe that could
  not read the token because of a network failure, a timeout or a 403, only warn, so there is
  nothing for it to lift there. A probe that failed for any other reason, such as a code defect,
  refuses under `enforce`, and this switch does not lift that refusal.
- **How to turn it off:** remove it, after the token's policy matches the grant
  [`SECURITY.md`](SECURITY.md) prescribes for that hop. `messagefoundry check-privileges` shows the
  grant and what `serve` would do with it.

### `schema_management` — the engine's runtime login runs its own schema DDL

> **A switch at a non-default value.** `[store].schema_management = "auto"` on a SQL Server or
> PostgreSQL store. BACKLOG #305, ASVS 13.2.2. The server-DB default is `"external"`.
- **What you lose:** the runtime login needs standing DDL rights (`db_ddladmin` on SQL Server,
  `CREATE` on the store's schema on PostgreSQL) that steady-state operation never uses. Any code path
  that reaches the store can then create, alter or drop the engine's own tables, not only read and
  write their rows.
- **What the default does instead:** `serve` runs no schema DDL. A DBA runs
  `messagefoundry store provision-schema` as a separate, DDL-capable principal, before the first start
  and before the first start of any upgrade whose schema moved. Until then `serve` refuses to start and
  names that command ([`DEPLOY-SERVER-DB.md`](DEPLOY-SERVER-DB.md) §2).
- **When acceptable:** a lab or a single-operator install where the DBA and the engine are the same
  person, and the provisioning step buys nothing.
- **It is never silent:** an entry here and in `GET /security/posture` on every server-DB start in
  `auto`. The startup privilege probe also changes what it expects: under `auto` it treats the DDL
  grant as prescribed, under `external` it names it as excess (`store_principal_over_granted`).
- **On SQLite this entry never fires.** A local file has no server principal to split, so SQLite is
  always `auto` by construction.
- **How to turn it off:** remove the setting, or set `[store].schema_management = "external"`, then run
  `provision-schema` and drop the DDL grant from the runtime login.

### `store_principal_privileges_unobserved` — the privilege posture could not be read

> The complement of the entry above, and it is reported **separately** on purpose: an over-grant and an
> un-run probe demand different operator actions, and merging them would let "nobody looked" render as
> a finding about what was seen.
- **What you lose:** nothing is asserted about the store principal, in either direction. The
  least-privilege grant both runbooks prescribe is **unverified** on this instance, so an over-granted
  credential would not be detected here. This is the *absence* of a clean result, not one.
- **How it happens:** the principal is denied the privilege query, the driver errors, or the store
  handle implements no probe.
- **On SQLite this entry never fires.** A local file has no server principal, so the probe reports
  `not_applicable` — a third, distinct status — and reports nothing here. Treating SQLite as
  "unobserved" would put a permanent, unactionable entry on every single-node install, and a
  permanently-true warning is read as noise.
- **It does not refuse by default** (owner choice, ADR 0199): an unobservable probe only warns, even
  under `enforce`.
- **How to refuse:** `[store].require_least_privilege = true` refuses on this condition too.

### `audit_chain_unkeyed` — the store has a key, but its audit chain is keyless

> **An OBSERVATION, not a switch.** Nobody sets this. The store reports it when it opens with a key
> (or an isolated-module MAC) onto an audit chain that has rows but no genesis row at sequence
> number 1, so the chain holds keyless rows. BACKLOG #1905.
- **What you lose:** tamper evidence against forgery for those rows. A keyless audit row is plain
  SHA-256, so anyone who can write `audit_log` could have rewritten it and recomputed the chain.
  `audit-verify` reports this chain as broken at its first row. The rule it applies is stated
  once, in [SECURITY.md](SECURITY.md) under *Tamper-evidence*.
- **How it happens:** rows were written while no key was in hand, then a key was added. Opening with
  a key starts a keyed chain only when `audit_log` is empty, and never re-keys rows that already
  exist, because that would bless whatever they say today. Running `provision-admin` with the key
  only in the service's environment used to produce this. `provision-admin` now refuses under the
  same condition `serve` refuses to start. The other cause is a chain that was altered.
- **It is never silent:** an ERROR each time the store opens, a failed `audit-verify`, and an
  `audit_chain_unkeyed` entry in `GET /security/posture`. It is not in the serve-time settings
  warning or `messagefoundry security show`, because neither opens the store. Rows the engine
  appends in this state are keyed under the active key, and `rotate-key` refuses its audit step.
- **How to clear it:** no command clears it, because none can key a row that was written without
  a key. If the store was first started without its key, start a new store with the key
  configured. Otherwise treat the chain as altered and investigate. **CORRECTED 2026-10-01:** this
  entry told you to run `messagefoundry rekey-audit`. That command is removed.
- **On a store with no key at all this entry never fires.** That chain is keyless by the audited
  at-rest opt-out, which `allow_unencrypted_phi` already reports.

### `remote_debug_enabled` and `remote_debug_unguarded`: the interpreter accepts a script from another process

> **An OBSERVATION, not a switch.** No setting declares it. It follows from how the interpreter of
> the engine process was started. Vault BACKLOG #2700.
- **What it is:** Python 3.14 lets another process run a script inside a running interpreter
  (PEP 768, `sys.remote_exec`). The caller must be able to write the target's memory. On Windows a
  process running as the same account, at the same integrity level, can. On Linux it depends on
  the kernel's ptrace policy:
  where Yama `ptrace_scope` is `1`, as Ubuntu ships it, only a parent process or one with
  `CAP_SYS_PTRACE` can. The interface is on unless the interpreter starts with
  `-X disable-remote-debug` or `PYTHON_DISABLE_REMOTE_DEBUG=1`, a variable the interpreter does
  not always read (the console-script point below).
- **`remote_debug_enabled`: the interface is on, and the engine refuses its scripts.** The
  `messagefoundry` command line installs an audit hook as it starts, before it parses its
  arguments, so each of its commands has it. The authoring toolkit (`messagefoundry-toolkit`)
  installs the same hook the same way, since its `impact` command runs config modules. The tray
  (`messagefoundry-tray`) starts through its own entry point and installs none.
  The interpreter raises an event before it runs an injected script. The hook raises on that
  event, and the interpreter then drops the script. A refusal logs a WARNING with the script's
  file name. Under `serve` it is also audited and it raises an alert, as the next point says.
  The name is written in printable ASCII. Every other character,
  and the backslash itself, is written as a backslash escape. So a character a log sink cannot
  encode does not keep the line out of that sink. Where refusals arrive faster than they are
  logged, lines past a backlog of 64 are dropped. Every refusal is counted, and once one has
  been refused the entry carries the count.
- **Under `serve`, a refusal also writes an audit row and raises an alert** (vault BACKLOG
  #2742, owner ruling 2026-10-13). Both are named `remote_debug_refused`.
  - **One row and one alert for each read, with a count.** The engine reads the count of
    refusals as it starts, every 30 seconds after that, and once more as it stops. The read at
    stop can be cut off, as the point on stopping says. When the count has risen, the engine
    raises one alert and writes one audit row, however many scripts were refused in between.
    Each carries `count` and `total`, defined under *Count from the latest row's `total`* below.
    The injecting process chooses how often it tries. However often that is, each read adds at
    most one row and one alert, so it cannot fill the audit log or the pager faster than that. A
    caller who can restart the engine adds a read at each start and stop.
  - **No file name.** The injecting process chooses the script's name, so neither the row nor
    the alert carries it. The engine's log output can still hold the name. Usually it is in the
    refusal's WARNING line, bounded and escaped. Where another audit hook refuses the script
    ahead of the guard, as a point below says, the interpreter writes the full path to standard
    error instead. Some refusals have
    no line with the name at all. At least these do: one past the backlog of 64, one still
    waiting to be logged when the process exits, and every one where the thread that writes the
    lines could not start.
  - **Counted from the start of the process.** The first read reports every refusal since the
    process started, so one made before the engine opened its store is recorded. A process that
    is killed leaves no row and no alert for the refusals since its last read. Their WARNING
    lines may remain, within the limits the point above gives.
  - **The row.** Its actor is `system`. Its detail holds the two counts, the engine process's
    label as `process` (`node:<node_id>`, `shard:<id>`, or null on a lone engine) and its
    process id. The alert is raised first and does not wait for the row. If the store refuses
    the row, or has not taken it within 30 seconds, the engine gives up on it and logs an ERROR.
    A write still running at 30 seconds is cancelled first, and the read waits for the cancel to
    finish. Each later read tries the row again, with the count so far, until the store takes
    it. While a row is owed and the store hangs, each read waits like this. The 30 seconds
    between reads start only when a read ends. So reads then come at least about 60 seconds
    apart, and so do the alerts for new refusals.
  - **The alert.** Its `connection` is `remote_debug:refused`, with `@node:<node_id>` or
    `@shard:<id>` appended where several engine processes share the store. A rule can match
    `event_type = "remote_debug_refused"`. With no `[alerts]` transport it is a WARNING line.
    If the alert sink raises, the engine logs an ERROR. Each later read raises the alert again,
    with the count so far, until the sink takes it. A notifier whose queue is full is different:
    it drops the alert with a WARNING and does not raise, so no later read raises it again.
    Nothing resolves it, because a refusal is an event and
    not a state that can clear. An operator resolves it. A second alert inside the notifier's
    cooldown updates the open alert and does not page again. So a page's `count` covers only its
    own read. The alert list's own count is the number of reads that raised it, not the number
    of scripts.
  - **Stopping can lose the last row and the last alert.** The read at stop has no later read.
    A row or an alert it cannot deliver is lost. Where the store or the sink refused it, its
    ERROR line still says the next pass will retry. The engine stops the reads late in its own
    stop, after the message graph has stopped. It then gives them up to about 5 seconds to
    finish, which covers a read already in progress as well as the read at stop. If they have
    not finished, the engine cancels them, waits up to about 5 seconds more, and logs a WARNING
    that a row may be missing. Under `serve`, the shutdown's stop budget can cut each of those
    two waits to about 0.1 seconds (BACKLOG #3191), so on a tight stop the read at stop may get
    almost no time at all. [SERVICE.md](SERVICE.md#start--stop--status) says when, and which other stop waits the budget covers. The graph supervisor's wait is not one of them, but every stop step before the read, at least that wait and the stop of the message graph, leaves the read less of the budget. A row cut off this way has no ERROR line. The engine then goes on
    stopping, even if a read is still running. A read in progress that is cancelled this way
    keeps the read at stop from running at all. Refusals that no read had reached then get
    neither a row nor an alert. Their WARNING lines may remain, within the limits the **No file
    name** point gives.
  - **Count from the latest row's `total`, not from a sum of `count`.** In a row, `count` is the
    number refused since the last row the engine saw written. In an alert, it is the number
    since the last alert the sink took. `total` is the number since the process started. A sum
    of `count` can count some refusals twice. At least one case does: a row whose write timed
    out after the store had committed it is written again by a later read. So take the latest
    row's `total` for each run of an engine process. It is a lower bound, because refusals after
    the last row the store took have no row. A restart starts `total` again at 0, and the row
    carries no mark of the run. A row's `process` and `pid` cannot always tell two runs apart.
    On a lone engine `process` is null, and the operating system can reuse a process id.
  - **Of the commands, only `serve` raises it.** The engine runs the reads and holds the
    notifier, and no other `messagefoundry` command builds an engine. So a refusal under
    `supervise`, `rotate-key`, `backup`, `restore` or the rest leaves the WARNING line and
    nothing else. That holds even for `rotate-key` and `backup`, which open the store.
  - **An application that builds only an `Engine` can run with no guard.** It runs the reads
    too, through `Engine.create`. Only the guard refuses a script and counts it. Where the
    remote-debugging interface is on and the guard is not in the process, an injected script is
    not refused at all: it runs. The count then stays at 0, so there is no row and no alert. An
    application that builds the API gets the guard when it builds the app, because `create_app`
    installs it, and `create_managed_app` calls `create_app` (vault BACKLOG #3673). Where the
    guard does not answer there, it reports `remote_debug_unguarded`, as that entry below says.
    One that builds only an `Engine` reports it nowhere. The guard goes in wherever
    `messagefoundry.__main__` is imported, `create_app` runs, or
    `messagefoundry.remotedebug.install_remote_debug_guard()` is called. An audit hook added
    earlier can still refuse it.
- **This is a residual, not a closed path.** At least two things stay open. A script injected
  during start-up, before the hook is installed, runs. A caller that can restart the engine can
  aim for that window. The hook goes in when the command-line module is imported, ahead of its
  other imports. On one Windows development machine that was about 55 ms after the process was
  created, against about 210 ms when `serve` installed it as its first step. Cutting the guard's
  own imports later saved about 20 ms more, by another method; `messagefoundry/remotedebug.py`
  has that reading (vault BACKLOG #3673). The interpreter's
  own start-up, about 20 ms there, cannot be covered from inside the engine. And a process that
  can write the engine's memory can run code in it by other means, and can remove a hook.
- **The tray has no hook, so how it started decides whether the interface is on.** No entry
  reports the tray's process. Two of its starts carry `-X disable-remote-debug`, so the interface
  is off before any tray code runs. One is the branded relaunch, `MessageFoundryTray.exe`. The other
  is the first process when autostart starts it at login, in either form
  `docs/DANGEROUS-FUNCTIONALITY.md` section 3 describes (vault BACKLOG #2822, #2837). That holds whether the relaunch then works or the first process
  runs the tray unbranded. A tray started by hand, as `messagefoundry-tray` or
  `pythonw -m messagefoundry.tray`, has the interface on. That process hands over to the branded
  relaunch. Where branding is unavailable, or the branded child exits at once, it runs the whole
  tray itself with the interface on.
- **`remote_debug_unguarded`: the interface is on, and the hook did not answer.** Read it as the
  hook not installed: a process the operating system lets attach could run Python inside the
  engine, with the store key, the connection secrets and the messages in flight. Building the
  API app installs the hook, so an application that builds the API without `serve` has it from
  then on (vault BACKLOG #3673). Such an application, like `serve`, would report this entry in
  at least two cases. Both need an audit hook that something else added to the process first. In one, that hook refused the engine's, so the
  engine's hook is missing and an injected script runs. Nothing is refused, so there is no
  WARNING, no row and no alert. In the other, that hook raises on the event the engine uses to
  ask whether its own hook is there. The engine's hook is then usually in place and refuses a
  script, but the entry still reads as unguarded. Where that hook also refused the engine's, as
  in the first case, the engine's hook is missing and nothing is refused, and the engine cannot
  tell that from its hook being in. A refusal in the second case is logged as a WARNING and
  counted like any other, so under `serve` the `remote_debug_refused` audit row and alert come
  too (vault BACKLOG #3463). Once a refusal is counted, the entry as `GET /security/posture`
  reads it carries the count, which the first case cannot produce. The serve-time warning is
  read once, at start, so it carries a count only for a refusal before then. A count says
  the hook was in at some point, not that it still is, so read the entry as missing either way.
  In either case a later install call tries the add again. So a hook the other one refused at
  import still goes in if that hook stops refusing by the time `serve` or `supervise` makes its
  own call. Repeated calls stack no second copy of the hook (vault BACKLOG #3673).
  `install_remote_debug_guard` in `messagefoundry/remotedebug.py` says how, and what bounds it.
  Without a count,
  the entry cannot tell the cases apart, so read it as the first, and look for what else in the
  process adds an audit hook.
- **An audit hook added earlier can refuse a script ahead of the engine's, in any state.** Where
  it raises on the interpreter's injection event, it refuses the script itself and the engine's
  hook is never asked, whichever entry the engine reports. The script does not run, but there is
  no WARNING, no count, no row and no alert, and the interpreter writes the script's full path on
  standard error. The engine leaves that line, as it is the other hook's and the only record of
  the refusal.
- **Where it is reported:** the serve-time loosening warning and `GET /security/posture`, each for
  the engine's own process. `supervise` logs one WARNING for the supervisor process once its
  start has passed its remote-debugging gate, so a fleet refused at an earlier gate logs none.
  Where that gate refuses, `serve` and `supervise` log `remote_debug_unguarded` if the hook did not
  answer, and nothing for `remote_debug_enabled`. `supervise` logs the line a second time once its off-box log forwarder is installed, so the collector's
  copy has it. Where the gate refuses, `supervise` writes its `remote_debug_unguarded` line to
  standard output, before the refusal, which goes to standard error. No API reports that process afterwards. The engine's Python children start with the interface
  off (`messagefoundry/childenv.py`), so an engine shard reports nothing.
  `messagefoundry security show` is a separate process, so it reports neither entry, and its scope
  line says so. Other commands, such as `rotate-key`, `backup` and `restore`, install the hook
  for their own process and report nothing.
- **Under `enforce`, `serve` and `supervise` refuse to start with the interface on** (owner
  ruling 2026-10-16). Each reads its own process, after the settings load and before any side
  effect, and the refusal names the launch that fixes it and the acceptance below. The supervisor's
  engine shards start with the interface off, so none of them refuses on it. Under
  `enforcement = warn` the reading is only reported. The other commands neither refuse nor report.
- **A start through the console script would refuse under `enforce`.** `messagefoundry serve` runs
  through a console-script launcher, which cannot pass an interpreter option, so the interface
  stays on. That launch can set `PYTHON_DISABLE_REMOTE_DEBUG=1` instead; the interpreter ignores
  the variable under `-I` or `-E`. A developer loop that cannot do either sets
  `[security].allow_remote_debugging = true`, the next section. It does not let an attach
  debugger in: the hook still refuses its script. Do not use
  `enforcement = warn` for this: it relaxes every gate, not only this one. At least the two CI load legs
  that start the engine under `enforce` start it as `python -I -X disable-remote-debug -m messagefoundry serve`.
- **The two shipped service launches report neither entry** (vault BACKLOG #2701). The Windows
  installer and the container image start the interpreter itself, with
  `-I -X disable-remote-debug`, so the interface is off before any engine code runs.
- **How to clear it:** start the engine as
  `python -I -X disable-remote-debug -m messagefoundry serve ...`. Spell the option with hyphens: the
  interpreter accepts the underscore spelling and ignores it. `-I` keeps the working directory off
  the import path, which `python -m` would otherwise put first. It also makes the interpreter
  ignore `PYTHON_DISABLE_REMOTE_DEBUG=1`, so with `-I` the option is the only form that works.
- **CORRECTED 2026-10-16:** this point read *"It is not refused, at any `enforcement` level."*
  That was the design until the owner ruling above.
- **Attach debugging goes with it.** `python -m pdb -p <pid>` uses this interface, so it cannot
  attach to `serve` or `supervise`. The same holds for every other `messagefoundry` command,
  `validate`, `check` and `dryrun` included: the hook goes in before the command is known. It
  also holds for a process of your own that imports `messagefoundry.__main__`. There is no
  switch that turns the hook off. To debug a command, start it under the debugger, as
  `python -P -X disable-remote-debug -m pdb -m messagefoundry <command>`, which does not use
  the interface. The debugger reaches the command's own process. Router and Handler bodies that
  run in a sandbox worker (`[sandbox].mode = "subprocess"`) are in a child process, which it does
  not reach. Keep the option: a start with the interface on meets the start refusal above in
  `serve` and `supervise` under `enforce`.

### `allow_remote_debugging = true` -- start under `enforce` with the interpreter's remote debugging on

> **A switch.** `[security].allow_remote_debugging`, default `false`. Vault BACKLOG #2700.
- **What you lose:** the start-up refusal the section above describes. The engine would start with
  the interface on, and keep only the residual that section lists: a script injected before the
  hook goes in runs, and a process that can write the engine's memory can run code in it by other
  means.
- **When acceptable:** a developer's own start through the console script, where neither the
  option nor the variable fits. Never for a deployment: the shipped service launches turn the
  interface off, so they need nothing here.
- **It is never silent:** an entry here and in `GET /security/posture` for `serve`, and a WARNING
  line at each `supervise` start that passes its remote-debugging gate. Where it lifts a refusal that would fire, `serve` and
  `supervise` also write a WARNING-level log line that begins `AUDIT:`, as the gate runs.
  `serve` writes it again once logging reaches its handlers; `supervise` writes it again only
  where a log forwarder is installed, for the off-box copy. The acceptance has no audit row
  or alert of its own. `serve` names it as it names every loosening: in the loosenings list
  of the start's `config_loaded` audit row, and so in the `posture_loosened` alert that
  list raises. At least some of those rows record no list, such as a start whose snapshot
  step failed. `supervise` leaves only the log lines. The `remote_debug_enabled` entry
  still reports the interface itself.
- **What it does not do:** it does not turn the hook off, and under `enforcement = warn` it has
  nothing to lift.
- **How to turn it off:** remove it, and start the interpreter with `-X disable-remote-debug`.

### `interpreter_not_isolated`, `startup_code_unexpected` and `startup_directory_writable`: what runs in the interpreter before the engine does

> **OBSERVATIONS, not switches.** No setting declares them. They follow from how the engine's
> interpreter was started and where it is installed. Vault BACKLOG #2701.
- **What they are about:** two things put code inside a Python process before its first line
  runs. The `PYTHON*` environment variables change where the interpreter imports from. And the
  interpreter runs start-up code: every line of a `.pth` file in a site directory that begins
  with `import`, and a module named `sitecustomize` found anywhere on the import path. Either
  would run inside the engine, with the store key, the connection secrets and the messages in
  flight.
- **`interpreter_not_isolated`: the interpreter was started without `-I`.** It then reads the
  `PYTHON*` variables, unless it was started with `-E`, so a `PYTHONPATH` or `PYTHONHOME` left in
  the service's environment decides what the engine imports. Another product's installer can
  leave one behind. The entry names the variables that are set. The Python children the engine
  starts, the sandbox worker and each engine shard under `supervise`, repeat the engine's own
  `-I` or `-E`, so they read the variables exactly when the engine does (vault BACKLOG #2701).
- **`startup_code_unexpected`: a `.pth` import line or a customize module the engine does not
  know.** The entry names each file. A file is expected in three cases, and in no other:
  1. An installed package lists it in its `RECORD` with a matching hash. That covers the `.pth`
     an editable install writes, the one `setuptools` ships, and any other that came with a
     package.
  2. It is a `sitecustomize` in the base interpreter's own standard library directory. Some
     operating-system builds ship one. A virtual environment's own library folder does not count.
  3. It is `_virtualenv.pth` holding exactly `import _virtualenv`, in an environment whose
     `pyvenv.cfg` says `virtualenv` or `uv` made it. Those tools write that file into every
     environment they create; `python -m venv` does not. The module the line imports is not
     checked.

  What is and is not listed:
  - A `.pth` file with no `import` line only adds directories to the import path. It is not
    start-up code and is not listed.
  - `usercustomize` is listed only where the user site directory is on, which is the only place
    the interpreter imports it. It is off under `-I` and in a virtual environment.
  - The search covers the engine's own import path. A Python child repeats the engine's
    isolation, so its import path adds nothing the engine's lacks (vault BACKLOG #2701).
- **`startup_directory_writable`: the engine's own account can add a file where start-up code is
  read from.** That is a site directory, or any directory on the import path, where a
  `sitecustomize` would be found. Code running as that account could plant start-up code there,
  and it would run at the next start, ahead of the check that looks for it.
  `startup_directory_unchecked` says the engine could not tell. Neither is a clean reading. An
  import-path entry that is an archive is not checked.
  **The answer is the running process's, not a reading of the permissions.** On Windows the
  engine opens each directory and lets Windows judge its token. So a write-restricted service
  token reads as it really is. And an engine started from an elevated session whose token holds
  the restore privilege switched on reads every directory as writable, whatever the permissions
  say, because that process could write there. Changing permissions does not clear that one; a
  service the installer set up does not hold the privilege
  ([`SERVICE.md`](SERVICE.md#restrict-the-service-token)).
- **The inventory is detection. The directory's permissions are the prevention.** Start-up code
  runs before any engine code, so a planted file could change what the inventory reads or skip
  it. And the list of expected files sits in the directory it describes, so whoever can write the
  directory can write a matching row. The inventory catches an honest mistake and a careless
  plant. Install the engine where the service account can read and cannot write.
- **What is refused:** under `[security].enforcement = "enforce"`, `serve` and `supervise` refuse
  to start on `startup_code_unexpected`, before they open the store or bind a port. Under `warn`
  they start and report it. The other entries are never refused, at any level: a developer's own
  environment is not isolated and is writable by construction.
- **What a development start reports:** `interpreter_not_isolated` and
  `startup_directory_writable`, beside `remote_debug_enabled`. It does not refuse: an editable
  install's `.pth` is recorded by its package, and `python -m venv` writes no `.pth` of its own.
  **A start under a tool that injects a `sitecustomize` through `PYTHONPATH` does refuse**, unless
  an installed package records that file. Some debuggers and tracing agents work this way.
- **What the shipped service launches report:** the Windows installer and the container image
  ([not supported for v1](SYSTEM-REQUIREMENTS.md#linux-is-not-a-supported-v1-deployment-target)) start the interpreter with `-I`, so neither reports `interpreter_not_isolated`. The image copies
  its virtual environment owned by root, and the engine runs as another user, so it does not
  report `startup_directory_writable`. **On Windows that entry depends on the install.** The
  installer does not change the permissions of the virtual environment, so the reading follows
  from each directory's own permissions and from the service token.
  [`SERVICE.md`](SERVICE.md#the-service-launch) says what to check.
- **Where they are reported:** the serve-time loosening warning and `GET /security/posture`, each
  for the engine's own process. The posture's `interpreter` block carries the whole reading: the
  flags, each file found with its verdict, and the directories. `supervise` logs one WARNING for
  each entry at start for the supervisor process, and logs each a second time once its off-box
  log forwarder is installed. `messagefoundry security show` is a separate
  process, so it reports none of them, and its scope line says so.
- **The reading is taken once, at start.** Start-up code runs when the interpreter starts, so a
  file added later has not run in this process. Restart the engine to read again.
- **How to clear them:** start the engine as
  `python -I -X disable-remote-debug -m messagefoundry serve ...`, remove each file the entry names
  or install it as part of a package, and take the service account's write permission off the
  directories the entry names.
- **Not covered**, at least: the import-time code of a third-party package, a file planted and
  removed between two starts, and a child's user site directory where the engine does not run in
  a virtual environment. An engine shard reports `interpreter_not_isolated` for itself: the
  supervisor starts it with `-P`, not `-I`.

### `store_key_in_service_environment`, `service_environment_unobservable` and `secret_in_service_environment`: secrets in the Windows service's environment

> **OBSERVATIONS, not switches.** No setting declares them. They follow from where the engine's
> Windows service gets its environment. Vault BACKLOG #2595 and #2601. A fourth entry,
> `secret_from_outside_service_lists`, has its own bullet below.
- **What they are about:** a Windows service's environment lists live in its registry key:
  NSSM's `AppEnvironmentExtra` and `AppEnvironment` under `Parameters`, and the service's own
  `Environment` value. Who can read that key, and how that was measured, is stated once in
  [`SERVICE.md`](SERVICE.md#protect-the-store-encryption-key-at-rest-wp-11d).
- **What is refused:** an engine secret in those lists. `serve` and `supervise` refuse to start on
  one under **every** `[security].enforcement` setting, before they open the store, and the
  refusal names the registry value that holds it. That is the owner's 2026-10-01 ruling: a key in
  the environment, and a secret in a Windows service's NSSM environment, are refused always. The
  names are the one list in `messagefoundry/engine_secrets.py`: a store key,
  `MEFOR_STORE_ENCRYPTION_KEY` or `MEFOR_STORE_ENCRYPTION_KEYS_RETIRED`, whose way in is the DPAPI
  key file ([`SERVICE.md`](SERVICE.md#protect-the-store-encryption-key-at-rest-wp-11d)), and each
  other secret-class setting, whose way in is the secrets directory that `MEFOR_SECRETS_DIRECTORY`
  names, one restricted file per setting
  ([`CONFIGURATION.md`](CONFIGURATION.md#the-secrets-directory-mefor_secrets_directory)). Every
  `MEFOR_VALUE_*` variable in those lists is refused too, an empty one and a host name as well as
  a password, since the engine cannot tell which `env()` value is a secret (owner ruling
  2026-11-14, vault BACKLOG #8212). The refusal never spells one, since the name was read from
  the registry and may hold a value typed in the wrong place. It counts them: the names are
  de-duplicated without regard to case, and each is counted once, under the first registry value
  that sets it, so a name a later value also sets is not counted there. It sends each to the
  secrets directory, or a value that is not a secret and is the same for every instance to the
  active environment's value file. A `MEFOR_VALUE_*` variable a `[secrets].provider = "env"`
  reference names is refused too, and the secrets directory does not supply it, since that
  provider reads the environment only; the refusal says to drop the reference and put the
  credential in the secrets directory under the setting it stands for, or else to use
  `[secrets].provider = "vault"`, which applies engine-wide. It says to delete an empty entry, or
  the bare name `MEFOR_VALUE_`, rather than move it. They also
  refuse a store key or another engine secret in their own environment when they found their
  service but could not read its lists, since it most likely came from there; a `MEFOR_VALUE_*`
  variable in their own environment is not read then (vault BACKLOG #2595).
- **`secret_in_service_environment`: what `serve` and `supervise` refuse, read where no refusal
  ran.** An application that builds the API without them, with `create_app` or
  `create_managed_app`, refuses on the same finding: the factory raises as it is built. The entry
  is named, with the refusal's finding and remedy, only where the refusal would fire
  (`messagefoundry/serviceenv.py`): the engine found its service, the way the bullet *How the
  engine finds its own service* below says, and either an engine secret or a `MEFOR_VALUE_*`
  variable is in that service's lists, or the lists could not be read and a store key or another
  engine secret is in the engine's own environment. A
  console-script launcher such as `uvicorn.exe` or `hypercorn.exe` between NSSM and the
  interpreter is neither a Python interpreter nor `messagefoundry.exe`, so the engine does not
  find its service there and this entry is not named. The reading is taken once per process, and
  at least `serve`, `supervise` and both factories refuse on it before they serve the API, so the
  entry reaches a caller that reads the loosenings itself, through `security_loosenings` with a
  service reading. A factory refuses the app, not the engine: an engine the caller built, and
  perhaps started, before `create_app(engine)` has already opened its store, and an engine
  embedded with no API is not refused and has no posture to name it in. Clear it the way the
  refusal says.
- **`store_key_in_service_environment`: a store key reaches the service through its
  environment.** It is named wherever the key came from, once the engine knows its service. The
  machine-wide environment is readable by every local user too. Under `serve` and `supervise` a
  key in the service's own lists refuses first, so there the entry normally means the
  machine-wide environment.
- **`service_environment_unobservable`: the engine could not finish the reading.** The entry
  carries the reason: an ancestor process that could not be queried, an `nssm.exe` with no
  service, an `nssm.exe` above a process that is neither Python nor `messagefoundry.exe`, or a
  registry key it could not read. It starts unless the last case applies with a store key or
  another engine secret in its environment, which refuses under every enforcement setting. Check
  the lists yourself.
- **How the engine finds its own service:** it walks up through the Python interpreter and
  `messagefoundry.exe` processes above it. When the first other process is `nssm.exe`, it asks
  the Service Control Manager which service runs there. When that process is anything else, such
  as a shell, the engine is not a service, unless an `nssm.exe` sits further up. Then it cannot
  tell a wrapper NSSM starts from a shell inside another NSSM service, and names
  `service_environment_unobservable`.
- **Where they are reported:** `secret_in_service_environment` is reported where its bullet above
  says. The others are reported in the serve-time loosening warning and `GET /security/posture`,
  each for the engine's own process, and `supervise` logs one WARNING for each of them at start.
  `messagefoundry security show` is a separate process, so it reports none of them, and its scope
  line says so. The reading is taken once per process: as `serve` or `supervise` starts, or at
  the first reading an app built without them takes.
- **How to clear them:** remove each variable the entry names or counts from the registry value
  it names, NSSM's list or the service's own `Environment` value, and from the machine-wide
  environment. Keep the
  store key in a DPAPI-protected key file. Let NSSM start the interpreter directly.
- **`secret_from_outside_service_lists`: another engine secret reaches the service from outside
  its lists.** An engine secret other than a store key is in the engine's own environment, the
  engine read its service's lists, and it did not read the secret there, so it came from
  somewhere else, such as the machine-wide environment or a `python.exe` wrapper. Where the
  machine-wide environment's registry key sets it, `serve`, `supervise` and both API app
  factories refuse to start on it under `[security].enforcement = "enforce"`, and under `"warn"`
  the engine starts and names it here. One the engine does not find there, such as a
  `python.exe` wrapper's, is named here and not refused. A store key from outside the lists is named as
  `store_key_in_service_environment` and not refused. The rule each follows is stated once, in
  the `messagefoundry/serviceenv.py` module docstring. Move it to the secrets directory and
  remove it from where it is set (vault BACKLOG #2595).
- **Not covered**, at least: a service host other than NSSM, an `nssm.exe` under another name,
  a variable named by a `[secrets].provider = "env"` reference, whose name only your config
  knows, unless that name starts with `MEFOR_VALUE_`, and a `MEFOR_VALUE_*` variable that
  reaches the engine from the machine-wide environment, which is neither refused nor named. A `MEFOR_VALUE_*` variable in the service's own lists is covered,
  as *What is refused* says, whatever reads it: an `env()` value or a `[secrets].provider = "env"`
  reference.

---

## Standards mapping (ASVS v5.0 · NIST SP 800-53r5 · HIPAA §164.312)

Assembled, not asserted per switch. **Provenance:** the NIST SP 800-53r5 control IDs/titles and the HIPAA
Security Rule technical-safeguard citations are HIGH-confidence (verified against the primary catalogs —
see *Sources*); the **HIPAA → 800-53r5 crosswalk** is [NIST SP 800-66r2](https://csrc.nist.gov/pubs/sp/800/66/r2/final)
Appendix D. The **OWASP ASVS 5.0 chapters** (V6 Authentication, V7 Session Management, V8 Authorization, V11
Cryptography, V12 Secure Communication, V13 Configuration, V14 Data Protection, V16 Security Logging) are
verified against the [ASVS v5.0.0](https://github.com/OWASP/ASVS/tree/v5.0.0) primary source and match the
project's own ASVS-5.0 L3 drive-to-pass mappings (BACKLOG #242–246); **exact ASVS sub-requirement IDs are
carried from that drive-to-pass, not re-derived here.** The V2 rows (Validation and Business Logic) were
added with BACKLOG #1131 and carry the 2.4.1 / 2.4.2 citations the limiters' own settings make; that
chapter was not part of the verification above.

| `[security]` switch(es) | OWASP ASVS v5.0 | NIST SP 800-53r5 | HIPAA §164.312 |
|---|---|---|---|
| `local_access_only`, `listen_address`, `require_encryption_for_remote` | V12 Secure Communication | **SC-7** Boundary Protection · **SC-8** Transmission Confidentiality and Integrity | §164.312(e)(1) Transmission Security |
| `serve_web_console`, `web_console_public_address` | V13 Configuration · V3 Web Frontend Security | **SC-7** Boundary Protection · **AC-3** Access Enforcement | §164.312(a)(1) Access Control |
| `encrypt_stored_data`, `allow_unencrypted_phi` | V11 Cryptography | **SC-28** Protection of Information at Rest · **SC-13** Cryptographic Protection | §164.312(a)(2)(iv) Encryption and Decryption |
| `allow_unencrypted_phi_under_strict_enforcement` (strict-enforcement ack) | V11 Cryptography | **SC-28** Protection of Information at Rest · **SC-13** Cryptographic Protection | §164.312(a)(2)(iv) Encryption and Decryption |
| `require_mfa` | V6 Authentication (multi-factor) | **IA-2(1)/(2)** MFA to Privileged / Non-Privileged Accounts | §164.312(d) Person or Entity Authentication |
| `allow_single_factor_admin_when_exposed` (production ack) | V6 Authentication (multi-factor) | **IA-2(1)/(2)** MFA to Privileged / Non-Privileged Accounts | §164.312(d) Person or Entity Authentication |
| `sign_out_after_idle_minutes`, `max_session_hours` | V7 Session Management | **AC-12** Session Termination | §164.312(a)(2)(iii) Automatic Logoff |
| `block_unlisted_outbound` | V14 Data Protection | **AC-4** Information Flow Enforcement · **SC-7(5)** Deny by Default — Allow by Exception | §164.312(e)(1) Transmission Security |
| `delete_message_bodies_after_days`, `allow_keeping_phi_indefinitely` | V14 Data Protection | **SI-12** Information Management and Retention | §164.316(b)(2) documentation retention · data-minimization (§164.502(b)) |
| `audit_all_authorization_decisions` | V16 Security Logging and Error Handling | **AU-2** Event Logging · **AU-3** Content of Audit Records | §164.312(b) Audit Controls |
| `production_instance` (production tier) | V13 Configuration (risk-based) | **RA-2** Security Categorization | §164.308(a)(1) Risk Analysis / Management |
| `enforcement` (refuse/warn dial) | V13 Configuration (secure defaults) | **CM-6** Configuration Settings · **CM-7** Least Functionality (secure-by-default) | §164.308(a)(1) Risk Analysis / Management |
| `[store].aad_bind` (at-rest cell binding) | V11 Cryptography | **SC-28(1)** Cryptographic Protection · **SI-7** Software, Firmware, and Information Integrity | §164.312(c)(1) Integrity · §164.312(a)(2)(iv) Encryption and Decryption |
| `[store].allow_unmarked_ciphertext` (unmarked-value refusal) | V11 Cryptography | **SC-28(1)** Cryptographic Protection · **SI-7** Software, Firmware, and Information Integrity | §164.312(c)(1) Integrity · §164.312(c)(2) Mechanism to Authenticate ePHI |
| `[auth].ad_session_recheck_seconds` (directory revocation propagation) | V7 Session Management · V6 Authentication | **AC-2(3)** Disable Accounts · **AC-12** Session Termination | §164.312(a)(2)(i) Unique User Identification · §164.308(a)(3)(ii)(C) Termination Procedures |
| `[auth].ad_connect_timeout`, `[auth].ad_receive_timeout`, `[auth].ad_group_search_deadline` (bound on one directory call) | V13 Configuration (13.1.3) | **SC-5** Denial-of-Service Protection | §164.312(d) Person or Entity Authentication |
| `MEFOR_ALLOW_INSECURE_CONFIG_SOURCE` (config-source check downgraded to a warning) | V13 Configuration | **CM-5** Access Restrictions for Change · **SI-7** Software, Firmware, and Information Integrity | §164.312(c)(1) Integrity |
| `[auth].admin_new_ip_step_up` (mid-session new-address step-up) | V8 Authorization (adaptive, 8.2.4) · V6 Authentication | **AC-2(12)** Account Monitoring for Atypical Usage · **IA-11** Re-authentication | §164.312(d) Person or Entity Authentication · §164.308(a)(5)(ii)(C) Log-in Monitoring |
| `[auth].login_rate_limit_*`, `[auth].lockout_minutes`, `[auth].lockout_threshold`, `[auth].lockout_max_minutes` (sign-in limits and account lockout) | V6 Authentication (6.1.1) | **AC-7** Unsuccessful Logon Attempts | §164.312(d) Person or Entity Authentication · §164.308(a)(5)(ii)(C) Log-in Monitoring |
| `[auth].phi_read_rate_limit_*`, `[auth].admin_write_*`, `[auth].mfa_verify_min_elapsed_seconds`, `[auth].oidc_callback_min_elapsed_seconds`, `[auth].oidc_callback_floor_exempt_amr` (PHI-read and admin-write pacing, second-step time floors and the federated floor's exemption) | V2 Validation and Business Logic (anti-automation, 2.4.1 / 2.4.2) | **SC-5** Denial-of-Service Protection | §164.312(a)(1) Access Control |
| `[auth].max_sessions_per_user` (concurrent-session cap) | V7 Session Management (7.1.2) | **AC-10** Concurrent Session Control | §164.312(a)(1) Access Control |
| `[auth].oidc_flow_cache_max` (pending federated sign-in bound) | V2 Validation and Business Logic (anti-automation) | **SC-5** Denial-of-Service Protection | §164.312(d) Person or Entity Authentication |
| `[auth].step_up_max_age_seconds` (step-up re-verification window) | V7 Session Management (7.5.3) | **IA-11** Re-authentication | §164.312(d) Person or Entity Authentication |
| `[auth].totp_skew_steps` (TOTP acceptance window) | V6 Authentication (6.5.5) | **IA-2(8)** Access to Accounts — Replay Resistant | §164.312(d) Person or Entity Authentication |
| `[auth].initial_password_expiry_hours` (life of an administrator-issued temporary password) | V6 Authentication (6.4.1, 6.4.5) | **IA-5(1)** Authenticator Management | §164.308(a)(5)(ii)(D) Password Management |
| `[auth].mfa_recovery_code_count`, `[auth].password_min_length` (recovery codes minted, local password floor) | V6 Authentication | **IA-5(1)** Authenticator Management | §164.308(a)(5)(ii)(D) Password Management |
| `[auth].ad_session_recheck_strikes`, `ad_session_recheck_max_users`, `ad_session_revoke_max`, `ad_session_revoke_max_fraction` (directory revocation pace and its brake) | V7 Session Management · V6 Authentication | **AC-2(3)** Disable Accounts · **AC-12** Session Termination | §164.308(a)(3)(ii)(C) Termination Procedures |
| `[auth].ad_reconcile_outage_passes` (the page on a directory outage, while revocation stops) | V7 Session Management · V16 Security Logging and Error Handling | **AC-2(3)** Disable Accounts · **SI-4(5)** System-Generated Alerts | §164.308(a)(3)(ii)(C) Termination Procedures · §164.312(b) Audit Controls |
| `[auth].oidc_clock_skew_seconds`, `oidc_jwks_ttl_seconds`, `oidc_jwks_min_refetch_seconds`, `oidc_flow_ttl_seconds`, `oidc_max_age_seconds` (federated token acceptance) | V6 Authentication (6.8) | **IA-2** Identification and Authentication · **IA-8** Identification and Authentication (Non-Organizational Users) | §164.312(d) Person or Entity Authentication |
| `[cert_monitor].warn_days`, `[secret_rotation].warn_days`, both `check_interval_seconds`, `[[alerts.rules]]` (credential reminders off, later, or sent to no transport) | V6 Authentication (6.4.5) | **IA-5(1)** Authenticator Management · **SI-4(5)** System-Generated Alerts | §164.308(a)(5)(ii)(D) Password Management |
| `[api].trusted_proxies` (forwarded header trusted from a multi-address range, up to every peer) | V13 Configuration · V16 Security Logging and Error Handling | **AU-3** Content of Audit Records · **SC-7** Boundary Protection | §164.312(b) Audit Controls |
| `[api].plaintext_upstream_hop_acknowledged` (plaintext proxy-to-engine hop, site-secured) | V12 Secure Communication (12.3.3) | **SC-8** Transmission Confidentiality and Integrity · **SC-7** Boundary Protection | §164.312(e)(1) Transmission Security |
| `[api].expose_docs` (API schema and interactive docs served with no sign-in) | V13 Configuration | **CM-7** Least Functionality | §164.312(a)(1) Access Control |
| `[api].tls_min_version = "1.2"` (API listener accepts TLS 1.2 beside 1.3) | V12 Secure Communication (12.1.1) | **SC-8(1)** Cryptographic Protection · **SC-13** Cryptographic Protection | §164.312(e)(1) Transmission Security |
| `cleartext_accepted` (per-connection declared cleartext hop) | V12 Secure Communication | **SC-8** Transmission Confidentiality and Integrity · **SC-8(1)** Cryptographic Protection | §164.312(e)(1) Transmission Security · §164.312(e)(2)(ii) Encryption |
| `tls_allow_expired` (per-connection expiry-only relaxation) | V12 Secure Communication | **SC-8(1)** Cryptographic Protection · **SC-12** Cryptographic Key Establishment and Management | §164.312(e)(1) Transmission Security · §164.312(e)(2)(ii) Encryption |
| `url_query_credential` (per-connection credential in an endpoint URL's query) | V14 Data Protection (14.2.1) | **SC-8** Transmission Confidentiality and Integrity · **IA-5(7)** No Embedded Unencrypted Static Authenticators | §164.312(d) Person or Entity Authentication · §164.312(e)(1) Transmission Security |
| `tls_check_hostname` (per-connection host-name match off) | V12 Secure Communication (12.3.2) | **SC-8(1)** Cryptographic Protection · **IA-3** Device Identification and Authentication | §164.312(e)(1) Transmission Security · §164.312(d) Person or Entity Authentication |
| `tls_hop_attested` (per-connection hop attested secure) | V12 Secure Communication | **SC-8** Transmission Confidentiality and Integrity · **SC-8(1)** Cryptographic Protection | §164.312(e)(1) Transmission Security · §164.312(e)(2)(ii) Encryption |
| generic-ODBC `DATABASE` TLS unenforced (per-connection, driver-owned) | V12 Secure Communication | **SC-8** Transmission Confidentiality and Integrity · **SC-8(1)** Cryptographic Protection | §164.312(e)(1) Transmission Security · §164.312(e)(2)(ii) Encryption |
| `store_principal_over_granted` / `store_principal_privileges_unobserved` (observed store-principal privilege) | V13 Configuration (backend component accounts, 13.2.2) | **AC-6(5)** Privileged Accounts · **AC-6(9)** Log Use of Privileged Functions · **CM-7(5)** Authorized Software / least functionality | §164.312(a)(1) Access Control · §164.308(a)(4) Information Access Management |
| `audit_chain_unkeyed` (observed keyless audit chain on a keyed store) | V16 Security Logging and Error Handling | **AU-9** Protection of Audit Information · **AU-9(3)** Cryptographic Protection | §164.312(b) Audit Controls · §164.312(c)(1) Integrity |
| `remote_debug_enabled` / `remote_debug_unguarded` (observed remote-debugging interface of the engine process) | V13 Configuration | **CM-7** Least Functionality | §164.312(a)(1) Access Control |
| `interpreter_not_isolated` / `startup_code_unexpected` / `startup_directory_writable` / `startup_directory_unchecked` (observed launch flags and start-up code of the engine's interpreter) | V13 Configuration | **CM-7** Least Functionality · **SI-7** Software, Firmware, and Information Integrity · **CM-5** Access Restrictions for Change | §164.312(c)(1) Integrity · §164.312(a)(1) Access Control |
| `store_key_in_service_environment` / `service_environment_unobservable` / `secret_in_service_environment` / `secret_from_outside_service_lists` (observed engine secrets in the Windows service's environment) | V13 Configuration (13.3.1) | **SC-12** Cryptographic Key Establishment and Management · **SC-28** Protection of Information at Rest · **AC-3** Access Enforcement | §164.312(a)(1) Access Control · §164.312(a)(2)(iv) Encryption and Decryption |

> **There is no longer a synthetic-vs-PHI split to crosswalk.** It was risk-based tailoring keyed on
> `handles_real_patient_data` — an instance carrying no ePHI being out of scope for the ePHI-specific
> safeguards, which 800-53r5 supports via RA-2 and AC-6. The tailoring was sound in principle; what did
> not hold was the control that made it visible. [ADR 0186](adr/0186-retire-the-synthetic-data-declaration-every-instance-carries-patient-data.md) removed the declaration, so every instance
> is categorized as carrying ePHI and each safeguard is relaxed individually or not at all.

### Sources

- [OWASP Application Security Verification Standard v5.0.0](https://github.com/OWASP/ASVS/tree/v5.0.0) — chapter structure.
- [NIST SP 800-53 Rev. 5, Security and Privacy Controls](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final) — control catalog (SC-7, SC-8, SC-28, SC-13, IA-2, AC-12, AC-4, AU-2, AU-3, SI-12, RA-2, AC-6, AC-7, AC-10, SC-5).
- [NIST SP 800-63B-4, Digital Identity Guidelines: Authentication and Authenticator Management](https://pages.nist.gov/800-63-4/sp800-63b.html) — section 3.2.2 (section 5.2.2 in the superseded rev. 3), the ceiling of 100 consecutive failed attempts that `[auth].lockout_threshold` is checked against.
- [NIST SP 800-66 Rev. 2, Implementing the HIPAA Security Rule](https://csrc.nist.gov/pubs/sp/800/66/r2/final) — Appendix D HIPAA → 800-53r5 crosswalk.
- [45 CFR §164.312 — Technical safeguards](https://www.hhs.gov/hipaa/for-professionals/security/index.html) (HHS).
- [CISA — Secure by Design](https://www.cisa.gov/securebydesign) — secure defaults + the loosening-guide model.
