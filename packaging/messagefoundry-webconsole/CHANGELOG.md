<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Changelog — messagefoundry-webconsole

All notable changes to the **web console** distribution (`messagefoundry-webconsole`) are documented
here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). From 0.5.3 the
version is the engine's, which follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html),
so a console number can move by a patch step across a breaking console change, as 0.5.0 to 0.5.3
did. Pin the console exactly rather than with a compatible-release range such as `~=0.5.0`.

This package has its own changelog and `webconsole-v*` tag
([`docs/WEBCONSOLE-PACKAGE.md`](../../docs/WEBCONSOLE-PACKAGE.md) states the version rule), and
pins itself to the engine's `api._ui_seam.ENGINE_UI_SEAM` via `SUPPORTED_ENGINE_SEAMS`; each entry
records the supported engine seam. Entries from before BACKLOG #1220 quote the integer that shipped
at the time. A release since then quotes the digest it shipped with. The Unreleased entry points at
the constant instead, because nobody picks that value and it can move until the release is cut. See
[`docs/WEBCONSOLE-PACKAGE.md`](../../docs/WEBCONSOLE-PACKAGE.md) for the seam handshake and the
engine compatibility range.

## [Unreleased]

**Supported engine UI seam: the single value in `SUPPORTED_ENGINE_SEAMS` -- read it from
[`messagefoundry_webconsole/__init__.py`](../../messagefoundry_webconsole/__init__.py), not from
this line.**

### Added

- **An operation cut off before it answered is a page, not raw JSON.** The console installs
  `app.state.ui_interrupted_render`, an "Operation interrupted" page that shows the engine's own explanation, and the engine's
  `OperationInterrupted` handler renders it for a `/ui` path, at least after the shutdown drain
  cancels an outliving operation while its request still waits. A seam change: the hook moves the
  engine UI seam. (`BACKLOG #5903`)
- **The TOTP enroll and confirm pages say when an enrolment code is owed.** Where a page offers
  the Continue to the confirm re-auth, a directory account that owes an ADR 0207 enrolment code now
  reads the notice there, before the re-auth, rather than first meeting the field on the confirm
  form. The enroll page's code form states the notice beside the field too. A failed read of
  whether a code is owed, or of whether a confirm proof is held, no longer loses the enroll page
  that shows the staged secret, where it answered 500. A failed code read shows no notice and no
  field; a failed proof read answers as the confirm page does with no proof held, the Continue, or
  the code form under the `require_action_step_up` opt-out. (`BACKLOG #5931`)

### Security

- **A step-up refusal on a route with no mapped continuation continues to the path it was routed
  on.** A step-up route with no mapped continuation built its `next` from `request.url.path`, which
  keeps a decoded `%`. An id sent as
  `A%252FB` therefore came back from the re-auth as `A%2FB`, which the server decoded again: the
  continuation named the replay of connection `A`'s destination `B`, not the action refused. The
  continuation is now the routed path, encoded once, so it decodes to that path and no other.
  Only a request path built by hand reaches the defect: no id the console generates holds a `%`.
  A path holding `..`, or a `.` segment, which the browser would remove before following the
  redirect, or one past the re-auth page's 512-character cap on `next`, continues to the account
  page instead. A route that maps its own continuation is unchanged, so this fix does not reach
  it: at least the mappings in `routes/admin.py` and `routes/uploaded_logs.py` that strip a suffix
  from `request.url.path`, and the edit-resend continuation in `routes/core.py`, still build from
  that path, and the role-edit mapping in `routes/admin.py` inserts the decoded role id unencoded.
  A seam change. (`BACKLOG #3771`)
- **Disagreeing lines of `Sec-Fetch-Mode`, `Sec-Fetch-Dest` and `Sec-Fetch-User` are refused, and
  so are disagreeing `Origin` lines where the form-POST origin check reads `Origin`.** The
  fetch-metadata middleware kept the last line of each `Sec-Fetch-*` header, while the Kerberos
  and OIDC sign-in routes read the first `Sec-Fetch-Mode` line, so two checks could rule on
  different values of one request: `GET /ui/sso`, cross-site, with `Sec-Fetch-Mode: cors` then
  `navigate`, passed the middleware and was refused by the route. Both checks must pass, so no
  request got through that either refused. Lines of one `Sec-Fetch-*` header that carry different
  values are now refused with a 403. The middleware refuses such a request at once where it
  refused it before, judging the last line of each header, and always for `Sec-Fetch-Site`, as
  before. The form-POST origin check reads
  `Sec-Fetch-Site` through one helper that refuses the same way, and its `Origin` lines by the
  same rule; the sign-in routes read the four `Sec-Fetch-*` headers through another. Repeated
  lines with one value are that value. A request with disagreeing `Sec-Fetch-Mode`,
  `Sec-Fetch-Dest` or `Sec-Fetch-User` lines that the middleware passed before still goes on. A
  sign-in route answers it as it did then where it answers before reading the headers, and
  otherwise writes one audited `auth.login_failed` row behind its limiter, `non_navigation_fetch`
  where it wrote that before and the new slug `conflicting_header_lines` where it went on before,
  and refuses it with the same 403. Any other route gets it flagged and refuses it with the same
  403 at the form-POST origin check, or after the audit row it wrote before, as for disagreeing
  `Origin` lines below and at each `auth.mfa_denied` row of the second-factor gate; the
  middleware answers with that 403 any response other than a 403, and any fault, from such a
  route. Disagreeing `Origin`
  lines whose first line the origin check accepts are refused the same way on
  `POST /ui/oidc/start`; on at least `POST /ui/login`, `POST /ui/mfa`, `POST /ui/reauth`,
  `POST /ui/reauth/webauthn`, a pending session's write its route's own pending check refuses and
  a write refused from a new address, the leg runs as before, so a row such as
  `auth.login_failed`, `auth.mfa_failed`, `auth.reauth`, `auth.webauthn_failed`, `auth.mfa_denied`
  or `auth.new_address_reverify_required` is still written, and the 403 then replaces its answer;
  a refusal the leg raises itself, such as a 429, goes out as it is. `POST /ui/reauth/oidc` runs
  as before up to its confinement exits and is refused before it claims a continuation or stages
  a flow.
  A repeated session cookie on `POST /ui/login` is still the 400 before the password check. Where
  that leg handed the browser a session, the sign-in's new one or the second-factor check's or
  step-up's re-keyed one, it is signed out first, so a refused check or re-authentication that
  re-keyed the session ends it, deleting its cookie with `Clear-Site-Data`; one that re-keyed
  nothing leaves it as it was. A refused sign-in keeps the session the browser already held;
  minting and ending its own still has the effects of a sign-in that succeeded, at least the
  session cap and the sign-in notices, as before #3782. The `/ws/stats` handshake keeps its own
  rule, which refuses any repeated `Origin`. A seam change. (`BACKLOG #3782`)

### Changed

- **A refused account read on a user page answers a console page, not raw JSON.** Where the page
  itself is answered, a 423 or a 503 from the checked account read is a page with that status, a
  503 keeping its `Retry-After`: at least the detail page, the federated identity screen, its
  unlink confirmation, and the channel-scope save. The delete confirmation answers a 503 that way,
  and for a 423 record still shows the confirmation itself, with 200. On a re-render for a
  refused user action, the action's own message and status are the answer, on every user action
  rather than only the delete, and a store refusal from that read, or from the detail page's
  role list, no longer turns it into a 500. A
  404 answers as before. The user forms now answer a refusal of 423 or 5xx with that status where
  they answered 400. The console reads the refusal-versus-defect rule through
  `api.security.is_account_read_refusal`, which replaces `account_read_errors`. A seam change.
  (`BACKLOG #5559`)

### Security

- **A channel-scoped caller's bad flag name is the audited 403 too.** `POST
  /ui/connections/{name}/flag` took its name as an annotated path parameter, so a name that failed
  the connection-name rule answered 422 before the scope refusal and wrote no `auth.channel_denied`
  row. The route now calls the engine's one flag refusal, `CoreHandlers.refuse_connection_flag`, on
  the raw name and direction before it validates either, in place of the copy it carried. Such a
  caller gets the 403 and a row naming no channel, marked `"malformed_name": true`. An all-channels
  caller still gets the 422 for a bad name and the 404 for a bad direction. The console no longer
  imports `CONNECTION_DENIED_DETAIL`. The new seam field moves the seam digest, so the handshake
  refuses an engine without it. (BACKLOG #6638)

## [0.5.3] — 2026-11-27 — Early Access

**Requires engine 0.5.3. Supported engine UI seam: `2fdef0ec34ace13d`**, the value engine 0.5.3
ships as `messagefoundry.api._ui_seam.ENGINE_UI_SEAM`. With the console on, any other engine refuses
to start. Console 0.5.0 does not work with engine 0.5.3, and this console does not work with engine
0.5.2 or older, so upgrade the two together. The entries marked as seam changes below say why the
digest moved.

This release is numbered 0.5.3, the engine's version, under the rule that every MessageFoundry
distribution carries the engine's version
([`docs/WEBCONSOLE-PACKAGE.md`](../../docs/WEBCONSOLE-PACKAGE.md)). Text in the source tree named
it 0.6.0 before it was published; no console 0.6.0 was ever published.

### Added

- **Directory-account enrolment codes (ADR 0207, BACKLOG #2609).** A directory account's user page
  offers "Issue enrolment code" and "Revoke enrolment code", each behind its own single-use step-up,
  and the issue shows the code once with the handover rule. An MFA reset of an enabled directory
  account shows the code it issued. The TOTP confirm form and the passkey page carry an enrolment
  code field when the session owes one, the passkey page script sends it in its body, and the
  account page tells a directory user with no factor to ask an Administrator through the site's
  identity check, not by mail or chat.
- **The nav heart and the status page show a FHIR lookup isolated at start.** The engine names
  such a lookup in `/status` as `fhir_lookups_failed`. The heart then raises a warn. Its tooltip
  names the lookup unless another issue takes it first, such as a down-level issue or a failed
  inbound. `/ui/status` shows a "FHIR lookup start failures" row in the same words. Neither shows
  for a channel-scoped operator, who gets an empty list. (vault `BACKLOG #3008`)
- **The sign-in page offers a combined passkey sign-in.** A "Sign in with password and passkey"
  button runs a usernameless passkey ceremony (`POST /ui/login/passkey`, which charges the sign-in
  window first and sets the challenge's handle as an HttpOnly cookie) and submits the assertion with
  the username and password. A local account with a discoverable passkey uses it to get past a
  sign-in lock that someone else's wrong passwords set. Needs the engine seam that carries
  `AuthService.begin_passkey_sign_in`. (BACKLOG #3373, ADR 0197 Amendment A wave 2)

### Changed

- **The package requires `messagefoundry>=0.5.3`.** Console 0.5.0 required `messagefoundry>=0.5.2`.
  The floor still has no ceiling (`RELEASE.md` step 2), so beside an older engine pip upgrades the
  engine, and an unpinned upgrade takes the newest release, whose seam may differ. Pin both:
  `messagefoundry==0.5.3` with `messagefoundry-webconsole==0.5.3`.
- **The event log's kind filter reads the engine's one connection-event vocabulary.** The console
  no longer keeps its own list; it imports `CONNECTION_EVENT_KIND_ORDER` from the engine module
  `messagefoundry.connection_events`, and the choices and their order are unchanged. Needs an engine
  that ships that module, engine 0.5.3 or later, so this release's `messagefoundry>=0.5.3` floor
  requires it. The seam digest does not cover a module constant, so the handshake will not catch an
  engine without it. (BACKLOG #1624)
- **The flag toggle is on every row but a draining one, and the store holds the flag.** A code-first connection takes
  the flag like any other, and a cluster node no longer refuses it. The refused-toggle page's hint
  now covers a name the running graph does not have and an engine that is stopping. Needs the
  engine seam without `ConnectionRow.toml_managed`. (`BACKLOG #2623`)
- **A failed flag read reads as unknown, not as unflagged.** Until the read recovers, a row offers
  no toggle, Flagged only hides no row, select-all under it takes no such row, and a notice above
  the table says why. (`BACKLOG #2623`)
- **The page for a toggle the store did not confirm no longer says the flag did not change.** The
  change may have landed or may still land, so it sends the operator to read the flag first, and it
  no longer says to try again. Its heading is now "Flag change not confirmed". A flag write the store
  leaves unanswered past the engine's 10-second bound reaches this page too. (`BACKLOG #2623`)
- **Corrected: the two connection filters are not purely presentational.** Select-all skips a row
  either one hides, so both shape a bulk action's target set. For Flagged only, which reads the
  store, the owner accepted that on 2026-11-01 (ADR 0007). (`BACKLOG #2623`)
- **Select-all's box reads the rows a click can take.** Under a filter it stays ticked once every
  such row is taken, so the next click clears the selection, hidden rows included, rather than
  selecting again. A selection that also holds a row select-all could not take shows the
  part-selected mark, so a ticked box and an unticked one can look alike. A selection when no row
  can be taken shows that mark, and a click clears it. Typing a filter or flipping Flagged only
  judges the box again at once. (`BACKLOG #2623`)
- **A refused start, stop or restart on the dashboard redirects back with a notice.** A 409 or a
  503 from the per-name control routes used to show as raw JSON. (BACKLOG #3746)
- **A released config reload shows each thing it left undone in its own banner.** The approvals
  page now matches the configuration page there. It drops the raw `restart_required` row when a
  banner says the names or the list is empty, and any other value stays in the facts. Its facts
  gain `routers`, `handlers`, `running` and `dry_run`. The restart banner on both pages says the
  list is not complete, and points at the section "Outbound TLS trust anchor" of docs/SECURITY.md
  in the MessageFoundry repository, at the paragraph "What a reload's restart_required list
  covers". (vault BACKLOG #3746)

### Fixed

- **A refused code on a verified session no longer lands as a success does, except at least for a
  code within the length bound on an `oidc` session with TOTP enrolled (vault BACKLOG #2964 item
  21).**
  `POST /ui/mfa` on a session that had already met its second factor sent a refused code to `/ui`,
  the same landing a success gets, so the refusal showed nothing. It now lands on
  `/ui?m=mfa_code_refused`, whose banner says the session needed no code and the code was not
  accepted. An `oidc` session that met its factor, on an account with TOTP enrolled, does not get
  the notice for a code within the form's length bound: that code is refused unread
  (`idp_step_up_required`, ADR 0142 Amendment F) and still lands on a bare `/ui`.
- **A passkey whose stored id cannot be read gets its own notice.** The engine's passkey begin leg
  now raises `StoredPasskeysUnreadable` for an account whose passkeys under this origin all have a
  stored credential id that does not decode; before, the decode error escaped as a 500. Every
  page that stages a passkey ceremony through `_reauth_webauthn_state` in `routes/core.py`
  catches it and shows the new `WEBAUTHN_UNREADABLE_NOTICE`, exported from the package, in place
  of the origin-migration notice its `None` would have shown. The notice sends a holder with
  another factor to sign in with it and remove the unreadable passkey. One with no other factor
  is sent first to "Sign in with password and passkey", which names no credential and so may
  still accept a discoverable passkey whose stored id cannot be read, and to an administrator
  for an MFA reset only if that fails too. The supported engine seam moved with it:
  `StoredPasskeysUnreadable` is part of it, and `SUPPORTED_ENGINE_SEAMS` names the new digest.
  (`BACKLOG #6886`)
- **An uploaded-log resend refused for the operator's own username names that cause.** The engine
  refuses a resend whose acting username is blank or has spaces around it with a 403 carrying
  `X-Refusal-Code: username_unusable`. The console now shows its own notice for it, not the
  channel-denial text, which would send the operator after a scope that is not the problem. No seam
  changes. (BACKLOG #6589)
- **The High Availability pages degrade when the store does not answer.** The page, its live
  fragment and both step-down confirm pages read the cluster membership and lease rows with no error
  handling, so a store timeout or outage answered with an error body in place of the page. The page
  and its fragment now show this node's in-memory status and the reason, with no node list and no
  step-down control, and the confirm pages show the reason with no form. The page and the confirm
  pages answer 503, and the live fragment answers 200 so the poller replaces the last view. The role shown is the node's
  in-memory one and is marked unconfirmed. These pages log the failure once per run of failed reads.
  (BACKLOG #5932)

- **Federated sign-in and the IdP step-up reach the identity provider.** `POST /ui/oidc/start` and
  `POST /ui/reauth/oidc` answered with a 303 to the IdP, which Chromium blocks under the console's
  `form-action 'self'` because it checks that directive again on the redirect after a form POST.
  Both now answer 200 with a page that navigates to the same target by meta refresh, with a
  Continue link as the fallback, and so does `GET /ui/oidc/start` when it skips its interstitial.
  The CSP is unchanged. The "leaving this site" page and that hop now carry Sign-out and the
  session watchdog only when the request carries a live session: before, the watchdog on the
  interstitial sent a browser with no session to the login page before Continue could be clicked.
  The interstitial sends `Clear-Site-Data: "cache"` to a browser whose session cookie no longer
  authenticates; the hop does not. Both pages decide through `AuthService.session_shows_signed_in`,
  which ends a refused session as the watchdog's probe would, except one whose temporary
  credential has lapsed, which it leaves for the sign-in callback to end and record. Needs the
  engine seam that carries `AuthService.session_shows_signed_in`.
- **Edit and resubmit keeps the original's line endings.** A browser submits a textarea's line
  breaks as CRLF, so a direct send of a CR-terminated HL7 body, or a resend of an LF-only payload,
  changed its terminators. The editor now carries the original's style in a hidden `eol` field
  (`cr`, `lf` or `crlf`; the style most breaks use, CR first on a tie, and CR for a one-line HL7
  body), and the route rewrites the submitted breaks to it before resubmitting. An `eol` outside
  that set, an empty one included, is refused with the generic "invalid input". A body that starts
  with a line break keeps it. The seam digest moved because the route's form parser changed, and
  it now hashes the helper that rewrites the breaks. (BACKLOG #5930)
- **A resubmit with no `eol` field gives an HL7 body CR terminators.** A form the editor did not
  render, such as a stale page or a hand-built POST, used to resubmit the browser's line breaks. A
  submitted body that starts with MSH, or with a `BHS` or `FHS` batch header in its separator
  shape, now goes out with CR, whatever the original used, since the parser has no original to
  read; any other body goes out as sent. The seam digest moved again, because the form parser and
  its new helper changed. (BACKLOG #5930)

- **TOTP enrolment no longer drops the first code.** Under the default
  `[auth].require_action_step_up`, the enroll page showed a code form whose submit the confirm
  gate refused for want of its own single-use proof, sending the operator to re-auth and losing the
  code. While no confirm proof is held, the enroll page now shows the secret with a code-less
  Continue button that takes the operator through that re-auth to the code form first. Enroll and
  confirm still each take their own proof (ADR 0077), and a refused code still needs a fresh one:
  the re-rendered page offers the same Continue instead of a form that would drop the next code.
  The confirm page, opened while no confirm proof is held (for example after Back from a refused
  code, or after an engine restart), offers the same Continue instead of a code form. A Continue
  can be posted while the confirm proof is already held, from another tab or after Back. It now
  goes to the re-auth and leaves that proof unspent. No code is checked and no failed attempt is
  recorded. The verify gate makes that check itself, just before it spends the proof, and the
  gate's closure changed with it, so the engine seam moves. (BACKLOG #5931)
- **The flag toggle's "Flag change not confirmed" page keys on the refusal's type.** The console
  gave that page for any 503 the engine's flag handler raised, relying on a comment that the
  handler had no other. The handler raises no other today, so nothing an operator sees changes; a
  503 a later handler change adds is no longer named as the store's refusal. The console now catches
  the engine's `ConfigWriteNotRecorded` and re-raises any other 503. Needs the engine seam that
  carries `api.security.ConfigWriteNotRecorded`. (`BACKLOG #3811`)
- **An uploaded-log browse, resend or delete that meets a key-service outage says so.** The engine
  now answers a Vault Transit outage on an uploaded file 503 with `Retry-After`. The console mapped
  every 503 on those routes to "Uploaded logs are not available on this engine", which tells an
  administrator to set an uploads directory that is already set. A 503 that carries `Retry-After`
  now lands on the list page with its own notice, `key_service_busy`, which says nothing was opened,
  injected or removed and to try again. The no-store 503, which carries no `Retry-After`, keeps its
  notice. An engine without that change never sends it, so nothing changes there.
  (`BACKLOG #3734`)
- **The Approvals page offers no Approve on a held reload that names no config digest.** The
  engine marks it `release_blocked: "params_no_fingerprint"`, and the page offers Reject, or
  Withdraw on the requester's own row, with a note saying why. A held reload's digest parameter
  that is null or not of the form the engine writes is shown as that refusal, never raw.
  Needs the engine seam that carries that value; the same seam drops `PendingApprovalInfo.gated`,
  which the page never read. (vault `BACKLOG #3192`, `#3193`)
- **The Interrupted releases table heads its time column "Cut off or claimed".** It read "Cut off",
  but a release a restart or an operator interrupt moved keeps its claim time there, not the time
  it stopped. Its note no longer says every such release was cut off while it ran: it says the
  engine cannot tell what the operation did. No seam changes. (`BACKLOG #1562`)

### Security

- **A pending session with no second factor is sent to enrol before it can end sessions.** Under
  `[security].require_mfa`, the two session-terminate POSTs refuse such a session and redirect it
  to `/ui/account?m=enroll_first`, where it was sent to `/ui/reauth`; the enrolment that binds its
  first factor satisfies the session. The supported engine seam moved with it. (`BACKLOG #1149`)
- **A step-up request refused for a new client address spends no budget.** The step-up gates
  (`require_ui_step_up` and its action, re-auth-only and own-sessions variants) asked the
  new-address question after their `require_ui` base had already charged the admin-write budget,
  so a cookie replayed from another address and refused could still throttle the real operator's
  writes. The base now asks it, before either charge. The preset save's refusal now continues to
  the search form, where it used to continue to its own POST path, which `/ui/reauth` refuses. The
  layered search's refusal now keeps its `?presets=` query, without which the run answers 400.
  The supported engine seam moved with it. (`BACKLOG #5646`)
- **The user pages read an account through the engine's seal-checked read.** The detail page, the
  federated identity screen and its unlink confirmation, the channel-scope save and the
  notification-address form read the account through `AdminHandlers.checked_user` rather than the
  store row, so a record that fails its integrity seal answers 423, or offers no suggestion on the
  notification-address form, with nothing of the row shown, and the failure goes to the engine's
  rate-limited seal-failure report. The users list names
  such an account by its id and, for a `users:manage` holder only, offers its delete through a new
  confirmation page, `GET /ui/users/{user_id}/delete-confirm`, which sends an intact account to
  its own page. The page says the record could not be verified against its seal, since the 423
  does not say whether the seal failed or could not be verified. A page shown after a password
  reset, a factor reset or an enrolment code was issued names the account by its id on the
  refusals `_shown_name` in `routes/admin.py` names, and on a defect, which is logged at ERROR
  without its message; its docstring states that rule and what each case logs. The supported
  engine seam
  moved with it: `admin.checked_user` is part of it. (`BACKLOG #5559`)
- **The cookie WebSocket gate refuses a blank or repeated `Origin`.** `authorize_ui_ws` read
  only the first `Origin` header. It now reads every copy and refuses a blank `Origin`, or more
  than one, as the engine's header path does; an absent header still leaves the handshake to the
  header path. The supported engine seam moved with it. (`BACKLOG #5789`)
- **The sign-in, MFA, step-up and enrolment-confirm forms check their credentials through the JSON
  routes' own models.** `POST /ui/login`, `POST /ui/mfa`, `POST /ui/reauth` and
  `POST /ui/account/mfa/verify` check at least their hand-parsed username, password and codes
  through `LoginRequest`, `MfaVerifyRequest`, `ReauthRequest` and `MfaConfirmRequest`. Not every
  form field is checked, and not every field is checked against the whole model: `_form_fits`
  names which. The sign-in authenticator code is now refused past `LoginRequest`'s length bound,
  measured with surrounding space stripped, rather than cut to 16 characters, and that stripped
  code is what the engine receives; it is bounded by length only, so a blank or space-only code is
  still the two-step flow and a non-digit one within the bound is still passed to the engine, as
  before. A code past the bound refuses the whole sign-in, a passkey sign-in or one on an account
  with no factor included, as the JSON route refuses a `LoginRequest` carrying it; that is
  intended. The codes at `POST /ui/mfa`, `POST /ui/reauth` and the TOTP confirm are measured the
  same way, with surrounding space stripped and by length only, and the stripped code is what the
  engine receives, so a correct code padded with space still counts. The enrolment code at the
  TOTP confirm and at `POST /ui/account/webauthn/verify` is passed on uncut rather than cut, and the engine refuses
  one past `MfaConfirmRequest`'s bound where it reads the code, as a refused enrolment code, so
  every refusal the service gave before that read still comes first. Needs the engine seam digest
  that lists those four models. (vault BACKLOG #5397, #5398, #5399)
- **The cookie WebSocket gate records its answer for the engine's accept gate.** `authorize_ui_ws`
  records on the handshake whether it admitted the caller, which the engine's accept gate reads,
  the latest recorded answer standing. A handshake with no Origin is not this gate's to judge, so it
  records nothing there. Needs the engine seam that carries `api.security.record_ws_gate`. See
  [`docs/SECURITY.md`](../../docs/SECURITY.md). (vault BACKLOG #2955)
- **One issued continuation mints one grant, even when two re-auths race it.** `POST /ui/reauth`
  and the federated start `POST /ui/reauth/oidc` now take the issue before the password check or
  the flow is staged, so a second tab re-authenticating toward the same confirm page meanwhile
  mints nothing. A wrong password, or a refused IdP prompt, gives the issue back, so the retry still
  continues. Auto-retry actions and action-bound confirm pages each have their own cap of eight
  issues per session, so a run of confirm pages no longer evicts an action the operator is
  confirming. (vault BACKLOG #3241, added items 7 to 9)
- **A bookmarked confirm page costs one re-auth, not two.** A link to an action-bound confirm page
  opened from outside the browser is not issued, so `GET /ui/reauth` toward it now shows a link to
  the page instead of a password form whose re-auth would mint nothing. Following the link issues
  the page, and the one re-auth then mints its grant. The bulk purge confirm page also keeps its
  destination and scope selection across the re-auth, up to the 512-character cap on `next`.
  (vault BACKLOG #3241, added item 2 and step 1)
- **A console channel denial that names no channel says which operation it refused.** The bulk
  start, stop and restart, the bulk purge and its confirm page write the `auth.channel_denied`
  rows that name no channel with `"operation"` in their detail (`connection_control` or
  `connection_purge`). A row the engine writes for a well-formed name it refuses names that
  channel and carries no operation. A channel-scoped actor's bulk selection whose name fails the
  connection-name rule writes a row with no channel, marked `"malformed_name": true`, so it is
  told apart from the confirm page's refusal; an all-channels actor's writes none. A failed write still lets the batch go on. Needs an engine whose `audit_channel_denied` takes
  `operation`, engine 0.5.3 or later. As for BACKLOG #3378 below, this release's
  `messagefoundry>=0.5.3` floor requires it: the seam digest does not cover that callback's
  signature. (vault BACKLOG #3748 item 7)
- **A channel-scoped caller's bad flag direction gets the audited 403.** `POST
  /ui/connections/{name}/flag` answered 404 for a direction other than `inbound` or `outbound`
  before the engine handler's scope check, so on a first deployment such a caller's probe there
  would have left no `auth.channel_denied` row. It now writes that row, marked
  `"flag_direction_not_inbound": true`, and answers the 403 the handler gives a non-inbound target.
  An all-channels caller still gets the 404. Needs an engine whose `messagefoundry.api.message_scope`
  has `CONNECTION_DENIED_DETAIL` and whose `audit_channel_denied` takes
  `flag_direction_not_inbound`, engine 0.5.3 or later. As for BACKLOG #1624 above, this release's
  `messagefoundry>=0.5.3` floor requires them: the seam digest covers neither a module constant nor
  that callback's signature, so the handshake does not catch this skew by itself. It does refuse
  every engine published before this release, whose seam digest differs for other reasons
  (corrected under BACKLOG #6638; this read "will not catch an older engine"). (BACKLOG #3378)
- **On a GET, the same-origin check reads `Origin` when `Sec-Fetch-Site` is empty or unknown.**
  Such a value now counts as absent there, so a foreign `Origin` beside it is refused. Before, any
  present value settled a GET and `Origin` was never read. A value an intermediary folded from two
  lines into one is an unknown value. Only a GET that runs `assert_same_origin` is affected, and
  most `/ui` GETs do not. At least two do: the skipped-interstitial `GET /ui/oidc/start`, which now
  answers such a request `403` instead of going on to the identity provider, and the unlock-page
  continuation, which now records none for it. A GET with neither header still passes, so the
  sign-in GETs owner rulings R4 and R4b protect still pass it. A browser that sends Fetch Metadata
  sends one of the four named values, so its requests do not change. The rule is the table in the
  `assert_same_origin` docstring. Seam only: that function is hashed into the seam, so the
  supported digest moved. (B291-R1 of the vault file `OWNER-RULINGS-2026-10-17-BATCH291.md`, vault
  BACKLOG #3316)
- **An IPv4 entry that is not one host's address covers nothing.** Engine settings refuse such an
  entry at load: at least all of `0.0.0.0/8`, a multicast address and the reserved class E range.
  The console matched one that reached it another way, so a URL to that address skipped the
  interstitial. It now shows the interstitial, as it does for a dot-led entry. A host a browser
  reads as an address now matches only a canonical IPv4 entry that is one host's, exactly, so a
  partial entry such as `0.0` covers no address, and neither does an octal, hexadecimal or integer
  spelling or an IPv6 literal. (BACKLOG #3765)
- **A non-ASCII entry that reaches the console other than through engine settings covers no host.**
  The console lower-cased an entry with `str.lower()`, which turns the Kelvin sign into an ASCII
  `k`, and removed non-ASCII white space, so such an entry covered an ASCII host. Hosts are compared
  in ASCII, so it now shows the interstitial. An ASCII entry still loses its capitals and any
  spaces, tabs or line breaks around it, and settings still strip a pasted entry at load.
  (BACKLOG #3765)
- **The Approvals page lists a request that failed its integrity check, flagged, and offers its
  Reject.** The engine marks such a row `release_blocked = "seal_failed"` and sends no parameters
  for it; the page shows "withheld" where the parameters go, a FLAGGED note saying the request was
  changed outside the engine or sealed under a key the engine does not hold, and Reject with no
  Approve. Needs the engine seam that
  carries the `seal_failed` value. (BACKLOG #3638, #3639)

- **The passkey registration finish no longer spends the ceremony budget on a session the factor
  rule refuses, and its 429 sends `Retry-After: 30`.** `POST /ui/account/webauthn/verify` asks
  `AuthService.factor_binding_is_blocked` before it draws the per-actor ceremony budget, and skips
  the draw for a refused session, logging a WARNING for each such request instead. It passes that
  reading on as `finish_webauthn_registration(factor_refused=True)`, and the finish refuses on it,
  so the account losing its factor between the two reads cannot let a request nothing charged
  finish. This route
  no longer spends the real user's budget for such a session; at least `POST /ui/mfa`,
  `POST /ui/reauth` and `POST /ui/reauth/webauthn`, which a pending session also reaches, still
  draw it, and the admin-write floor this route's gate charges first is unchanged. Its 429 now
  sends the constant `POST /ui/mfa`, `/ui/reauth` and `/ui/reauth/webauthn` send. Seam change:
  `AuthService.finish_webauthn_registration` gains the `factor_refused` keyword. (BACKLOG #3690)
- **A step-up return's `non_navigation_fetch` row draws the engine's step-up return audit
  budget.** `GET /ui/oidc/callback` now writes that row for a live step-up flow only when
  `AuthService.allow_step_up_return_audit` allows it, which holds such rows to 10 per user a
  window behind a backstop of 60 across all users that still lets each user write one row a
  window, and pages when it stops a row. Over it the refusal is the same 303 that keeps the flow, with a
  WARNING line and no row. A sign-in return is unchanged. Needs the engine seam that carries
  that method. (BACKLOG #3965)
- **`/ui/logout` ends the session an elevation in another tab re-keyed up to 5 seconds before,
  and still clears the cookie when the sign-out's audit row fails.** A retired cookie that
  sign-out sends now ends the session it became, with the owner as the row's actor, rather
  than leaving it live. Once a session ended, a refused `auth.logout` row no longer answers 500
  without clearing the cookie and sending Clear-Site-Data. Both are the engine's behaviour; this
  console passes `AuthService.logout`'s new required `proven_at` and pins that engine seam.
  (BACKLOG #3715, #3749, #3884)
- **A passkey sign-in costs one unit of the sign-in window, not two.** `POST /ui/login` pops the
  challenge the begin leg staged before its own charge, and charges only when the engine did not
  renew the begin leg's hit (`StagedChallenge.paid`; the engine's SECURITY.md states the rule).
  Needs the engine seam that carries `AuthService.take_passkey_challenge`. With no configured
  public origin the enrol-first notice offers TOTP alone. The console also asks
  `must_enrol_before_rotating` once per request, and the two passkey ceremonies share one
  serializer in `app.js`. (BACKLOG #3937)
- **The message-export script reports a stopped export as unfinished.** The engine now ends a
  stopped export as a failed transfer. Once a download has started, the `[data-mf-msg-export]`
  script in `static/app.js` now says the export did not finish after N messages, that the engine
  stopped it or the connection failed, and that nothing was saved, rather than "Network error
  during export.". No console page renders that control today, so no operator sees this message
  yet; the change keeps the script from reporting a partial file as saved if a page wires it up.
  No seam change. (BACKLOG #3907)
- **An IdP step-up's return is charged to the operator's own re-authentication budget, not the
  sign-in budget.** `GET /ui/oidc/callback` now reads the user its staged step-up flow names and
  charges a key of its own for that user in the per-actor limiter `POST /ui/reauth/oidc` already
  draws, so the return spends none of the user's other ceremony attempts. A flood
  that spent the shared sign-in budget would otherwise refuse every federated step-up while a
  password step-up kept working. A refused return answers 429 with the step-up page for the staged
  continuation, and consumes nothing. Every other callback still draws the sign-in budget. This console needs an
  engine with `oidc_step_up_flow`, and refuses an older one at startup. A flood can still refuse
  a federated step-up at its start: `POST /ui/reauth/oidc` stages its flow in the same pending-flow
  cache as a sign-in start, which refuses a new flow when full rather than evict one. The cache
  has a per-address cap (16) and an engine-wide one (`[auth].oidc_flow_cache_max`). On shipped
  defaults the sign-in budget keeps an unauthenticated flood below the engine-wide cap, so such a
  flood refuses the start only from an address the operator shares, such as a NAT. That start then
  answers 429 with the step-up page, and unlike a refused return it has already spent one of the
  operator's ceremony attempts. (BACKLOG #3374)
- **A group-wide save that would end your own sessions asks you to re-authenticate for it.**
  Saving either AD group map (`POST /ui/ad-groups/map`, `POST /ui/ad-groups/scope-map`), and
  updating or deleting a custom role (`POST /ui/roles/custom/{role_id}/update`,
  `POST /ui/roles/custom/{role_id}/delete`), ends the sessions of every account the save reaches,
  which can include yours. Those saves used to run on the step-up window alone. When the save
  would end your own sessions, the route now takes a single-use re-authentication bound to
  `save_ends_own_sessions`, and a re-proof from a session that has not passed its second factor
  does not count. With `[auth].require_action_step_up = false` it takes the window instead, as
  every action-bound step-up does. A save that ends none of your sessions keeps the window. The
  save still ends your own sessions, so the console then sends you to the sign-in page, which says
  the change was saved and to sign in again. Seam change: the console's new
  `require_ui_step_up_when_own_sessions_end` gate calls `AuthService.sessions_ended_by_ad_map_save`
  and `sessions_ended_by_custom_role_save`. (BACKLOG #3401)
- **Your own user page no longer offers Save roles, Save channel scope or Sign out all
  sessions.** Each of those writes ends the target account's sessions, so its route refuses your
  own account (BACKLOG #1149), and the page offered a button that could only fail. The page now
  shows the roles and scope you hold, read-only, with a note in place of each form, and points to
  your active sessions page. A `/ui/users/{id}/channel-scope` post aimed at your own account is
  now refused, and written to the audit log as `auth.self_target_refused`, before the form is
  checked; before, a malformed one got the form error and no audit row. The JSON
  `PUT /users/{id}/channel-scope` still answers a malformed body 422 first, with no row. Seam
  change: `AdminHandlers` gains `refuse_own_channel_scope`. (BACKLOG #3393)
- **The sign-out offer after a factor change counts what it ends, and survives a failed page.**
  The number on the offer is now counted with the sign-out's own rule: every other session not yet
  signed out, one gone idle included, where it used to count only the sessions the sessions page
  lists. The TOTP confirm reads it after its own session-cap run, so it no longer offers sessions
  the confirm has just ended.
  The account page spends the offer's single-use mark only once it has rendered, so a page that
  fails keeps the offer for the next load. Turning TOTP off now marks the session only when there
  is another session to end. Seam change: `AuthService` gains `count_other_sessions`, and
  `AdminHandlers.disable_my_mfa` is now the disable past the JSON route's gate, which takes
  `token` and `client` and returns `other_sessions`. (BACKLOG #3393)
- **`/ui/approvals` now leaves a record when it shows that a requester lost their authority.** A
  listing that marks at least one request `requester_not_authorized` writes one
  `approval.standing_shown` audit row, naming the caller, their address and those requests. The
  page's gates write no grant row, so this row is the listing's only record. The row covers this
  listing, not every route to the fact; [`docs/SECURITY.md`](../../docs/SECURITY.md) says what it
  leaves out. Seam change: `list_approvals` takes `request`, which the handshake does not check, so
  this console and an engine without that change raise TypeError on the page. (BACKLOG #3747)
- **An edit-resend the engine refuses with a 403, 404 or 409 now spends its proof.** The editor
  and the next submit ask for a new re-auth after such a refusal, as they do after a refusal at
  the store write. That re-auth reopens the editor on the stored body, so the typed edit is lost.
  Any other refusal before the store write still gives the proof back. The change is in the
  engine handler the console calls; no seam changes. (BACKLOG #3241)

## [0.5.0] — 2026-10-20 — Early Access

**Requires engine 0.5.2. Supported engine UI seam: `6d8b36eb7bb94bf0`**, the value engine 0.5.2
ships as `messagefoundry.api._ui_seam.ENGINE_UI_SEAM`. With the console on, any other engine refuses
to start. Console 0.4.0 does not work with engine 0.5.2, and this console does not work with engines
0.5.0 or 0.5.1, so upgrade the two together. The entries marked as seam changes below say why the
digest moved.

### Added

- **The status page shows the four per-tier retention acknowledgements.** The security posture
  table on `/ui/status` showed `allow_keeping_phi_indefinitely` only. It now also shows the
  transform-state, search-preset, app-log and backup-archive switches, each on its own row. The
  table stays read-only. (BACKLOG #2280)
- **The status page and the health indicator show the off-box log forwarder.** With a forwarder
  configured, the engine table on `/ui/status` has an "Off-box log forwarding" row. It reads
  `healthy`, or says that forwarding is not running or is degraded, with how many records were
  lost since the process started. The health indicator turns to warn when forwarding is not
  running or is degraded. A UDP forwarder is never called healthy: the row says that delivery is
  not confirmed, because the engine counts no failed send over UDP, and the indicator does not
  warn for that alone. With no forwarder configured there is no row. Under engine shards the row describes the
  process that answered. Seam change: `SystemStatus` carries `log_forwarder`, and the console
  imports `LogForwarderInfo`. (`BACKLOG #2612`)
- **The audit, security-event and event-log pages page past their first window.** `/ui/audit`,
  `/ui/security-events` and `/ui/events` take `limit` and `offset` and draw the shared pager, so
  each says which rows of how many it shows, with Previous and Next links. They used to show only
  the newest rows, with no way to reach older ones from the console. Each pager link carries the
  snapshot the first page was read under, so rows written between clicks do not shift the pages.
  The event log's pager and its reason reveals carry the page's filters, position and snapshot, so
  a reveal reads the window it was clicked on. Seam change: `AuditList`, `SecurityEventsList` and
  the new `ConnectionEventList` carry `total`, `limit` and `offset`, plus their snapshot (`as_of`
  on the first two, `before_id` on the third), and `CoreHandlers` gains `connection_event_page`.
  (BACKLOG #2438)
- **The audit page exports, and says when rows are withheld.** `/ui/audit` links to the new
  `/ui/audit/export` for a holder of `audit:export`. That route streams the engine's audit CSV from
  the console session, so an auditor who signs in only through OIDC, and so holds no bearer token,
  can export. For a reader without `users:manage` the page says account-lock entries are left out
  of its list, count and export, and never which. `/ui/security-events` says that a change an
  administrator made to the account is not listed there, and that it is emailed when it can be.
  Seam change: `AuditList` carries `withheld`, and `AdminHandlers` gains `export_audit`.
  (BACKLOG #2446) The route passes its cookie session to `export_audit`, which resolves it again
  before each page and stops a download whose session or permission is gone. (BACKLOG #1154)
- **The approvals page resolves an interrupted release, and shows what each hold captured.** An
  `interrupted` release offers the resolve, *Effects applied* or *Effects not applied*, behind a
  required "I checked its effects" box, through `POST /ui/approvals/{id}/resolve/{outcome}`. It
  asks for the same fresh step-up as the engine's resolve (`BACKLOG #2460`). Each row shows the
  parameters its hold captured (`BACKLOG #2458`). Approve is not offered on the requester's own
  request, on a row whose stored parameters are unreadable, or on a row whose operation dual
  control no longer gates. Each such row says why and offers the reject instead, labelled
  Withdraw on the requester's own row and Reject on anyone else's. Seam change:
  `resolve_action` joins the handlers, and `PendingApprovalInfo` gains `params`,
  `caller_is_requester` and `gated`. The console also imports `ResolveOutcome` from
  `messagefoundry.api.models`, so on an older engine it fails at import, before the seam check.
- **The reload pages say what a reload left undone.** The inline reload result page and the
  approval page for a released reload show a banner for a degraded follow-on step and for each
  settings trust anchor that takes a restart; before, both reached only the JSON answer. Seam
  change: `ReloadResult` carries `restart_required`. (`BACKLOG #3015`)

### Changed

- **The package requires `messagefoundry>=0.5.2`.** Console 0.4.0 required `messagefoundry>=0.5.0`.
  The floor still has no ceiling (`RELEASE.md` step 2), so beside an older engine pip upgrades the
  engine, and an unpinned upgrade takes the newest release, whose seam may differ. Pin both:
  `messagefoundry==0.5.2` with `messagefoundry-webconsole==0.5.0`.
- **Linux is not a supported v1 deployment target.** The package drops the
  `Operating System :: POSIX :: Linux` classifier, matching the engine
  ([why](../../docs/SYSTEM-REQUIREMENTS.md#linux-is-not-a-supported-v1-deployment-target)).
- **Seam only: the engine's posture model grew.** `SecurityPosture` gains
  `transit_bound_attestation`, a `TransitBoundAttestationView` (`BACKLOG #2337`). The console
  renders nothing new, but the field is on the seam it pins, so the supported digest moved.
- **Seam only: `client_ip` takes starlette's `HTTPConnection`.** `api.security.client_ip` now
  takes that base class (`BACKLOG #2289`); it took `Request | WebSocket`. The console still
  passes a `Request` or a `WebSocket`, and both fit, so no console call changed. The signature
  is on the seam the console pins, so the supported digest moved.
- **Seam only: the MFA status names a TOTP re-enrolment.** `MfaStatus` and `MfaStatusResponse`
  gain `totp_reenrolment_recommended` (vault `BACKLOG #3422`). The console does not show it yet,
  but the field is on the seam it pins, so the supported digest moved.
- **Seam only: `/status` names the FHIR lookups that failed to start.** `EngineInfo` gains
  `fhir_lookups_failed` (vault `BACKLOG #3008`). The console does not show it yet, but the field
  is on the seam it pins, so the supported digest moved.
- **Sign-out records where it came from.** `/ui/logout` passes the caller's `client_ip` address to
  `AuthService.logout`, so the `auth.logout` audit row records it. Seam change: `logout` takes a
  required `client` keyword, so the supported digest moved. A console from either side of this
  change refuses an engine from the other at mount. (`BACKLOG #3339`)
- **Seam only: the posture reports the deny-by-default refusal count.** `SecurityPosture` gains
  `undeclared_route_refusals` (vault `BACKLOG #2954`). The console does not show it yet, but the
  field is on the seam it pins, so the supported digest moved.
- **Seam only: the seam digest covers each console route's gate.** The engine's seam snapshot now
  records what this console installs: each route's top-level dependencies, gates included, with
  their own source and captured settings, and its mounts, middleware and WebSocket authorizer
  (vault `BACKLOG #2709`). No console route changed, but the supported digest moved. A console
  release that adds a route, changes a route's gate, or edits a console helper a gate calls by
  plain name now moves the seam too, so it needs an
  engine that ships the new value. The released 0.4.0, whose DR routes sit on the session alone,
  passed the handshake of engines from PR 1910 up to engine PR 1940, whose unrelated seam move
  refuses it; this change guards the next gate change that moves nothing else.
- **Each group input on the AD group page shows an example full DN.** The placeholder reads
  `CN=MF-Admins,OU=Groups,DC=example,DC=com`, since both maps refuse a short name. Nothing is
  stored from it. The page's two save forms now trim only a space, a tab and a line break from a
  group, as the engine route does, so a group ending in a no-break space is refused with the
  route's 400 rather than trimmed. (vault `BACKLOG #3222`)
- **A directory refusal at the second factor, an enrolment or a step-up names the fix for its
  cause.** When a directory refuses the account, the MFA gate (`/ui/mfa`), the re-auth page
  (`/ui/reauth`, its passkey leg included) and the account page's TOTP and passkey enrolment
  finishes now show one text per fix. A role lost in the directory since sign-in is
  told to sign out, then sign in again. Every other cause, an outage and a role map that fails its
  seal included, is told to try again later and, if it is still refused, to ask an administrator.
  Each names the same fix as the engine's 403 for that cause. Seam change: the console imports
  `DirectoryRefusal` and reads `Elevation.directory_refusal`, so the supported digest moved.
  (`BACKLOG #3082`)
- **The "Flag not changed" page has a hint for a cluster node.** A cluster node refuses the
  connection flag toggle with a 409. The page now carries a second hint, shown beside the
  code-first one on every 409: each node loads its own config directory, so set `flagged` on the
  connection's entry in `connections.toml` on every node, then apply it with a coordinated restart.
  The code-first hint is reworded, with the same meaning. No seam change. (`BACKLOG #2933`)
- **A flag toggle the audit log did not record gets its own page.** When the engine refuses the
  toggle with a 503 because its audit row failed or timed out, the console shows a "Flag not
  changed" page that says the engine undid the change, unless the message on the page says it
  could not, and to try again. The 409 page's hints are not shown for it. (`BACKLOG #2945`)

### Fixed

- **A throttled `/ui` write now says how long to wait.** The admin-write `429` carried a literal
  `Retry-After: 10`, whatever the engine's window was. It now carries the time until that account's
  next write would be admitted, in whole seconds, the same value the JSON API sends. Seam change:
  the console calls the new `AuthService.admin_write_retry_after`. (vault BACKLOG #2144)
- **A throttled PHI view or sign-in now says how long to wait.** A `require_ui(phi=True)` view's
  `429` carried a literal `Retry-After: 10`, and `POST /ui/login` a literal `30`, against a default
  60 s window. The PHI view now carries the account's own wait from the limiter that refused, in
  whole seconds, the value the JSON API sends. `POST /ui/login` carries the whole sign-in window, so
  it discloses no per-bucket timing. `POST /ui/mfa`, `/ui/reauth` and `/ui/reauth/webauthn` keep
  the constant `Retry-After: 30`, so a caller holding only the password gets no exact pacing for
  second-factor guesses. Seam change: the console calls the new `AuthService.phi_read_retry_after`
  and `login_retry_after`, and calls `allow_reauth_attempt` directly; the unreachable `getattr`
  fallback to the sign-in budget is gone. (vault BACKLOG #3293)
- **A temporary password's deadline is stated in the past tense once it has passed.** The factor
  page (`/ui/mfa`) and the forced password page used to tell the holder the password "stops
  working" at an instant already gone. They now say it stopped working then, and to ask an
  administrator to reset it. No seam change. (vault BACKLOG #2298)
- **The Approvals page's 503 guidance names no single action.** It said an audit log could not
  record a release, and it also answered a rejection and, now, a queue the store could not read.
  It now covers all three and says nothing ran. No seam change. (BACKLOG #3157)
- **The Approvals page no longer offers Approve on a request the engine always refuses.** It reads
  the engine's new `release_blocked` reason, so a request that predates requester-id attribution,
  or whose operation is no longer registered, or a purge or reload whose parameters name no requester, gets
  only the reject and a note saying why, as an ungated or unreadable one already did. Each note
  names the button beside it, Withdraw or Reject. Seam change: `PendingApprovalInfo` gained
  `release_blocked`. (vault BACKLOG #3192)

### Security

- **The users list shows channel scopes only to an administrator.** The engine now sends each
  account's channel scope to a `users:manage` holder only, so `/ui/users` drops its Channel scope
  and Scope source columns for any other reader rather than showing every account as "(none)".
  The page reads the engine's `channel_scope_withheld` flag rather than deciding the rule itself,
  so this console needs an engine that sends it, and refuses an older one at startup.
  (vault BACKLOG #3189)
- **The configuration page offers no reload the engine will refuse.** For a channel-scoped
  deployer, whose reload the engine refuses after the step-up is spent, `/ui/config` shows the
  engine's reason in place of the Reload form. The engine computes the rule. (vault BACKLOG #3189)
- **The Approvals page stops offering Approve on a request whose requester lost the authority it
  needs**, such as a held reload or purge whose requester has since been channel-scoped. Every
  approver was refused such a release. (vault BACKLOG #3189, #3192)
- **The status page says when its loosenings list is incomplete.** It now shows the engine's
  `loosenings_scope` note under the security posture, so a list narrowed to a channel-scoped
  reader's scope, or read with no connection graph loaded, no longer reads as the whole posture.
  (vault BACKLOG #3189)
- **The bulk control and bulk purge pages no longer write a malformed name into the audit log.** A
  channel-scoped operator's selection that is not a valid connection name is still recorded as an
  `auth.channel_denied` row naming the operator and host, but the row carries no channel. It used to
  carry the submitted text whole, bounded only by the request size. The page now answers such a
  selection "not a valid connection name", as it does for any other operator. (vault BACKLOG #3031)
- **A `/ui` request whose `Sec-Fetch-Site` lines disagree is refused.** It answers `403` on any
  method. The fetch-metadata middleware used to keep the last such line while the same-origin
  check read the first, so the two could judge different values of one request. Both now refuse
  it with the same reason. A browser sends the header once, and repeated lines that carry one
  value are judged as that value, so no browser request changes. Seam only: the gate helpers it
  edits are hashed into the seam since BACKLOG #2709, so the supported digest moved.
  (vault BACKLOG #3316)
- **A session revoke that ends nothing is audited, with your address.** The revoke button on
  `/ui/account/sessions` now passes the request's address to the engine, which writes one
  `auth.session_revoke_missed` row when the id names no session or another account's. The notice
  is unchanged. `AuthService.revoke_own_session` takes a required keyword `client`; the seam
  digest records that signature, so it moved, and a console and engine on either side of this
  change refuse each other at mount. (vault BACKLOG #3260)
- **The passkey registration finish draws on the per-actor ceremony budget.**
  `POST /ui/account/webauthn/verify` now charges the same budget as `POST /ui/account/mfa/verify`,
  and answers a throttle with a JSON 429 the page can show. No seam change. (BACKLOG #3014)
- **The audit page shows where each entry came from.** `/ui/audit` has a Client column, which
  shows the address the engine recorded for the entry, or a dash when no client was in scope.
  An operator tracing a run of refused sign-ins can now see their source on the page, not only in
  the export. No seam change: `AuditEntry.client` was already sent. (vault BACKLOG #3197)
- **A forged federated sign-in callback no longer cancels the real one.** A callback to
  `/ui/oidc/callback` that does not carry the flow's own `state` now keeps the flow cookie, so
  the real IdP return can still finish the sign-in. That covers an `error=` or malformed callback
  too, which the engine now ends only when its `state` matches. Any page can send a browser to
  that URL with the cookie, and clearing it ended the sign-in in flight. Seam change:
  `AuthService` gains `abandon_oidc_login`, and `LoginOutcome` and `OidcStepUp` carry
  `flow_consumed`, which the route reads instead of a reason slug. (vault BACKLOG #3198)
- **Changing a second factor now offers to sign out your other sessions.** Confirming a TOTP
  enrolment, turning TOTP off, adding a passkey and removing one each end with an offer to end
  every other session and keep this one (ASVS 7.4.3). The enrolment confirm shows it below the
  recovery codes. The other three show it once, on the account page they land on, through a
  single-use mark on the session, so a typed `?m=` link shows no offer. Accepting asks for the
  usual re-proof, then signs the other sessions out. Declining ends nothing. Factors changed in
  Active Directory or at an identity provider are outside it. No seam change. (`BACKLOG #1147`)
- **A `/ui` write that does not name where it came from is refused.** It answers `403` and
  changes nothing. At least two cases that used to pass are refused now: a write with neither
  `Sec-Fetch-Site` nor `Origin`, which left the sign-in POST with no cross-site control, and a
  write whose `Sec-Fetch-Site` is a non-empty value other than the four the Fetch Metadata
  standard defines.
  A current browser sends `Sec-Fetch-Site` on every request, so the console's pages are unaffected
  there. A browser that sends neither header on its own form POST could not sign in with a
  password or submit any `/ui` form, sign-out included; `docs/BROWSER-SUPPORT.md` says what is
  and is not measured about such a browser. A script that drives `/ui` must now send `Origin`.
  The CSP report sink `/ui/csp-report`, which changes nothing, still accepts a report with
  neither. A GET is not held to this: the sign-in GETs deliberately not blocked for missing fetch
  metadata, under owner rulings R4 and R4b of 2026-09-28, are listed in the `Origin` row of
  `docs/BROWSER-SUPPORT.md`. The rule for one line of each header is the table in the
  `assert_same_origin` docstring (`messagefoundry_webconsole/_auth.py`), which also names what
  the table does not cover. No seam change. (BACKLOG #1116, #1124)
- **The user page's self-target refusals are audited, with your address.** Reset-password,
  reset-mfa, link, unlink, disable and delete now pass the request to the engine's handler. The
  engine refuses your own account by its stored id too, and writes `auth.self_target_refused`.
  The seam digest did not move, because it records handler names and not their parameters. A
  console without this change would get a TypeError from those six against this engine. (vault
  BACKLOG #3259, #3260)
- **Resend, edit-resend, upload resend, queue purge and config reload each take a proof bound to
  that action.** A fresh session window no longer reaches them. Each needs a re-authentication made
  for it, which it spends. The re-auth page mints that proof when it continues to the action's
  confirm page, editor or auto-retry. The message editor asks for it before it opens, and the
  resubmit spends it only after its own input checks pass. An engine refusal at or after the
  store write keeps the spend, so the next submit asks again and re-opens the editor. A completed
  resend now answers with
  a 303 to a new GET outcome page, `/ui/messages/{id}/resend-done` (post-redirect-get), so a
  refresh re-renders the outcome and sends nothing. The confirm page always mints its own
  idempotency key; one in its query string is ignored. A double-click on a resend or an
  edit-resend asks for no second proof. Only an identical request rides on the first one's
  proof: the same key, target and source, or the same edited body. A resend whose key the store
  already holds needs no proof whatever its source, since the store answers it as a duplicate.
  A repeat that arrives while the first is still running waits for it. If the engine refused the
  first, the repeat gets the same refusal and runs nothing. An edit-resend refused before the
  store write gives its proof back (vault BACKLOG #3241), so the next submit needs no new
  password; any other refusal leaves the next submit asking for a proof again. A repeat of a
  request the store committed is answered as a duplicate, a request cancelled after that commit
  included. Upload resend also needs `messages:edit`, on the
  confirm page and on the POST, and the browse page offers its form only to a role that holds
  it. Seam change: `AuthService.holds_action_step_up` and the core handler `prior_resend` are
  new, and the console imports five new step-up action constants. (vault BACKLOG #2625)
- **Approve asks for a fresh step-up, and an unlock page's grant needs an issued page.** The
  Approvals page's approve now takes `require_ui_step_up`, as resolve does; a stale window lands
  back on the page to approve again. A re-auth toward a confirm page or the editor mints its bound
  grant only when a gate issued that page to this session. Otherwise a password re-auth ends on
  the page saying nothing ran, and a federated one on the console's landing page. The purge and upload-resend confirm pages hold the action proof without spending it.
  `/ui/messages/{id}/resend-done` now needs `key` and renders from the store's record of the
  resend. (vault BACKLOG #3241)
- **A route-level sign-in reject records where it came from.** The `/ui/oidc` start and callback
  legs and `GET /ui/sso` refuse some sign-ins themselves. Examples are a missing flow cookie, an
  IdP error, a malformed callback or Negotiate token, a failed start, and a non-navigation fetch.
  The engine audits each one, and its `auth.login_failed` row used to carry no `client`. The
  routes now pass the caller's address. Seam change: `audit_oidc_reject` and
  `audit_kerberos_reject` take a required keyword `client`. (vault BACKLOG #2132)
- **The step-up re-auth page names the action, and auto-submits only a continuation the server
  issued to this session.** `/ui/reauth` used to auto-submit whichever registered action its `next`
  named, so a typed, bookmarked or clicked link to it could turn a routine re-authentication into a
  destructive action. A step-up gate now records the continuation it hands out, bound to the
  session, single use and short-lived. Any other `next` still re-authenticates, says nothing will
  run, and ends on a page saying nothing ran. The per-connection purge POST is no longer a registered
  continuation; its re-auth returns to the purge confirm page. No seam change. (vault BACKLOG
  #2764, ADR 0065 amendment of 2026-10-06)

- **A directory sign-in that newly grants Administrator pages the operators.** `GET /ui/sso` and the
  `/ui/oidc` callback now raise the engine's `administrator_granted` alert when the sign-in's
  directory role sync gave the account the Administrator role it did not hold before. The alert is
  keyed `user:<username>`, with `via` set to `directory_sign_in_sso` or `directory_sign_in_oidc` and
  `granted_by` set to `<directory>`. An account that already held the role raises nothing. Seam
  change: the console imports `alert_directory_administrator_granted` from `api.security`. (vault
  BACKLOG #2610)

- **A domain entry with a leading dot matches nothing.** The interstitial check stripped the
  dot, so `.hospital.example` from a caller other than settings covered the domain. Settings refuse
  such an entry at load, so the strip only ever widened a match. No seam change. (BACKLOG #3075)
- **An IPv4 entry in `organization_domains` or `external_link_allowlist` matches only that
  address.** The interstitial check matched every entry on a label boundary. So a host that merely
  ended in a listed address would have counted as covered. The engine still accepts a canonical
  dotted-quad address in either list. It now refuses a partial or non-canonical one, and any other
  entry not shaped like a host name. No seam change. (vault BACKLOG #2843)
- **The interstitial check reads a link the way a browser does.** It called anything starting
  with `/` local, so `//evil.example` and `/\evil.example` would have skipped the "you are
  leaving" page although a browser takes both to another host. Only a path on this origin is now
  local, after the clean-up a browser applies, every percent-decoding of the path, and with no
  `.` or `..` segment. The host check reads `https://evil.example\@hospital.example/` as
  `evil.example`, refuses a host a browser would read differently, and the allowlist never exempts
  a scheme other than http(s). The OIDC interstitial shows the host it judged, an IPv6 one
  included. No seam change. (vault BACKLOG #2790)

- **A cookie replayed from a second address is sent to re-authenticate before a PHI page or a
  write.** The message pages, the dead-letter list and the three reason reveals (every
  `require_ui(..., phi=True)` page), and every write on `require_ui`, now send a session presented
  from a host it has not verified from to `/ui/reauth`. A must-change session is not asked. A PHI
  page comes back to itself after the re-auth, query included, so those pages are now registered
  continuations. A write lands on `/ui`, or on `/ui/account` for a session without
  `monitoring:read`, and the operator presses the button again. The step-up routes already did this. Pages that are neither,
  the dashboard included, still load. No seam change. (vault BACKLOG #2620)
- **Every console route declares its authorization.** Each `require_ui*` gate carries the engine's
  gate mark, and each sign-in and re-authentication route is marked `public_route` with a reason.
  The engine now refuses a route that declares neither. The supported engine seam moved because the
  console imports both names from `api.security`. (vault BACKLOG #2604)
- **Activate DR and Release DR ask for a fresh sign-in proof.** `POST /ui/dr/activate` and
  `POST /ui/dr/release` now sit behind `require_ui_step_up`, like the stepdown control. A session
  whose step-up window has lapsed is sent to `/ui/reauth`, then back to the status page to press
  the button again. The action is never re-sent for the operator. Both were reachable on the
  session alone. (vault BACKLOG #2581)
- **The Link form and its notice say what a link takes away.** Linking an account to a
  federated identity now ends the account's sessions, and Windows SSO no longer signs the
  account in while it is linked. The form says so before the link, and the Linked notice after
  it. The Unlinked notice says Windows SSO can sign the account in again where it is switched
  on. The message for a
  failed Windows SSO sign-in no longer points at a password form, which a directory account
  does not have. (vault BACKLOG #2609)
- **The status page shows how the engine process was started.** Three new rows under the store
  and security readings: whether the interpreter runs in isolated mode, whether its remote
  debugging is off, and how much start-up code it found, with how much of that the engine did not
  expect and how many of the directories it is read from the engine's own account can write. A
  directory the engine could not check is counted apart. They come from the new
  `interpreter` block of the engine's security posture, which moves the supported engine UI seam.
  The file names are in `GET /security/posture`. (vault BACKLOG #2701, #2700)
- **An attached auth service can no longer be turned off.** The console's sign-in checks hold
  whenever a service is attached. They now ask only whether one is attached, and the engine's
  `AuthService.enabled` is gone. The supported engine UI seam moved for that removal. (vault
  BACKLOG #2825, #3062) **CORRECTED for #3062:** this entry said `AuthService.enabled` was a
  read-only property that is always true, and that the seam read it.
- **The passkey leg says when the directory could not confirm the account.** The engine refuses
  a directory account's passkey assertion when the directory does not confirm the account. The
  console's `POST /ui/reauth/webauthn` now shows the directory message for that refusal, in the
  same words the code and password legs use, not "passkey verification failed", because the
  passkey was never checked. No seam change. (vault BACKLOG #2239)

## [0.4.0] — 2026-10-01 — Early Access

**Requires engine 0.5.0. Supported engine UI seam: `32ad621e6081555e`**, the value engine 0.5.0
ships as `messagefoundry.api._ui_seam.ENGINE_UI_SEAM`. With the console on, any other engine refuses
to start. Engine 0.4.0 fails while importing this console, and the entry under Changed says why.
Console 0.3.0 does not work with engine 0.5.0 either, so upgrade the two together.

### Added
- **An Approvals page releases or rejects a dual-control hold** (`BACKLOG #1982`, ASVS 2.3.5). The
  console could hold a reload, purge or replay for a second approver, and could not release one.
  `/ui/approvals`, under Admin, lists the open requests. Each pending one has Approve and Reject,
  through the same engine handlers as `POST /approvals/{id}/approve` and `/reject`, so the engine
  still refuses a requester approving their own request. A refusal renders as a page with the
  engine's reason, and a too-new request keeps its `Retry-After`. `interrupted` releases are listed
  without buttons, since the engine answers them 409; the resolve step stays on the engine API. The
  held-for-approval pages, and a bulk purge result with a held destination, now link to it. A
  release whose operation skipped its work or came back degraded says so above the result. Each
  route asserts `approvals:approve`. The seam gains `list_approvals`, `approve_action` and
  `reject_action`, so the seam digest moved.
- **A session signed in through the identity provider steps up there** (`BACKLOG #296`, ADR 0142
  Amendment B). For such a session `/ui/reauth` shows no password field, only a Continue button to
  the sign-in provider. It posts to the new `POST /ui/reauth/oidc`, registered only when federation
  is on. `/ui/oidc/callback` finishes the step-up and resumes the action the operator started. A
  refusal, or a cancel at the provider, returns to the same page with a plain message. A password
  posted to `/ui/reauth` for such a session is sent to that page instead of being checked. Needs an
  engine with the new `AuthService` step-up methods, so the seam digest moved.
- **An administrator can link, relink and unlink a user's federated (OIDC) identity** (`BACKLOG
  #1143`, `BACKLOG #295`, ADR 0184 slice B).
  - The user page gains a Federated sign-in card. It shows the issuer and `sub` the account is
    linked to, or says it is not linked.
  - `/ui/users/{user_id}/federated-identity` shows the link and offers Link, or Relink when one
    exists. `/ui/users/{user_id}/federated-identity/unlink-confirm` states what an unlink does
    before the one button that does it.
  - Both changes call the engine's own `PUT` and `DELETE /users/{user_id}/federated-identity`
    handlers. Each POST needs a fresh re-authentication for the action
    `admin_federated_identity`. A recent sign-in does not count, unless the site set
    `[auth].require_action_step_up = false`. A POST without one goes through `/ui/reauth` and
    comes back to the page, so the operator submits again.
  - Each attempt uses up its re-authentication, including one the engine refuses. The refusal
    page shows the reason in words and keeps the typed `sub`, and trying again asks for the
    password first.
  - Each form posts back the link it showed. If another administrator changed the link since
    the page opened, the POST is refused and the page shows the current link. The check runs
    before the engine's handler and does not serialise against a concurrent write. So a stale
    page can still replace or remove a link another administrator set at the same moment. A
    later slice would move the check into the service's bind and unbind.
  - An administrator's own account shows no form, and the engine refuses a POST on it. A local
    account, or an engine with no `[auth].oidc_issuer`, shows no Link form.
  - **A directory account with no immutable directory id (`objectGUID`) shows no Link form**
    (`BACKLOG #1143`, slice C). The engine refuses to link it with `directory_object_id_missing`,
    and a hand-made POST shows that refusal in words. Needs the new engine seam:
    `FederatedIdentityView` gained `has_directory_object_id`, which the screen reads.
  - Needs the new engine seam: `AdminHandlers` gained the two handlers and the
    `federated_identity_view` projection, which returns the new `FederatedIdentityView`.
- **Pages that issue or enforce an admin-set temporary password now say when it stops working**
  (`BACKLOG #1141`, PR 1456). The engine refuses such a password once
  `[auth].initial_password_expiry_hours` have passed since it was set.
  - The create-user form states that window in hours. The account does not exist yet, so the form
    cannot state an instant.
  - A user's page states the instant while that user still owes a password change. The create form
    lands on the new account's page.
  - The forced change-password page, `/ui/account/password`, states the same instant. It adds that
    after that time an administrator has to reset the password. The page keeps the sentence when
    it re-renders after a rejected attempt.
  - Nothing is stated when no deadline applies. That includes a setting of `0` or less, and a
    password the user chose.
  - Each instant is the one the engine's sign-in check enforces, read from the stored stamp. It is
    shown in UTC.

### Changed
- **The engine UI seam moved because the engine dropped the `content_match` alert filter**
  (`BACKLOG #1504`). `AlertRuleInfo` lost its `content_label` field, which is part of the seam.
  Nothing the console does changed.
- **The error text is masked until the operator asks** (`BACKLOG #2436`, ASVS 14.2.6, owner
  ruling R12). The detail page shows the message's error, each delivery's last error and each
  event's detail as `****`, each with a "Reveal" link to the new `/ui/messages/{id}/errors`. The
  dead-letter list masks each last error the same way and links it to that message's `/errors`.
  The engine masks the text in its response, so the page never carries it. Needs an engine whose
  `get_message` accepts `reveal_errors`.
- **Event and alert reasons are masked until the operator asks** (`BACKLOG #2443`, ASVS 14.2.6,
  owner ruling R12). `/ui/events`, `/ui/connection/{name}` and `/ui/alerts` show each reason as
  `****`, with a "Reveal" link to the new `/ui/events/{id}/reason`,
  `/ui/connection/{name}/events/{id}/reason` or `/ui/alerts/{id}/reason`. Each reveal needs
  `messages:view_summary`, shows that one reason, and is audited. A role without that permission
  sees no reason and no link, but still sees each event's kind and each alert's type and state.
  Needs an engine whose `list_connection_events` and `list_active_alerts` accept `reveal`, and
  whose `list_active_alerts` takes `request`. The seam digest does not record those keywords.
- **The dashboard passes `request` to the engine's connections handler** (`BACKLOG #2443`, step 4).
  The engine now masks each connection's start-failure `error` until a per-connection reveal, and
  its `list_connections` takes `request`. The console renders no `error` text, so nothing on the
  page changes. Needs an engine whose `list_connections` takes `request`; the seam digest does not
  record that parameter.
- **The engine UI seam moved because the seam gate now covers the `auth.service` names this console
  imports** (`BACKLOG #2015`). Seam discovery used to read only `AuthService` from
  `messagefoundry.auth.service`. It now reads every name the console imports from there, such as
  the step-up action constants, `NotifyEmailAlreadySet` and `Elevation`. So an engine that renames
  one of them ships a different seam. Nothing the console does changed. Same one-value
  `SUPPORTED_ENGINE_SEAMS` rule as 0.2.15 (`BACKLOG #279`).
- **The message detail page shows the body and the summary only when the operator asks**
  (`BACKLOG #2346`, ASVS 14.2.6). `/ui/messages/{id}` now shows the metadata with the summary
  masked and no body. A "Show raw message" link opens `/ui/messages/{id}/body`, and a "Reveal"
  link opens `/ui/messages/{id}/summary`. The message list and content search link to the
  `/summary` route, because the operator clicks the masked summary itself. The dead-letter "view"
  link, the redirect after a replay or an edit-resend, and a typed URL land on the bare page.
  `routes.core.UI_MESSAGE_REVEALS` declares what each route reveals. The parse-tree and edit
  pages still show the body, because that is what they are for. Needs an engine whose
  `get_message` accepts `reveal_summary`.
- **The message detail, parse-tree and edit pages read the body through its own audited fetch**
  (`BACKLOG #2345`, ASVS 14.2.6). The engine's single-message open no longer carries the raw body,
  so each page calls the new `get_message_body` handler, which records the read's surface as `console`. Every body read now writes
  a `message_body_view` audit row; opening the message still writes `message_view`. The engine UI seam
  moved, so pair this console with an engine carrying the same change.
- **The federated-identity screen's Link, Relink and Unlink send the pair the page showed to the
  engine, and the engine decides whether it is stale** (`BACKLOG #2026`). The POSTs pass their
  hidden `shown_issuer` and `shown_subject` as the new required `expected_issuer` and
  `expected_subject`. The route's own separate read before the call is gone: it narrowed the window
  and could not close it. A changed pair still shows the same "The link changed after this page
  was opened" message with a 409. The engine UI seam moved, so pair this console with an engine
  carrying the same change.
- **BREAKING — the engine UI seam moved again, so this console no longer pairs with engine 0.4.0**
  (`BACKLOG #1141`, PR 1456). `SUPPORTED_ENGINE_SEAMS` no longer holds `75c4117d21fd0b98`, the
  seam engine 0.4.0 ships. It holds `32ad621e6081555e`, the seam engine 0.5.0 ships. The console now imports three helpers from
  `messagefoundry.api.security`: `pending_credential_deadline`, `pending_credential_deadline_for`
  and `initial_credential_window_hours`. Engine 0.4.0 has none of them. So with the console on,
  engine 0.4.0 fails while importing this console and reports it as not installed. It never reaches
  `UiSeamMismatch`. Same one-value `SUPPORTED_ENGINE_SEAMS` rule as 0.2.15 (`BACKLOG #279`).
  **Migration:** upgrade the engine and the console together. Or set
  `[security].serve_web_console = false` on the engine to run its JSON API alone.
- **`GET /ui/sso` no longer passes `seed_reauth=False` to the engine** (`BACKLOG #1144`, step 5).
  The engine's `authenticate_kerberos` dropped the argument: it now withholds the step-up window
  on every directory sign-in itself, the JSON `POST /auth/negotiate` included. What a user sees on
  `/ui/sso` is unchanged. The engine UI seam moved with the signature, so `SUPPORTED_ENGINE_SEAMS`
  holds the new value and the one-value rule above still applies.

### Fixed
- **The dead-letter replay buttons cover every channel, not only the rows on the page**
  (`BACKLOG #1743`, step 2). The per-channel and per-destination buttons used to come from the
  rows drawn, so a channel whose dead deliveries sat past the first page had no button. They now
  come from the engine's new `DeadLetterList.replay_targets`. A page filtered to one destination
  draws no per-channel button, which would replay the channel's other destinations too. "Replay
  all dead (every channel)" stays global and says so; it now shows whenever the engine's
  `replayable_in_scope` is true, even on a filtered page that matched nothing. Needs the new
  engine seam: `DeadLetterList` gained `replay_targets` and `replayable_in_scope`, and
  `DeadLetterTarget` is new, so the seam digest moved.
- **The enrol-first notice no longer offers a passkey the engine refuses** (`BACKLOG #1133`, ADR
  0197 Amendment A). A local account `require_mfa` covers that has no TOTP now reads "enroll an
  authenticator app (TOTP)"; other accounts still see both choices.
- **The High Availability page offers the stepdown control on a self-fenced node** (`BACKLOG
  #1988`). The engine already drained such a node through the API (`BACKLOG #1508`), but the page
  offered the control only when both leadership signals named the node, so the operator had to use
  the API. The page now offers it when the engine would send the release, read from the new
  `ClusterStatus.owns_lease_row`. It does not guess from `lease_expires_at`, which is on the
  database clock. A node that has just released its lease, or a standby, stays disabled. So does a
  node that has just taken the lease, until its heartbeat shows it, as before. On a node whose flag
  is clear while it still owns the lease row, the page and both confirm pages say it is releasing a
  lease it no longer serves, and do not call it a failover in progress. Where the lease already
  names another node, they say to expect a refusal instead. The `409` refusal page now reads "This
  node holds no lease to release", and it warns about the healthy successor before it tells the
  operator to open the console on the leader. The post-stepdown notices say "Leadership lease
  released". Needs an engine that publishes `owns_lease_row`, so the seam digest moved.
- **The uploaded-file pages explain a refused, throttled or unavailable action** (`BACKLOG #1169`,
  PR 1506 follow-up A). Browse, resend and delete showed the engine's raw JSON for a status they
  did not map. Two new allow-listed codes cover browse: `browse_hop_refused` (the PHI-read hop
  guard's `403`) and `browse_throttled` (the PHI-read rate limit's `429`, whose notice says to wait
  and retry). For the `503` every handler answers with no uploads directory, browse, resend, delete
  and both confirm pages redirect with the fixed code `uploads_unavailable`. That code has no banner
  entry: the list page answers `503` as HTML and renders its own notice, so a listing that loads
  never claims the store is missing. No engine text is reflected, and the `404` answers are
  unchanged. The upload form, and the console's own pacing and permission refusals, are not
  covered. No seam change.
- **The second-factor page states when a temporary password stops working** (`BACKLOG #2009`, ASVS
  6.4.5). A reset holder with a second factor reaches `/ui/mfa` before the forced password page,
  and that page said nothing about the deadline. It now states the same instant the password page
  does, read from the same source. The forced password page also shows the engine's refusal when a
  session tries to rotate a temporary password after its deadline. No seam change: the console
  already imported `pending_credential_deadline_for`.
- **The reset-password page no longer fails with a `500` when the temporary password's deadline is
  too far out to render** (`BACKLOG #1141`, PR 1456). Console 0.3.0 formatted the deadline with no
  guard. It raised past year 9999, or past year 3000 on Windows, which a large
  `[auth].initial_password_expiry_hours` can reach. By then the reset had already replaced the
  password, so the administrator never saw the new one. The page now drops the deadline sentence
  instead, and so do the new deadline sentences under Added.
- **The uploaded-file browse, resend and delete pages now explain a file the engine refuses under
  the store key** (`BACKLOG #1169`). Engine PR 1500 made the engine answer `423 Locked` for an
  uploaded file its store cipher cannot read. These three routes did not handle that status, so the
  console showed the engine's raw JSON error. Each now returns to the uploaded-files list with a
  plain notice. The notice says the engine cannot read the file under the store's encryption key.
  It adds that a file stored as plaintext before the key was turned on stays refused until an
  administrator runs `messagefoundry rotate-key` with the engine stopped. It never points at the
  `[store].allow_unmarked_ciphertext` opt-out. Each refusal logs a WARNING with the file id and
  status only, never the filename. The `404` answers are unchanged, so a refused owner check still
  reads as a missing file.
- **The audit pages state a cap only on a full window, and no longer call the audit export the complete record** (`BACKLOG #1743`). No seam change.

### Security
- **The user page sets the notification address in its own field** (`BACKLOG #1139`, ADR 0182
  Amendment A). The page's Email field is pre-filled with the stored profile address and posted
  back on every save, and the engine copied it into the notification address. So saving a display
  name or a disable moved where security notices go, or filled a missing address from the
  directory. The engine no longer does that. The page now shows a Notification address field,
  pre-filled with the stored value, and a hidden copy of that value. The route sends the address
  only when the administrator changed it from what the page showed, so an unrelated save moves
  nothing, and a page left open cannot undo another administrator's change. Emptying the field is
  refused with an error, because the address cannot be cleared. A new value moves it and notifies
  the old address. **Requires an engine whose `UserUpdateRequest` carries `notify_email`**, which
  moved the engine UI seam. An older engine's model refuses the key, so every address change would
  fail as "invalid input". This console refuses that engine at startup with `UiSeamMismatch`
  instead.
- **The notification-address page suggests the address already on the account** (`BACKLOG #1139`).
  Engine PR 1522 added `/ui/account/notify-address`, where an account with no notification address
  is confined while the engine sends security notices. Its input now starts with the account's
  profile address, `users.email`, when that passes the same checks as a submitted address. On a
  directory account that is the last `mail` the directory supplied. A line under the input names
  the source and asks the holder to change it if it is not theirs. A pre-filled input is not
  focused on load. Opening the page writes nothing; the address is set only when the holder
  submits the form. Only a pure-ASCII address with no Punycode (`xn--`) domain label is suggested.
  So a directory writer cannot pre-fill a lookalike built from non-ASCII letters, such as a Cyrillic
  `a`. An all-ASCII lookalike such as `examp1e.org` is still offered, and the line under the input
  is what asks the holder to check it. The submit still accepts what it did.
  **Requires an engine with `AuthService.suggested_notify_email`**, which moved the engine UI seam
  again. An engine at PR 1522 lacks that method and ships the older seam, so this console refuses
  it at startup with `UiSeamMismatch` rather than failing on the page.
- **Ending a session or enrolling a factor from an MFA-pending session now needs the existing
  factor first, on an account that has one** (`BACKLOG #1951`, PR 1469).
  `require_ui_reauth_only_action` skips the MFA check, so that an account with no factor can still
  enrol one and end its own sessions. It guards `POST /ui/account/sessions/{session_id}/revoke`,
  `POST /ui/account/sessions/revoke-others`, `POST /ui/account/mfa/enroll`,
  `POST /ui/account/mfa/verify` and `POST /ui/account/webauthn/enroll`. For an account with a TOTP
  factor or a passkey, it now refuses a pending session itself. It writes an
  `auth.mfa_denied` audit row and redirects to `/ui/reauth`, which asks for the second factor as
  well as the password. Console 0.3.0's gate left this to its step-up check. That check covered
  the three enrol routes, wrote no audit row, and did not cover the two session routes. An account
  with no factor is unaffected. Other routes also skip the MFA gate, and this change does not
  cover them. At least `POST /ui/account/webauthn/verify`, `GET /ui/account/mfa/confirm` and
  `/ui/account/password` are among them. **The session-route half needs the engine side of the
  same PR.** That side adds `session_terminate` to the actions `AuthService` refuses to a pending
  session; engine 0.4.0 does not refuse it. The seam digest does not record that behaviour. On
  `main`, PR 1469 merged before the seam moved, so an engine released from `main` with this
  console's seam carries both halves.

### Notes
- **pip no longer leaves this console beside an older engine.** The package declares
  `messagefoundry>=0.5.0`, a floor with no ceiling (`RELEASE.md` step 2). Console 0.3.0 and earlier
  declared a bare `messagefoundry`, so pip installed them beside any engine. Beside an engine older
  than 0.5.0, pip now upgrades the engine, and an unpinned upgrade takes the newest release, whose
  seam may differ. The seam check at engine startup refuses such a pair. Pin both:
  `messagefoundry==0.5.0` with `messagefoundry-webconsole==0.4.0`.
- **Not every `/ui` change needs a console change.** PR 1432 touched only a console test fixture,
  yet the console's OIDC sign-in now needs the IdP's `auth_time` claim (`BACKLOG #296`). That rule
  lives in the engine, and the engine's own `CHANGELOG.md` records it. Read that file too for
  engine changes that reach `/ui`.

## [0.3.0] — 2026-09-23 — Early Access

**Requires engine 0.4.0. Supported engine UI seam: `75c4117d21fd0b98`**, the value engine 0.4.0
ships as `messagefoundry.api._ui_seam.ENGINE_UI_SEAM`. With the console on, any other engine refuses
to start, and that includes every 0.3.x engine. A 0.3.x engine never reaches `UiSeamMismatch`: it
fails while importing this console and reports the console as not installed. Console 0.2.15 does
not work with engine 0.4.0 either, so upgrade the two together.

### Added
- **High Availability page** (BACKLOG #1495, ADR 0056). `/ui/cluster`, under Monitoring, renders
  cluster membership, each node's state and the leadership lease from whichever node serves it, and
  refreshes every 5 seconds. It carries one control: a planned stepdown of the node serving it, behind
  a step-up confirm page, plus a separate forced drain for the last promotable node. Each refusal the
  engine returns (400, 409, 412, 503) gets its own guidance. It renders no VIP owner, because the
  engine binds no address.

### Changed
- **The engine UI seam moved for the `/ui` PHI serve-hop refusal** (BACKLOG #1738): `_auth.py` now
  imports `api.security.enforce_phi_read_hop`, and seam discovery derives the console's security
  surface from those import statements, so the import alone moves the digest. Same one-value
  `SUPPORTED_ENGINE_SEAMS` rule as 0.2.15 (BACKLOG #279).
- **The engine UI seam moved for the High Availability page** (BACKLOG #1495): `CoreHandlers` gained
  `cluster_stepdown`, and the console now constructs `ClusterStepdownRequest`. Same one-value
  `SUPPORTED_ENGINE_SEAMS` rule as 0.2.15 (BACKLOG #279).

### Security
- **The console upload POST now carries the step-up its JSON twin has** (BACKLOG #1739).
  `POST /ui/uploaded-logs/upload` was plain `require_ui(files:upload)` while `POST /uploads` is
  `require_step_up`, so on a deployed instance a stolen cookie session past its step-up window could
  write PHI at rest through the console that the JSON API would have refused. It is now
  `require_ui_step_up(files:upload)` -- the shared session window, matching the twin, not a
  per-action grant. **Operator-visible change:** the upload **form** moved from
  `GET /ui/uploaded-logs/upload` to `GET /ui/uploaded-logs/upload-form` and is step-up-gated and
  registered as the POST's unlock continuation; the POST keeps its path. A stale window now answers
  the upload with `303` to `/ui/reauth`, and after re-authentication the operator lands back on the
  empty form and **re-picks the file** -- the multipart body does not survive the redirect, exactly
  as a typed password does not on `POST /ui/users`. The link on the uploaded-logs list page points
  at the new form path. **No engine UI seam change:** the route reuses `core.upload_file` and the
  existing `require_ui_step_up` gate.
- **The `/ui` PHI routes now take the ADR 0092 serve-hop refusal** (BACKLOG #1738).
  `enforce_phi_read_hop` is folded into the JSON plane's `require_phi_read`, but the console reaches
  `get_message` / `list_messages` / `list_dead_letters` / `download_attachment` **in-process**, which
  skips that `Depends` -- and `require_ui(..., phi=True)` re-applied the permission and the per-actor
  PHI-read budget without it. On a deployed production-PHI instance whose serve hop is neither
  loopback, nor in-process TLS, nor a declared TLS-terminating proxy, the JSON API would have refused
  a PHI read while `/ui` served the same body. **Operator-visible change:** on such an instance the
  six PHI browse routes (`GET /ui/messages`, `/ui/messages/{id}`, `/ui/messages/{id}/parse-tree`,
  `/ui/messages/{id}/attachments/{attachment_id}`, `/ui/dead-letters`, `/ui/messages/{id}/edit`) plus
  `POST /ui/messages/{id}/edit-resend` now return `403` with a PHI-free message naming the posture;
  every other console route is untouched. The refusal lands **below** the session check, so an
  unauthenticated visitor still gets the login redirect rather than a 403 disclosing the posture, and
  **above** the budget, so a read that will not be served spends no quota.
- **The message editor now requires `messages:view_raw` alongside `messages:edit`** (BACKLOG #324).
  `GET /ui/messages/{id}/edit` and `POST /ui/messages/{id}/edit-resend` gated on `messages:edit`
  alone, but the editor *displays* the body it edits (the textarea plus the pristine `data-original`
  copy behind Revert) and the POST's rejection arm re-renders that pristine copy — so a custom role
  holding `messages:edit` without `messages:view_raw` would have read raw PHI here on a deployed
  instance. Both verbs now fail closed on **either** permission. **Operator-visible change:** such a
  role gets `403` on the editor (it can still resubmit through the JSON API); no built-in role is
  affected, since `ADMINISTRATOR` and `OPERATOR` grant both. Both verbs additionally charge the
  per-actor PHI-read budget now, so either can return `429` + `Retry-After` under automation.
- **The two content-search step-up GET routes now charge the per-actor PHI-read budget on their
  short-circuit renders** (BACKLOG #1025). `GET /ui/messages/search` and `GET /ui/messages/search/layered`
  already charged the budget when they ran a real search — the reused engine handlers
  (`search_messages` / `layered_search`) pace it in their own body — but the bare-form and no-preset
  re-renders return *before* reaching those handlers, so on a deployed instance those render paths
  would have skipped the per-actor read budget. Each now charges `enforce_phi_read_pacing` **inline on
  its short-circuit branch only**, so the render spends a token and the route can return `429` +
  `Retry-After` under automation, **without** double-charging the real-search path (a gate-level
  `phi=`, which runs on every request, would have spent the bucket twice whenever a criterion was
  supplied). `GET /ui/uploaded-logs/file/{file_id}`, named alongside them in the original report, was
  found already paced by its own handler (`browse_uploaded_file`) on every call — it has no
  short-circuit — and is deliberately left unchanged; a charge there would double-count the same
  budget. **No engine UI seam change:** the charge reuses the existing `enforce_phi_read_pacing` helper
  the reused handlers already call.

### Notes
- **pip does not stop an unmatched pair.** The package still declares a bare `messagefoundry`
  dependency with no version range. So an install of console 0.3.0 beside any engine succeeds, and
  the seam check at engine startup is what refuses the pair. Pin both: `messagefoundry==0.4.0` with
  `messagefoundry-webconsole==0.3.0`.
- **This entry is not the full list of changes since 0.2.15.** It holds what was recorded here while
  0.3.0 was in development. The complete set is the git history of `messagefoundry_webconsole/` and
  `packaging/messagefoundry-webconsole/` between the `webconsole-v0.2.15` and `webconsole-v0.3.0`
  tags.

## [0.2.15] — 2026-07-06 — Early Access

Initial release of the web console as a standalone distribution. **Supported engine UI seam: `15`.**
This entry was written on 2026-07-06, but the wheel was built from the `webconsole-v0.2.15` tag and
published on 2026-07-29, from later code. That wheel accepts seam `15` only, and it carries the KPI
headline and the one-value seam rule below. Until 0.3.0 was cut, this line said seam `1`, and those
two items sat under Unreleased.

### Added
- **Extracted the `/ui` browser ops console into a separate, same-origin mounted package** (Option B,
  [ADR 0065](../../docs/adr/0065-web-ops-dashboard.md)). The console — page rendering (the autoescape
  HTML builder + nav registry), the confined `mf_session` cookie auth, the write-action registry, and
  every `/ui` route — moved out of the in-engine `messagefoundry/api/webui/` tree into this distribution
  (import `messagefoundry_webconsole`). The engine mounts it in-process via a single
  `mount_ui(app, deps)` call from `create_app`'s `serve_ui` tail; the `/ui` routes reach the reused JSON
  handlers through the typed `UiDeps` bundle the engine injects, so the single audited PHI path,
  per-channel RBAC, and summary redaction are reused verbatim.
- **`ENGINE_UI_SEAM` version handshake.** `SUPPORTED_ENGINE_SEAMS` + `assert_engine_seam` refuse an
  out-of-range engine at startup with a clear `UiSeamMismatch` (called before the engine builds the deps
  bundle, so a shape skew never surfaces as a raw `TypeError`). Backed by the engine-repo contract
  snapshot gate (`scripts/webconsole_seam_snapshot.py` + `tests/golden/webconsole_seam.snapshot`).
- **Independent version root.** Own `__version__`, changelog, and PyPI cadence (the departure from the
  lockstep `messagefoundry-harness`). It was meant to depend on the engine through a PEP 508 compat
  range. The published wheel declares a bare `messagefoundry` dependency instead; this line claimed
  the range until 0.3.0 was cut.
- **Own test suite + pytest config** (`packaging/messagefoundry-webconsole/tests/`) with
  `asyncio_mode = "auto"` + session loop scopes, so the relocated bare-`async def` ASGI/security tests
  actually run.
- **Engine-wide KPI headline on the status page** (BACKLOG #93). The status page now renders the
  top-line roll-up the engine surfaces on `/status` as `SystemStatus.kpis`: combined inbound+outbound
  endpoint count (running/stopped), total messages, and an engine-wide msg/s rate. Metadata only, no
  PHI.

### Changed
- **The engine UI seam moved** (`SystemStatus` gained the additive `kpis` field, so the contract
  surface changed). `SUPPORTED_ENGINE_SEAMS` holds the one new value, so this console build refuses
  any engine but the one it was built against -- including an engine one contract behind, whatever
  defaults its DTOs carry (BACKLOG #279).

### Unchanged (by design)
- A plain `pip install messagefoundry` stays **byte-identical**: with the console absent, the JSON API
  is unchanged; `serve_ui=true` without the console fails loud at startup. This line said `serve_ui`
  was default-off until 0.3.0 was cut; the engine at the `webconsole-v0.2.15` tag already had it on.
- The same-origin security model is **unchanged** — the `/ui`-confined `SameSite=Strict` cookie, the
  `Origin`/`Sec-Fetch-Site` CSRF check, step-up re-auth, the CSWSH `Origin == Host` WS check, and
  dual-control all moved verbatim.

### Notes
- This extraction decouples **development, test, and release** — **not deploy**: the package is
  co-installed in the engine venv and a new console build still requires an engine **restart**. See
  [`docs/WEBCONSOLE-PACKAGE.md` §5](../../docs/WEBCONSOLE-PACKAGE.md).
- Publishing this wheel to PyPI is a separate owner step (re-add the engine `[webconsole]` extra, set the
  compat ranges, re-lock, add the release job) — see [`RELEASE.md`](RELEASE.md). It was not wired
  when this entry was written; the `release-webconsole` job published this wheel on 2026-07-29.

[Unreleased]: https://github.com/MEFORORG/MessageFoundry/compare/webconsole-v0.5.3...HEAD
[0.5.3]: https://github.com/MEFORORG/MessageFoundry/releases/tag/webconsole-v0.5.3
[0.5.0]: https://github.com/MEFORORG/MessageFoundry/releases/tag/webconsole-v0.5.0
[0.4.0]: https://github.com/MEFORORG/MessageFoundry/releases/tag/webconsole-v0.4.0
[0.3.0]: https://github.com/MEFORORG/MessageFoundry/releases/tag/webconsole-v0.3.0
[0.2.15]: https://github.com/MEFORORG/MessageFoundry/releases/tag/webconsole-v0.2.15
