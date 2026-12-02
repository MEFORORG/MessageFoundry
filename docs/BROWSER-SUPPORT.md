# Browser support

**When a browser lacks a security feature the console relies on, the product warns you, refuses the
request, or leans on a control that does not need the browser.** Each row on this page says which of
the three applies:

- **Warns.** The page shows a message you can read.
- **Fails closed.** The server refuses the request, or the page does nothing.
- **Named control.** Something that does not depend on the browser does the same job, and the row
  names it.

Where a row has none of the three, the row says so in those words. At least one such case is left:
see [Two configurations turn the warnings off](#two-configurations-turn-the-warnings-off).

It covers the operator UI at `/ui`, the IDE extension's webviews, and at least these engine routes
outside `/ui` that a browser reaches:

- **The `/ws/stats` WebSocket.** The console's dashboard opens it with the session cookie. The server
  checks the handshake's `Origin` header before it accepts the socket.
- **The API documentation pages**, served only when you set `[api].expose_docs = true`. They are off
  by default. See [the engine's API pages](#the-engines-api-pages-load-third-party-scripts) below.
- **The client-network denial page**, served in place of any route when
  `[security].allowed_client_networks` refuses your address. See
  [the denial page](#the-client-network-denial-page-needs-no-browser-feature) below.

The engine's other routes serve programs, mostly with JSON. This page makes no claim about what a
browser does with them.

> **Where this comes from.** Every row below was read from the shipped code, or measured where the
> text says so. Two tests in the console package check parts of it on every run, and only those parts:
>
> - `test_ui_csp_canary.py` fails if the two tables under "What each absence does" stop naming a
>   response header, a `window.<Feature>` detect or a session-cookie attribute the code uses. It
>   fails too if [the version table](#supported-browser-versions) has no row for one of those, or
>   names neither as a row nor in its list of other directives a directive of the console's or the
>   attachment download's policy, if it has no row for the in-page referrer tag or the two passkey
>   options, if two rows are for one feature, if a row names no dataset entry, if a row leaves the
>   floor without a reason the page states, if a cell with no version is added or removed, or if a
>   browser's floor, its `Set by` column or its last column stops matching the rows.
> - `test_browser_support_doc.py` fails if a `Sec-Fetch-*` or `Origin` header it finds read in the
>   console's code, or in the engine's WebSocket check, has no row in the request-header table or
>   in the version table, if a row's
>   **Allowed** or **Refused** verdict stops matching what the code does without that header, if
>   the opt-out cookie names or the HSTS conditions change, or if the list of IDE webviews or the
>   one with a host-side startup check changes. It also fails if an IDE panel stops carrying the two
>   banners quoted below, if their wording here drifts from the code, if the denial page's header
>   or policy changes, or if FastAPI's API pages gain or lose a no-JavaScript message.
>
> Nothing checks the middle column of the request-header table, the API pages' list of what they
> load, or the IDE table's description of each panel. Those were read or measured when written.
> Nothing checks a version number in the version table against its source either. Each was read
> from the dataset its row names, at the version the table names, when written.

---

## One feature decides whether the console works: CSP nonce sources

The console serves a per-response Content-Security-Policy of the form
`script-src 'nonce-<random>' 'strict-dynamic'`. There is no host allowlist. A script the page
itself carries, inline or loaded from a file, runs only by carrying the nonce. In a browser that
understands `'strict-dynamic'`, a script that an already running script adds to the page runs
without one. A
browser that enforces CSP but does not understand a `'nonce-...'` source therefore has no valid script
source, and blocks every script on the page.

That is the one case where you lose real function, so the console detects it without needing any
script to run. The banner is rendered by the server and is visible by default. A script removes it
from view, so it only stays up when scripts really are blocked:

> This browser is not running the console's scripts: Content-Security-Policy nonce sources are
> unsupported or JavaScript is disabled. Client-side protections [...] are NOT active. Server-side
> session expiry, permissions and auditing still apply. Use a current browser with JavaScript enabled.

The same banner covers a browser with JavaScript turned off.

**`'strict-dynamic'` is not part of the floor.** It is a CSP Level 3 keyword. A CSP Level 2 browser
does not recognise it, ignores it, and matches the nonce instead, so the console's scripts still run.
Only nonce-source support decides the outcome. The two cases look identical in a smoke test, which is
why the distinction is written down here rather than left to a tester.

### Minimum browser versions are derived from the features, not chosen

Each browser's minimum version is in [Supported browser versions](#supported-browser-versions)
below. Its CSP nonce-source row is the feature this section is about. That row's numbers are
conservative, and one older browser does not get the banner: see note 4 there.

---

## What each absence does

### Detected and warned

The console watches for these four and tells you in the page.

| Feature | What you see when it is missing |
|---|---|
| **HTTPS transport** (`window.isSecureContext`) | A banner: the console is not served over HTTPS, so secure cookies, COOP and CSP nonces are degraded. Correctly silent on `http://127.0.0.1`, which browsers already treat as a secure context. |
| **CSP enforcement** | A banner: this browser does not enforce Content-Security-Policy, so script-injection defenses are not being applied. The console proves this by loading one script that a conforming browser must refuse. |
| **CSP nonce sources / script execution** | The server-rendered banner quoted above. |
| **WebAuthn passkeys** (`window.PublicKeyCredential`) | The passkey button is disabled and the line beside it reads "This browser does not support passkeys." An account with no factor yet can still enroll TOTP here, and an account that also holds TOTP can still finish MFA with a TOTP code. Some accounts hold a passkey and no TOTP, at least a directory account, a local account outside `[security].require_mfa`, and a local account whose first factor was a discoverable passkey ([the order](SECURITY.md#webauthn-passkeys-wp-14b-adr-0068)). If the engine asks such an account for its factor, it cannot answer in this browser. It cannot enroll TOTP until it does, so use a browser that supports passkeys, or ask an administrator to reset its MFA. |

### Degrades silently, with a control that still holds

No browser interface reports whether these took effect, so the console cannot warn you. Each one is
paired with a control that does not depend on the browser.

| Feature | What you lose | What still protects you |
|---|---|---|
| `Cross-Origin-Opener-Policy` | Process isolation for the console's browsing context. | `/ui` opens no cross-origin window and embeds no cross-origin content. The CSP's `frame-ancestors 'none'` still blocks framing. |
| `Cross-Origin-Resource-Policy` | A cross-origin read block on console resources. | `/ui` serves no resource meant to be embedded elsewhere. |
| `Reporting-Endpoints` | Delivery of CSP violation reports on the modern route. | Telemetry only, never a control. The legacy `report-uri` directive goes out alongside it, so most such browsers still deliver reports. |
| `Clear-Site-Data` | Clearing the cache when a session ends. Some browsers apply the `"cache"` value only in part, and some versions not at all: see [the version table](#supported-browser-versions). | The session is revoked on the server, the cookie is deleted, every `/ui` page is `Cache-Control: no-store`, and the idle-logoff script blanks the page before it navigates away. |
| `Cache-Control: no-store` | Cache and back-button suppression for console pages and PHI responses. | `Clear-Site-Data` on session end, the page blanking above, and the server refusing every request a restored page would make. |
| `X-Content-Type-Options` | MIME-sniffing suppression. | The `/ui` static mount serves only `.css` and `.js`, from one fixed directory, with correct types. The one `/ui` route that serves stored message content as a file, the attachment download, also carries `Content-Disposition: attachment` and a sandbox policy (see its row below). |
| `X-Frame-Options` | The legacy framing block. | Pure redundancy. `frame-ancestors 'none'` in the CSP is the modern control, and any browser that honours the nonce CSP honours it. |
| `Referrer-Policy` | Referrer suppression via the header. | The same policy is carried in the page itself by a `<meta name="referrer">` tag, and `/ui` URLs carry no operator-typed search term and link off-site nowhere. |
| `Strict-Transport-Security` | The browser's own downgrade protection. The engine sends it only when you supplied a certificate chain or declared a TLS terminator. It is absent on the engine's minted self-signed certificate, which is the shipped default, and on any IP-literal host such as `127.0.0.1`. RFC 6797 tells a browser to ignore it in both places anyway. | The engine's own listener speaks only TLS unless `[api].tls_terminated_upstream` declares a proxy in front of it. Behind such a proxy, redirecting cleartext to HTTPS is the proxy's job, and nothing in the engine checks that it does. The insecure-connection banner above makes a cleartext hop visible in the page. |
| Session cookie `__Host-` prefix (`__Secure-` under the opt-out below), `Secure`, `HttpOnly` | Prefix and transport binding on the session cookie. | `HttpOnly` is what makes these invisible to a page script in the first place. They are only ever set where a browser will honour them, session termination is server-side, and every state-changing `/ui` POST carries a server-side `Sec-Fetch-Site` / `Origin` check. |
| Session cookie `SameSite=Strict` | The browser's own cross-site request block. | That same server-side `Sec-Fetch-Site` / `Origin` check, on every state-changing `/ui` POST including login and logout. A browser that ignores `SameSite` still cannot be driven cross-site: a state-changing request that carries neither header **fails closed** with a 403, as the request-header table below says. |
| `sandbox` in the attachment download's `Content-Security-Policy` | On `/ui/messages/<id>/attachments/<id>`, the engine serves the file under `default-src 'none'; sandbox; frame-ancestors 'none'; base-uri 'none'`. A browser that ignores `sandbox` no longer puts the file in a unique, script-less origin of its own. | The response is always `Content-Disposition: attachment`, so the browser saves the file rather than showing it. Its declared type is an allow-listed inert type (PDF, image, plain text, JSON, DICOM) or `application/octet-stream`, and `nosniff` applies. The same policy's `default-src 'none'` still blocks every script in a browser that enforces CSP at all. Only a browser that ignored `sandbox`, `Content-Disposition` and `default-src` together would open the file in the console's origin, and nothing would warn you. |

### Request headers the browser sends

These are not features the console can detect. The server reads them on each request, and each row
says what the server does when the header is missing. "Allowed" means the request goes through
unchecked by that rule.

| Header | What the server does with it | When the browser does not send it |
|---|---|---|
| `Sec-Fetch-Site` | On every `/ui` request, static files included, a value of `cross-site` or `same-site` is refused with a 403. The one exception is a safe top-level navigation, defined by the next three rows. Lines that carry different values are refused with a 403 on every `/ui` request, with no exception; a browser sends one line. Every state-changing `/ui` POST refuses those two values again, and refuses any other non-empty value that is not exactly `same-origin` or `none`. Only those two let the POST through on this header alone. The rule for one line of each header, by method, is the table in the `assert_same_origin` docstring (`messagefoundry_webconsole/_auth.py`), which a test drives row by row and which also names what the table does not cover. | **Allowed** by the middleware, which passes the request. A page read then rests on the `SameSite=Strict` session cookie. A state-changing POST does not get through on this alone: the `Origin` check below takes over, and it refuses a POST that carries neither header. |
| `Sec-Fetch-Mode` | A `cross-site` or `same-site` request passes only as a `navigate` GET or HEAD. The Kerberos and OIDC sign-in routes also reject, and audit, any mode other than `navigate`. Lines that carry different values are refused with a 403; a browser sends one line. Where the middleware refused such a request before this rule, judging the last line of each header, it refuses it at once. Any other such request goes on to its route. A sign-in route answers it as it did then where it answers before reading this header, which can be a page such as the Kerberos challenge, and otherwise refuses it with a 403, after the audit row the `Sec-Fetch-Mode` sign-in row of `docs/SECURITY.md` names, where that row says one is written. Any other route refuses it with a 403 at the same-origin check, unless it refuses the request for a reason of its own first, or, on at least `POST /ui/login`, `POST /ui/mfa`, the re-authentication POSTs and the second-factor gate, after the audit row it wrote before this rule; a session such a sign-in or re-authentication handed over is ended first. The middleware answers with the same 403 any response other than a 403, and any fault, from a route given such a request. | **Refused** by the middleware, which judges a missing one only after `Sec-Fetch-Site` said `cross-site` or `same-site`. The sign-in routes allow a request without it. |
| `Sec-Fetch-Dest` | That navigation must be for a `document`. This refuses cross-site framing before anything is served. Lines that carry different values are refused with a 403, where and when the `Sec-Fetch-Mode` row says; a browser sends one line. | **Refused**, and a missing one is judged only after `Sec-Fetch-Site` said `cross-site` or `same-site`. |
| `Sec-Fetch-User` | A `same-site` navigation must carry `?1`, meaning the user started it with a click or a key. A `cross-site` one is not asked for it, so an identity provider's redirect back to the console still works when the provider is on another site; one on the same site is refused whenever the browser does not send `?1`, as [Federated sign-in and form-action](#federated-sign-in-and-form-action) says. Lines that carry different values are refused with a 403, where and when the `Sec-Fetch-Mode` row says; a browser sends one line. | **Refused**, and a missing one is judged only for a `same-site` navigation. |
| `Origin` on a form POST | On a POST, read only when `Sec-Fetch-Site` is missing or empty; on a GET that runs this check, also when it is any value other than the four the Fetch Metadata standard defines. It must equal `[security].web_console_public_address` when that is set, or else the request's `Host`. Behind a proxy in front of a loopback bind with no public address set, nothing matches and the POST is refused. Where it is read, lines that carry different values are refused with a 403; a browser sends one line. On at least `POST /ui/login`, `POST /ui/mfa`, `POST /ui/reauth`, `POST /ui/reauth/webauthn`, `POST /ui/reauth/oidc`, the federated sign-in start, a pending session's write that its route's own pending check refuses (the general second-factor gate runs first and sends a pending session to `/ui/mfa` with a 303, as before this rule), and a write refused because the session is presented from a new address, a request whose first line alone would pass is refused after the audit row it earned before this rule, and a session the sign-in, second-factor check or re-authentication handed over is ended first. | **Refused.** A state-changing `/ui` request that carries neither `Sec-Fetch-Site` nor `Origin` **fails closed** with a 403 that says so, and nothing is changed. That covers the sign-in POST, which has no session cookie yet for `SameSite=Strict` to withhold, and sign-out. A browser that sends neither header on its own form POST cannot sign in. **Three sign-in GETs are deliberately not blocked for missing fetch metadata**, under owner rulings R4 and R4b of 2026-09-28: `GET /ui/sso`, `GET /ui/oidc/callback`, and `GET /ui/oidc/start` when its "leaving this site" page is skipped. The first two never run this check. The third runs it as a GET, and a GET that carries neither header goes on to the identity provider; the GET rows of the docstring table named in the `Sec-Fetch-Site` row above say the rest. Not measured in a real browser: the console sends `Referrer-Policy: no-referrer`, and the Fetch standard then has a browser send `Origin: null` on a form POST, which this check refuses as a mismatch. Measured against the code, not a browser: a POST with no `Sec-Fetch-Site` and `Origin: null` was already refused before this rule existed, so nothing is new for a browser that sends `Origin` and no `Sec-Fetch-Site`. The rule is new only for a browser that sends neither header on its own form POST, and whether such a browser can run the console at all is unmeasured. If one exists and Kerberos or federated sign-in is on, one of those three GETs could still give it a session whose writes are refused, sign-out included; that session would end at least by expiry or by an administrator revoking it. At least one `/ui` POST is outside this rule, the CSP report sink `/ui/csp-report`: it reads `Sec-Fetch-Site` only, because a browser's reporting agent sends no fetch metadata, and it changes nothing. |
| `Origin` on the `/ws/stats` WebSocket handshake | The console's cookie handshake must come from the console's own origin, by the same rule as a form POST, or it is refused. The engine's own handshake path accepts a browser `Origin` only if `[api].ws_allowed_origins` lists it, and that list is empty by default. | **Allowed** by the `Origin` rule. A handshake with no `Origin` is treated as a program's, and the next check wants an `Authorization` header that a browser cannot set, so a browser still gets no socket. The dashboard then keeps its table current by polling over HTTP, and its queue-count line stays empty. Only an app built with authentication explicitly turned off, an embedding or development case, accepts the handshake. |

---

## Supported browser versions

**Each minimum version here is derived from the features this page names.** Every row is one
browser feature the console uses, with the desktop version of each browser from which it supports
the feature, by the rule under [Where the numbers come from](#where-the-numbers-come-from), and the
dataset entry the number was read from. A browser's floor is the latest version in its column, over
the rows that count toward it. No number was chosen to match what already works.

**Nothing enforces these versions.** The console does not read a browser's version and refuses no
browser for being older. A browser below its floor gets, for each feature it lacks, what that
feature's row in the tables above says. At least these rows that count toward the floor have no row
there, and the notes say what each costs: CSP `frame-ancestors`, `<meta name="referrer">`, and the
two passkey options.

### The floor

| Browser | Supported from | Set by | No version fully supports, or not verified |
|---|---|---|---|
| Chrome | 89 | Passkey option `residentKey: "required"`. Passkey extension `credProps`. | `Clear-Site-Data` with `"cache"` (note 3). Session cookie `Secure` (not verified). |
| Edge | 89 | Passkey option `residentKey: "required"`. Passkey extension `credProps`. | `Clear-Site-Data` with `"cache"` (note 3). Session cookie `Secure` (not verified). |
| Firefox | 138 | `Clear-Site-Data` with `"cache"`. | Session cookie `Secure` (not verified). |
| Safari | 17 | `Clear-Site-Data` with `"cache"`. | Passkey option `residentKey: "required"` (note 6). Passkey extension `credProps` (note 6). Session cookie `Secure` (not verified). `Sec-Fetch-User`. |

So a floor is the first version that has every counted feature the browser's current releases
have. It is not the version the console needs to work, which is the CSP nonce-source row. A
feature in the last column does not raise the floor: either no version of that browser meets it,
or neither dataset gives a number for it. Its row in the tables above, or its note, says what holds
without it. At least two of them change what a user sees. Safari sends no `Sec-Fetch-User`, so under
the `Sec-Fetch-User` row a link into the console from a same-site page, such as another port on the
same host or another subdomain of the same domain, is refused. And in Chrome and Edge the `Clear-Site-Data` value can hang the page for
seconds (note 3). Both were read from the code and the dataset, not measured in a browser.

### Each feature

| Feature the console uses | Chrome | Edge | Firefox | Safari | Counts toward the floor | Source |
|---|---|---|---|---|---|---|
| CSP nonce sources (`'nonce-...'` in `script-src`) | 40 | 79 | 45 | 10 | yes | caniuse `contentsecuritypolicy2` (note 4) |
| `Content-Security-Policy`, enforced at all | 25 | 14 | 23 | 7 | yes | BCD `http.headers.Content-Security-Policy` |
| CSP `frame-ancestors` | 40 | 15 | 58 | 10 | yes | BCD `http.headers.Content-Security-Policy.frame-ancestors` (note 5) |
| CSP `sandbox`, on the attachment download | 25 | 14 | 50 | 7 | yes | BCD `http.headers.Content-Security-Policy.sandbox` |
| CSP `'strict-dynamic'` | 52 | 79 | 52 | 15.4 | no: a browser without it ignores it and matches the nonce, as the floor section above says | BCD `http.headers.Content-Security-Policy.strict-dynamic` |
| CSP `report-uri` | 25 | 14 | 23 | 7 | no: reporting is telemetry, never a control | BCD `http.headers.Content-Security-Policy.report-uri` |
| CSP `report-to` | 70 | 79 | 149 | 16.4 | no: reporting is telemetry, never a control | BCD `http.headers.Content-Security-Policy.report-to` |
| `Reporting-Endpoints` | 96 | 96 | 130 | 16.4 | no: reporting is telemetry, never a control | BCD `http.headers.Reporting-Endpoints` |
| `Cross-Origin-Opener-Policy` | 83 | 83 | 79 | 15.2 | yes | BCD `http.headers.Cross-Origin-Opener-Policy` |
| `Cross-Origin-Resource-Policy` | 73 | 79 | 74 | 12 | yes | BCD `http.headers.Cross-Origin-Resource-Policy` |
| `Clear-Site-Data` with `"cache"` | none | none | 138 | 17 | yes | BCD `http.headers.Clear-Site-Data.cache` (note 3) |
| `Cache-Control: no-store` | 1 | 12 | 1 | 1 | yes | BCD `http.headers.Cache-Control` |
| `Referrer-Policy` | 56 | 79 | 50 | 11.1 | yes | BCD `http.headers.Referrer-Policy` |
| `<meta name="referrer">` | 17 | 79 | 36 | 11.1 | yes | BCD `html.elements.meta.name.referrer` (note 7) |
| `X-Content-Type-Options` | 64 | 12 | 50 | 11 | yes | BCD `http.headers.X-Content-Type-Options` |
| `X-Frame-Options: DENY` | 4 | 12 | 4 | 4 | yes | BCD `http.headers.X-Frame-Options.DENY` |
| `Strict-Transport-Security` | 4 | 12 | 4 | 7 | yes | BCD `http.headers.Strict-Transport-Security` |
| Session cookie `HttpOnly` | 1 | 12 | 3 | 5 | yes | BCD `http.headers.Set-Cookie.HttpOnly` |
| Session cookie `Secure` | not verified | not verified | not verified | not verified | yes | BCD has no entry for this attribute |
| Session cookie `__Host-` prefix | 49 | 79 | 50 | 13 | yes | BCD `http.headers.Set-Cookie.host_secure_prefixes` |
| Session cookie `SameSite=Strict` | 51 | 16 | 60 | 12 | yes | BCD `http.headers.Set-Cookie.SameSite.Strict` |
| `window.isSecureContext` | 47 | 15 | 49 | 11.1 | yes | BCD `api.isSecureContext` |
| `window.PublicKeyCredential` | 67 | 18 | 60 | 13 | yes | BCD `api.PublicKeyCredential` (note 2) |
| Passkey option `residentKey: "required"` | 89 | 89 | 114 | none | yes | BCD `api.CredentialsContainer.create.publicKey_option.residentKey` (note 6) |
| Passkey extension `credProps` | 89 | 89 | 119 | none | yes | BCD `api.CredentialsContainer.create.publicKey_option.extensions.credProps` (note 6) |
| `Sec-Fetch-Site` | 76 | 79 | 90 | 16.4 | yes | BCD `http.headers.Sec-Fetch-Site` |
| `Sec-Fetch-Mode` | 76 | 79 | 90 | 16.4 | yes | BCD `http.headers.Sec-Fetch-Mode` |
| `Sec-Fetch-Dest` | 80 | 80 | 90 | 16.4 | yes | BCD `http.headers.Sec-Fetch-Dest` |
| `Sec-Fetch-User` | 76 | 79 | 90 | none | yes | BCD `http.headers.Sec-Fetch-User` |
| `Origin` on a form POST | 1 | 79 | 70 | 1 | yes | BCD `http.headers.Origin` (note 1) |

The console's and the attachment download's policies have other directives: `default-src`,
`script-src`, `style-src`, `img-src`, `connect-src`, `font-src`, `base-uri`, `form-action` and
`object-src`. Each directive's own entry was read in the same dataset, and none has a later version
than its browser's floor, so none has a row.

### Federated sign-in and form-action

BCD also records, under `form-action`, that Chrome, Edge and Safari apply it to the redirect that
follows a form submission, and that Firefox does not. So at least the two console forms that lead to the
identity provider, the "leaving this site" page's form (`POST /ui/oidc/start`) and the step-up form
(`POST /ui/reauth/oidc`), are not answered with a redirect there. Each is answered with a page that
navigates to the identity provider by meta refresh, with a Continue link as the fallback, and so is
`GET /ui/oidc/start` when it skips that page. A meta refresh is not a form submission, so the
console's `form-action 'self'` does not govern it, and the policy names no identity provider. The
redirect these forms answered with before was measured blocked in headless Edge 157. No browser
measurement of the page that replaced it is recorded.

Read from the code and not measured: where the identity provider is on the same site as the
console, such as another subdomain of the same domain, its redirect back to `/ui/oidc/callback` is
a same-site navigation, so the `Sec-Fetch-User` row applies to it. Safari is then refused on every
federated sign-in, and every browser that sends fetch metadata is refused when the identity
provider signs the user in without a click.

### Where the numbers come from

- **BCD** is MDN's browser-compat-data, the npm package `@mdn/browser-compat-data` at version
  **8.1.9**, published 2026-11-12. A cell is the `version_added` of the browser's open support
  statement, one with no `version_removed`, that carries no flag, prefix, alternative name or
  partial-implementation mark. **none** means BCD records no such statement.
- **caniuse** is the npm package `caniuse-db` at version **1.0.30001826**, published 2026-11-11.
  It is used for one row only. BCD 8.1.9 has no entry for a `'nonce-...'` source in `script-src`.
  Its `html.global_attributes.nonce` entry is the HTML attribute, and its versions record when a
  browser hides the nonce from page content, which is a different property.
- An Edge number below 79 is the older EdgeHTML-based Edge.
- **not verified** means neither dataset has an entry for the feature, so no number is given.

Notes:

1. Firefox before 70 and Edge 12 to 18 did not send `Origin` on a POST. BCD marks those versions
   partial, so they do not count.
2. BCD's note on the Firefox statement says it supports USB U2F tokens only. The statement is not
   marked partial, so it counts.
3. BCD marks every Chrome and Edge statement it has for this value partial. Its notes say some
   requests may still be served from the cache until the tab is reloaded, and that the value can
   cause seconds-long hangs. The console sends it at least on the sign-in redirect for a request
   with no live session, on sign-out, and on the sign-in page shown after a session ends. Firefox applied it from 63 to 93, dropped it in 94, and applied it again from 138.
4. The caniuse feature is CSP Level 2 as a whole, whose description names nonce sources. The cell
   is the first version caniuse marks fully supported, which can be later than nonce support
   alone: caniuse marks Chrome 36 to 39 and Firefox 31 to 44 partial for missing directives, not
   for nonces. A browser older than the `Content-Security-Policy` row enforces no
   policy, so it runs every script and shows the CSP-enforcement banner instead. Edge 15 to 18 are
   marked partial because they ignore the nonce on a script loaded from a file. Read from the code
   and not measured: there, the page's inline script runs and hides the scripts-blocked banner,
   while the console's main script is refused, so the console would not work and would not say so.
5. Firefox 33 to 57 are marked partial in BCD, because they ignored `frame-ancestors` in a
   report-only policy. The console sends an enforced policy, but the rule above still counts from
   58. Without `frame-ancestors`, `X-Frame-Options: DENY` still refuses framing.
6. The console asks for a discoverable passkey, with `residentKey` set to `"required"` and the
   older `requireResidentKey` beside it, and asks for `credProps` to learn what was made. BCD
   records `requireResidentKey` from Chrome 89 and Edge 89 only, so it adds no earlier version.
   Where a browser reports no `credProps`, the engine records the passkey as discoverable, because
   that is what the options required. Whether such a passkey answers a sign-in that gives no
   username depends on the authenticator, and that was not measured. BCD records no Safari version
   for either option.
7. Without the tag, the `Referrer-Policy` header still applies.

What this table does not cover: browsers on phones and tablets; the JavaScript language features
the console's scripts use and the CSS features its stylesheet uses, which set no number here; the IDE extension's webviews, whose browser is
VS Code's own (see [below](#the-ide-extensions-webviews)); and the API documentation pages.

---

## Two configurations turn the warnings off

Three of the four detects are emitted only when the console binds a per-response CSP nonce: the
HTTPS banner, the CSP-enforcement banner and the scripts-blocked banner. In two cases it binds none,
and **those three banners disappear from the page**:

1. `MEFOR_WEBCONSOLE_DISABLE_BROWSER_HARDENING` is set. This is the deliberate escape hatch for a
   legacy proxy or browser that cannot tolerate a `__Host-` cookie or a nonce CSP.
2. The console is reached over cleartext on a non-loopback address with no declared TLS terminator.
   `messagefoundry serve` no longer produces this case, because the engine always serves TLS or runs
   behind a declared terminator. Only code that builds the engine's app directly can reach it.

In both cases the console falls back to the engine's static `script-src 'self'` policy, and drops
`Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy` and `Reporting-Endpoints`. The passkey
line still appears, because it lives in the console's main script, which that policy still runs.

**In these two configurations the page does not warn about those three absences.** The server does
not refuse, and nothing on the page tells you that the browser ignores CSP or runs no script. The
server-side controls in the tables above still hold. What each configuration does have:

- The first is a choice you make by setting the variable, and `messagefoundry serve` warns about it.
  At startup it prints a `warning:` line to standard error naming the variable and saying that the
  nonce CSP, COOP and CSP reporting are not emitted for that run. That line does not name the three
  banners: losing the nonce CSP is what removes them. Under the Windows service the line lands in its
  stderr log (`service.err.log`, see [SERVICE.md](SERVICE.md)). It is a warning and nothing more. It
  does not stop the console from starting, and it does not bring the banners back.
- The second cannot be reached through `messagefoundry serve`, and nothing covers it, not even a
  warning. Only code that builds the engine's app itself reaches it, and that code chose its own
  transport.

The cookies differ between the two cases:

| Case | Session cookie | Federated sign-in flow cookie |
|---|---|---|
| The opt-out, over HTTPS (every `messagefoundry serve` posture) | `__Secure-mf_session` | `__Secure-mf_oidc_flow` |
| Any cleartext origin, including case 2 | `mf_session` | `mf_oidc_flow` |

Over HTTPS the opt-out withholds only the `__Host-` prefix. The cookies keep `Secure`, which is all the
`__Secure-` prefix requires. Nothing is left unprotected, but you also get no banner, so do not read a
clean page as evidence that the browser is conforming. If you set the variable, record why.

**The opt-out names can be planted; `__Host-mf_session` cannot (BACKLOG #2454).** A sibling host
could set a `__Secure-mf_session` or `mf_session` copy for the parent domain. Once the console had
set its own cookie, the browser would send two copies, and the console refuses a repeated session cookie with `400`, so every page
would answer `400` until the planted cookie is cleared. No mitigation is built; this is a known
gap, recorded in [SECURITY.md](SECURITY.md).

---

## The engine's API pages load third-party scripts

`[api].expose_docs = true` turns on the routes FastAPI provides for its API documentation: `/docs`
(Swagger UI), `/docs/oauth2-redirect`, `/redoc` (ReDoc) and the `/openapi.json` schema the pages
read. They are off by default and are not part of the console. Measured on 2026-09-28 against
FastAPI 0.141.1, the version this engine locked then, the pages load:

| Page | What it loads |
|---|---|
| `/docs` | Swagger UI's script and stylesheet from `cdn.jsdelivr.net` (`swagger-ui-dist@5`, a floating major version), a favicon from `fastapi.tiangolo.com`, and one inline script. |
| `/docs/oauth2-redirect` | One inline script and nothing from outside the engine. |
| `/redoc` | ReDoc's script from `cdn.jsdelivr.net` (`redoc@2`), a stylesheet from `fonts.googleapis.com`, and the same favicon. |

These URLs are FastAPI's defaults and can change when FastAPI is upgraded.

What that means for a browser:

- **Their only CSP is `frame-ancestors 'none'; base-uri 'none'`.** It blocks framing and `<base>`
  injection and nothing else, so no script source is restricted, and the files carry no integrity
  hash. What runs is whatever those hosts serve that day.
- **They need JavaScript and a route to those hosts, and they fail closed without either.** The
  page then shows no documentation and offers nothing to click. What it tells you differs:
  - `/redoc` with JavaScript off shows FastAPI's own line, "ReDoc requires Javascript to function."
    That is a warning.
  - `/docs` with JavaScript off is a blank page. It has no such line, so nothing tells you why.
  - Either page with JavaScript on and those hosts unreachable is blank too, with no message.

  A blank page here loses the page's own function. The `/openapi.json` schema the pages read is
  served the same way with or without JavaScript, so a blank page hides nothing that a direct
  request would not get. A blank page is still not a warning, and this page does not count it as
  one.
- The engine still sends `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff` and
  `Referrer-Policy: no-referrer` on them, as on every response.

Leave `[api].expose_docs` off unless you need these pages, and never turn it on for an engine that a
browser reaches off the host.

---

## The IDE extension's webviews

The VS Code extension draws its forms and views as webviews. A webview is a page that VS Code renders
with its own built-in browser engine, so the browser here is whichever one your VS Code release
ships. The extension declares `engines.vscode ^1.95.0` and states no separate browser floor.

**Every panel that runs a script warns you when that script has not started.** The panel's page
carries a plain-text banner that shows by itself one second after the page loads, and the panel's own script hides it as soon
as it has the VS Code API. The banner needs no script, no stylesheet and no message from the
extension, so it stays up whenever the script is blocked, fails to load, or stops at that first
step:

> MessageFoundry: this panel's script has not started, so its buttons and fields do nothing. Close
> the panel and open it again. If this message stays, VS Code is not running the panel's script.

Under the banner, the panel shows whatever the extension rendered into it, and every button and
field that talks to the extension does nothing. The table says what that is for each panel.

The banner does not cover a script that starts and fails later. **Only one webview also has a
host-side startup check**: the Steps view, in its row below.

| Webview | Source | What you see under the banner if its script does not run |
|---|---|---|
| Home, in the side bar | `home.ts` | The search box and the list of actions. Clicking one does nothing. |
| Route Wizard | `newRoute.ts` | The heading and the Back, Next and Cancel buttons. Every step's fields stay hidden, because the script is what shows them. |
| Connection form | `connectionEditor.ts` | The heading "New Connection", even for a connection that already exists, and a form with none of its saved values. The Transport and Router lists are empty, the Settings area has no rows, and the inbound and outbound options both show at once. Save does nothing. |
| Alert rules | `alertEditor.ts` | The headings and an empty rules table. The Event and Severity lists are empty. |
| Translation table | `codeSetEditor.ts` | The heading and an empty grid. The row and column buttons do nothing. |
| `connections.toml` and code-set editors | `configEditors.ts` | The connection form and the translation table above, with the same result. A file outside the config directory gets a one-line text notice instead, rendered with scripts turned off and no CSP, since it has no script to restrict. That notice runs no script, so it carries neither banner. |
| Security settings | `securityEditor.ts` | The heading and the Save and Close buttons. The form itself is blank, because the script builds it. |
| Config repo storage | `sourceControl.ts` | The options, with the current choice marked. Save does nothing. |
| Cookbook | `cookbook.ts` | Every recipe card. Search and Insert do nothing. |
| Engine setup | `engineSetup.ts` | Every section. Its buttons do nothing. |
| Wiring map | `wiringMap.ts` | The toolbar and the legend. The graph is blank, because the script draws it. |
| Test Bench | `testBench.ts` | The toolbar and any results already rendered. Its buttons do nothing. |
| Steps view | `stepsView.ts` | The rows. **If its script has not reported in within 3 seconds, VS Code shows an error** saying the view's script did not initialize and pointing you to the code view. When it falls back to text, it shows a one-line notice whose CSP allows no script at all, and which carries neither banner. |

**If VS Code's browser engine ignored CSP, each of those panels would warn you.** Each panel that
runs a script carries a `<meta>` CSP with `default-src 'none'` and a per-render `script-src` nonce.
The Steps view also allows scripts from the extension's own `media` folder. Each such panel also
carries one small script with no nonce. An engine that enforces the policy must refuse that script.
An engine that ignores the policy runs it, and it reveals a second banner:

> MessageFoundry: VS Code is not enforcing this panel's Content Security Policy, so the panel's
> defense against injected script is not active. Update VS Code, and treat what this panel shows
> with care until the message is gone.

This is the same idea as the console's CSP-enforcement banner above, with one difference. The
console loads its test script from a file. A webview has nowhere to report a blocked file and most
panels may load no files at all, so the webview's test script is inline.

What the second banner does not show:

- It proves that the engine blocks an inline script with no nonce. It says nothing about any other
  part of the policy.
- It warns, and it does not stop anything. With the policy ignored, script injection into a panel
  would no longer be blocked. The message checks in `ide/src/webviewMessaging.ts` would still reject
  a message from another origin, but they do not stop a script already running inside a panel.
- An enforcing engine logs one blocked-script line per panel in the webview's developer console.
  That line is the check working.

---

## The client-network denial page needs no browser feature

When `[security].allowed_client_networks` is set and your address is outside it, the engine refuses
the request before sign-in and before any route runs. This is a block, not a degraded page. At
least the `/health` probe is exempt from the rule.

The answer has two shapes, and both are a `403` that carries the header
`X-MessageFoundry-Denied: client-network`:

| Request | What comes back |
|---|---|
| A path at or under `/ui`, or any request whose `Accept` header names `text/html` | A plain HTML page: "Blocked: your network is not permitted". It names the address the engine saw and the setting an operator changes. |
| Anything else | A JSON body with the same message, a `denied` field of `client-network`, and the observed address. |

The page is built to work in a browser that supports nothing beyond HTML:

- It runs no script and loads nothing from outside itself. Its policy is `default-src 'none'` with
  inline styles allowed, plus `frame-ancestors 'none'` and `base-uri 'none'`. A browser that
  ignored the policy would have no script on the page to run.
- A browser that ignored its one inline style block would still show the same text, unstyled.
- The console's own banners do not appear on it, because the console never serves this response.

A WebSocket handshake from a refused address gets the same `403` where the server supports refusing
a handshake that way, and a plain close otherwise. The console's dashboard is then the page above,
since its own page request was refused first.

---

## Related

- [System requirements](SYSTEM-REQUIREMENTS.md) for the console's place in a deployment.
- [Security](SECURITY.md) for authentication, RBAC and the trust boundary.
- [Deployment](DEPLOYMENT.md) for the reverse-proxy and off-loopback preconditions.
