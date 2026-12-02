# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Per-response /ui browser-security hardening (ADR 0065 §hardening / BACKLOG #192, ASVS 5.0 L3).

A self-contained, /ui-scoped ASGI middleware the web console installs on the mounted app (in
:func:`.mount.mount_ui`, before uvicorn serves). It OWNS the browser-security response headers for the
/ui HTML surface WITHOUT touching the engine (``api/app.py`` is out of this lane's scope):

* a **per-response nonce CSP** — ``script-src 'nonce-<random>' 'strict-dynamic'`` (3.4.7/3.4.8), minted
  fresh per response and stamped into the ``<script>`` tag via the :mod:`._html` nonce ContextVar so the
  tag and header always match;
* **Cross-Origin-Opener-Policy: same-origin** (process isolation) and
  **Cross-Origin-Resource-Policy: same-origin**;
* **CSP reporting** — ``report-to``/``report-uri`` pointing at ``POST /ui/csp-report`` plus the modern
  ``Reporting-Endpoints`` header (3.7.5).

**Secure-context engagement (loopback + effective-https).** All of the above is NEW behavior. It
engages in an effective-https context (scheme https/wss OR the operator's ``exposure_protected``
declaration — :func:`._auth.effective_https`, read-only) **OR a loopback secure-context**
(``http://127.0.0.1`` — a W3C *potentially-trustworthy* origin, signalled by ``app.state.loopback``;
ADR 0143), and only while the org opt-out (:func:`._auth.browser_hardening_enabled`) is unset — the
combined gate is :func:`._auth.security_headers_context`. On loopback the http-safe headers (nonce-CSP /
COOP / CORP / Reporting) engage, but the session cookie's Secure / ``__Host-`` prefix still requires
real https (:func:`._auth.effective_https`); HSTS likewise stays off on the loopback DEFAULT
(``api.header_floor.hsts_notable`` refuses an IP-literal host and the minted self-signed chain,
though a ``localhost`` host under an operator-supplied chain does get it). **That split no longer rests on the browser fact this
sentence used to give** (BACKLOG #1117). It said Chrome and Safari reject a Secure / ``__Host-`` cookie
over http, which is true off-loopback and FALSE on the loopback origin the sentence was written to
justify: measured 2026-09-06 against Chrome 148.0.7778.280, an ``http://127.0.0.1`` origin STORED and
returned ``__Host-``, ``__Secure-`` and a bare-Secure cookie alike, with a domain-mismatch control
dropped in the same run. Two grounds survive and are the ones to cite -- Safari and Firefox are
unmeasured, and since ADR 0172 no ``messagefoundry serve`` posture reaches the cleartext branch at all
(BACKLOG #2055 refused at load the trusted-proxy arm that still did).
See :func:`._auth.security_headers_context`, which carries the same correction. Where the middleware is a strict no-op — the
org opt-out, or a cleartext NON-loopback context with no ``exposure_protected`` — it binds no nonce and
mutates no header, so the engine's existing static ``app.state.ui_csp`` response is emitted
byte-for-byte. This is why the engine's ``app.state.ui_csp`` seam is left set (option (b) in the lane
brief): the middleware only OVERRIDES it in a secure context and defers to it otherwise — no per-request
engine-side switch exists, so the console must own the conditional here.

**Proxy-TLS keying.** This middleware reads ``scope['scheme']``, and uvicorn's proxy-headers middleware
wraps the whole app, so a trusted peer's ``X-Forwarded-Proto`` has already rewritten that scheme here
(BACKLOG #2055). A proxy that terminates TLS and forwards cleartext to the engine must still declare
``app.state.exposure_protected``: a proxy that omits the header, or one outside ``trusted_proxies``,
leaves the scheme ``http``. When ``exposure_protected`` is unset in such a deployment the engine's inner static
self-CSP (``app.state.ui_csp``) remains the floor on every /ui response — the surface is never left
unprotected, only un-upgraded — so the cookie-and-CSP posture stays consistent with the engine's own
exposure model rather than diverging from it.

**Middleware ordering.** ``mount_ui`` adds this AFTER the engine's ``_security_headers``
middleware (pure ASGI since BACKLOG #3907), so Starlette places it OUTSIDE that layer
(``add_middleware`` inserts at index 0; ``create_app`` registers more layers further out still): on
the response path its ``send`` wrapper runs after the engine's and thus overrides the engine's static CSP
with the nonce CSP for effective-https /ui responses. It is a PURE ASGI middleware (not
``BaseHTTPMiddleware``) specifically so the nonce ContextVar it binds before calling downstream
propagates into the route that renders the page — ``BaseHTTPMiddleware`` runs the endpoint in a detached
task that a var set inside its own ``dispatch`` would not reach, but a var set by an OUTER pure-ASGI
middleware before the base layer runs is copied into that task and IS visible.

**Browser-support contract (defined fallback).** These are all defense-in-depth headers a conformant
modern browser honors; an older client that ignores ``Cross-Origin-Opener-Policy`` /
``Cross-Origin-Resource-Policy`` / ``Reporting-Endpoints`` / nonce sources / ``SameSite`` simply
DEGRADES to the prior same-origin posture — the ``SameSite=Strict`` session cookie,
``frame-ancestors 'none'``, and the ``Sec-Fetch`` / ``Origin`` checks in :mod:`._auth` — and never
hard-fails a request. There is deliberately NO ``Cross-Origin-Embedder-Policy: require-corp``: COEP
gates EVERY subresource on an explicit CORP/CORS opt-in and would break the same-origin ``/ui/static``
assets and the ``data:`` images the /ui CSP already allows, for no isolation gain on a surface that
embeds no cross-origin content.

**Which relied-on features are actively DETECTED, and which degrade silently (ASVS 3.7.5).** The
contract above is only testable if it says, per feature, what the console does when the feature is
absent. Three sets are enumerated below, each entry in exactly one bucket — detected-and-warned, or
degrades-silently-with-a-named compensating control. A fourth set, the request headers the browser
SENDS and the server reads, follows them; those are not detectable features, so each entry states
what the server does when the header is missing instead of a bucket:

1. every **browser-security response header** that reaches a ``/ui`` response — including the ones
   emitted by the ENGINE's own security-headers middleware (``api/app.py``) rather than by this one;
2. every **client-side browser security feature the console feature-detects** in its own scripts
   (``static/app.js`` and the nonce'd shell scripts in :mod:`._html`);
3. the **session cookie's security attributes** (``__Host-`` prefix / ``Secure`` / ``HttpOnly`` /
   ``SameSite``), which no page script can observe at all.

This list is the in-code source of truth. Its operator-facing statement is
``docs/BROWSER-SUPPORT.md``, which a deploying site receives; the vaulted runbook carries a third
copy. A CI guard (``test_ui_csp_canary.py``) re-derives all three sets from the CODE — the header
names, the ``window.<Feature>`` reads, and the ``set_cookie`` attributes — and reds if a member is
absent from this contract or lands in no bucket. **The guard's reach is exactly the code it reads**,
which is at least the whole console package plus each engine emitter declared in its ``_EMITTERS``
tuple; a companion test walks both trees for header writes and reds when one turns up outside that
list, so the reach cannot narrow silently. It does NOT extend to header names this file is the only
place to mention: the contract text is stripped from the search before matching, so a row here is
never its own evidence (BACKLOG #1116 — ``Cross-Origin-Embedder-Policy``, named above as deliberately
NOT set, was the one row in that state). Anything OUTSIDE those three sets is outside the claim.

The parallel check that the RUNBOOK still mirrors this list skips wherever
``docs/security/OFF-LOOPBACK-DEPLOYMENT.md`` is absent, which is every public checkout — that path is
deny-listed by design. So the runbook can drift from this list without anything going red outside a
tree that carries it. Said plainly because this paragraph previously claimed both halves ran: they
were one test each, the runbook accessor was reached FIRST, and its skip took the code-side check
down with it, so the enumeration shipping in this wheel was checked by nothing at all (BACKLOG
#1124). The two are now separate tests — the code-side one passes publicly, the runbook one skips.

* **Secure transport context** — DETECTED and WARNED. The nonce'd page-shell script reads
  ``window.isSecureContext``; false raises a visible ``role="alert"`` banner
  (:mod:`._html`). Correctly inert on the loopback posture, where ``http://127.0.0.1`` IS a secure
  context; it exists for the proxy-TLS mismatch the engine cannot see server-side.
* **CSP enforcement** (``Content-Security-Policy`` honoured at all) — DETECTED and WARNED. The shell
  loads an UN-NONCED external canary (``/ui/static/csp-probe.js``); an enforcing browser refuses it
  under ``script-src 'nonce-…' 'strict-dynamic'`` so its global stays undefined, while a browser that
  does not enforce CSP runs it and the nonce'd detect raises a second ``role="alert"`` banner. This is
  an ACTIVE detect that fires on the default deployment: the flag can only be set when the policy is
  not being applied. Its expected violation reports are filtered out of the log by SAME-ORIGIN
  blocked-URL path, per report entry — never per batch — so a real violation delivered in the same
  Reporting-API POST still warns (:mod:`.routes.core`).
* **CSP nonce-source support / script execution** — DETECTED and WARNED, by the INVERSE detect. A
  browser that ENFORCES CSP but does not understand ``'nonce-…'``/``'strict-dynamic'`` has no valid
  script source and blocks EVERY script — app.js, both detects above, and the ASVS 14.3.1 session
  watchdog — so no script-raised banner could render (the same is true with JavaScript disabled). The
  shell therefore SERVER-renders a ``role="alert"`` banner (id ``mf-scripts-blocked-banner``) that a
  nonce'd mark script removes from view (via an ``<html>`` class app.css keys on) on a healthy
  client: fail-visible, no flash, and it stands exactly when scripts do not run. **Named residual:**
  the ASVS 14.3.1 session watchdog is one of the blocked scripts, so a timed-out tab keeps its
  rendered PHI page until the operator navigates. Compensating: everything the blocked scripts carry
  is client-side BELT — the server still refuses every subsequent request (idle + absolute expiry,
  RBAC and auditing are untouched), the expiry redirect still carries ``Clear-Site-Data``, and every
  /ui HTML response is ``Cache-Control: no-store``.
* **``window.PublicKeyCredential`` (WebAuthn passkeys)** — DETECTED and WARNED. ``static/app.js``
  reads it before wiring either passkey ceremony; when it is absent the button is DISABLED and the
  status line says so in place ("This browser does not support passkeys." on enrolment, "…— use your
  password/code." on the step-up leg), so the operator is told rather than left clicking a control
  that silently does nothing. Compensating: a passkey is an ALTERNATIVE factor, never the only one —
  the TOTP and password legs are untouched, so a browser without WebAuthn can still enroll MFA,
  complete a step-up and sign in. (The RP-configuration failures — the ``[webauthn]`` extra absent, or
  no resolvable RP id — are a SERVER-side fail-closed notice, not a browser-support case.)
* **Session-cookie security attributes — ``__Host-`` prefix / ``Secure`` / ``HttpOnly``** — DEGRADE
  SILENTLY, necessarily: ``HttpOnly`` is precisely what stops a page script from reading the cookie,
  so none of the three is observable client-side (``SameSite`` has its own row below for the same
  reason). Compensating: they are only ever SET where a browser will honour them — the ``__Host-``
  prefix and ``Secure`` key on :func:`._auth.effective_https`, so cleartext loopback keeps the plain
  ``mf_session`` rather than a cookie the browser would silently reject and thereby break login —
  session termination is SERVER-side (revoke + ``Clear-Site-Data``, never cookie deletion alone), and
  every state-changing /ui POST carries the server-side ``Sec-Fetch-Site``/``Origin`` check, so a
  browser that ignores the attributes still cannot be driven cross-site with the cookie: a POST
  that carries neither header is refused by that check (see the fourth set).
* **``Cross-Origin-Opener-Policy``** — DEGRADES SILENTLY, by necessity. No browser API exposes COOP
  enforcement to the page. ``window.crossOriginIsolated`` is NOT a COOP detect — it additionally
  requires COEP, which is deliberately not set (above), so reading it would render a false "degraded"
  banner in every browser. The compensating posture is that COOP is pure defense-in-depth here: /ui
  opens no cross-origin windows and embeds no cross-origin content, so its absence costs process
  isolation only, and ``frame-ancestors 'none'`` still blocks framing.
* **``Cross-Origin-Resource-Policy``** — DEGRADES SILENTLY, same rationale: no client-observable API,
  and /ui serves no resource intended for cross-origin embedding.
* **``Reporting-Endpoints``** — DEGRADES SILENTLY. It only routes violation reports, so a client that
  ignores it costs telemetry, never a control; the legacy ``report-uri`` directive is emitted
  alongside it, so most such clients still deliver reports.
* **``SameSite=Strict`` on the session cookie** — DEGRADES SILENTLY, with a compensating control that
  makes the degradation non-fatal rather than merely unwarned: a page script cannot read an HttpOnly
  cookie's SameSite attribute, so the absence is undetectable client-side, but every state-changing
  ``/ui`` POST — including the unauthenticated ``/ui/login`` and the gate-less ``/ui/logout`` — carries
  an explicit server-side ``Sec-Fetch-Site``/``Origin`` check (:func:`._auth.assert_same_origin`,
  ASVS 3.5.1). A browser that ignores SameSite therefore still cannot mount CSRF against /ui. The
  check FAILS CLOSED on a write that carries neither header (BACKLOG #1116, #1124).
* **``Clear-Site-Data``** (ASVS 14.3.1; emitted by :mod:`._auth` on every login redirect and by
  :mod:`.routes.core` on logout and the post-termination login render) — DEGRADES SILENTLY; which
  browsers apply its ``"cache"`` value, and which only in part, is the version table in
  ``docs/BROWSER-SUPPORT.md``. Compensating: it is only the Back/bfcache belt. The session is revoked SERVER-side,
  the cookie is explicitly deleted, every /ui HTML response carries ``Cache-Control: no-store``, and
  the 14.3.1 watchdog blanks the rendered document synchronously before navigating away.
* **``Cache-Control: no-store``** on /ui HTML and PHI JSON (engine middleware) — DEGRADES SILENTLY: a
  page script cannot observe another response's cache treatment. Compensating: ``Clear-Site-Data`` on
  session termination, the watchdog's document blanking, and the server refusing every request the
  resurrected page would make.
* **``X-Content-Type-Options: nosniff``** (engine middleware) — DEGRADES SILENTLY. Compensating: the
  /ui static mount serves ONLY ``.css``/``.js`` from a fixed directory with correct MIME types (ASVS
  13.4.7, :mod:`._static`). The one /ui route that serves stored message content as a file, the
  attachment download delegate, also carries ``Content-Disposition: attachment`` and the sandbox
  policy in the attachment bullet below.
* **``X-Frame-Options: DENY``** (engine middleware) — DEGRADES SILENTLY, and is pure legacy
  redundancy: the CSP's ``frame-ancestors 'none'`` is the modern control and every browser that
  honours the nonce CSP honours it.
* **``Referrer-Policy: no-referrer``** (engine middleware) — DEGRADES SILENTLY. Compensating: the same
  policy is ALSO carried in-document by ``<meta name="referrer" content="no-referrer">`` in every page
  shell (:func:`._html.page`), /ui URLs carry no operator-typed search term, and ``/ui`` links off-site
  nowhere.

  That middle clause holds BY CONSTRUCTION, and it did not always — the console's search and
  uploaded-log browse once took the operator's typed needle on the query string, which is exactly what
  BACKLOG #1184 (ASVS 14.2.1) removed. ``docs/PHI.md`` §5 classifies what a /ui URL may carry (and §7
  the log residual that outlived the removal); this file does not restate either. What keeps it true is
  ``tests/test_content_search.py::test_no_get_or_head_route_declares_a_phi_needle_parameter``, which
  walks both planes' route tables and reds if ``content`` or ``field_value`` is declared on a GET or
  HEAD again. **Cite that guard, not this sentence.** A compensating control that is merely true, with
  nothing naming what makes it true, goes quietly false the next time somebody adds a search parameter.
* **``Strict-Transport-Security``** (engine middleware and header floor) — DEGRADES SILENTLY, and is
  often not sent at all: ``api.header_floor.hsts_notable`` emits it only under ``exposure_protected``
  (an operator-supplied chain or a declared terminator) and never to an IP-literal host, so it is ABSENT
  on the minted self-signed default (ADR 0172) and on an IP-literal host, where RFC 6797 tells a
  browser to ignore it anyway. Compensating: the engine's own listener speaks only TLS unless
  ``[api].tls_terminated_upstream`` declares a proxy in front, and behind that proxy redirecting
  cleartext is the proxy's job, which nothing in the engine checks. The ``window.isSecureContext``
  banner above makes a cleartext hop visible to the operator.
* **The attachment download's ``sandbox`` directive** (engine, ``api.app._ATTACHMENT_CSP``, the
  CSP re-asserted on the ``/ui/messages/.../attachments/...`` delegate by
  ``AttachmentSecurityHeadersMiddleware``) — DEGRADES SILENTLY. A browser that ignores ``sandbox``
  loses the unique opaque origin. Compensating: ``Content-Disposition: attachment`` on every such
  response, the inert-type MIME downgrade, ``nosniff``, and the same policy's ``default-src 'none'``,
  which still blocks every script wherever CSP is enforced at all.

**The fourth set: request headers the browser sends (ASVS 3.1.1).** Each is read server-side, so none
is detected or warned about, and what matters is the behaviour on ABSENCE, which is uneven: some
fail open and some fail closed. That behaviour is stated ONCE, in the "Request headers the browser
sends" table of ``docs/BROWSER-SUPPORT.md``, where ``test_browser_support_doc.py`` pins each row's
verdict by running the code without the header. It is deliberately not restated here (SDS-3.5).
This list only names the headers and their readers; the same test derives the names from the code
and requires each one here.

* **``Sec-Fetch-Site``** — :class:`UiFetchMetadataMiddleware` (every /ui request, static mount
  included), :func:`._auth.assert_same_origin` and :func:`._auth.assert_not_cross_site`.
* **``Sec-Fetch-Mode``** — the middleware, and the Kerberos and OIDC sign-in routes.
* **``Sec-Fetch-Dest``** and **``Sec-Fetch-User``** — the middleware, and the Kerberos and OIDC
  sign-in routes, which read them only to find disagreeing lines (vault BACKLOG #3782).
* **``Origin``** — :func:`._auth.assert_same_origin` on a form POST, and on a GET that runs it,
  such as the skipped-interstitial ``GET /ui/oidc/start``; :func:`._auth.authorize_ui_ws`
  and the engine's ``api.security._ws_origin_allowed`` (``[api].ws_allowed_origins``) on the
  ``/ws/stats`` handshake.
"""

from __future__ import annotations

import logging
import secrets

from starlette.datastructures import MutableHeaders
from starlette.responses import PlainTextResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from ._auth import (
    _CROSS_ORIGIN_FETCH,
    FLAGGED_LINES_SCOPE_KEY,
    SIGN_IN_MODE_AUDIT_ROUTES,
    _header_lines_disagree,
    browser_hardening_enabled,
    conflicting_lines_refusal,
    security_headers_context,
)
from ._html import reset_csp_nonce, set_csp_nonce

_log = logging.getLogger(__name__)

#: The route (registered in :mod:`.routes.core`) the browser POSTs CSP violation reports to, and the
#: ``Reporting-Endpoints`` group name that references it.
CSP_REPORT_PATH = "/ui/csp-report"
CSP_REPORT_GROUP = "mf-csp"

#: Cross-origin isolation headers set on every effective-https /ui HTML response.
COOP_VALUE = "same-origin"
CORP_VALUE = "same-origin"

#: Every browser-security response header :class:`UiSecurityHeadersMiddleware` writes. Declared here
#: so the ASVS 3.7.5 degrade-contract guard can read the emitted set from CODE instead of a literal in
#: the test; the guard also re-derives it from the ``send_wrapper`` source, so this tuple cannot drift
#: away from what is actually emitted (see ``test_ui_csp_canary.py``).
#:
#: Deliberately a DECLARATION with no runtime consumer — the middleware writes the headers directly so
#: the emitting code stays readable in one place. Its consumer is the contract guard, and its job is
#: to be the thing that guard compares the source against; do not "clean it up" into the send_wrapper.
SECURITY_HEADER_NAMES: tuple[str, ...] = (
    "Content-Security-Policy",
    "Cross-Origin-Opener-Policy",
    "Cross-Origin-Resource-Policy",
    "Reporting-Endpoints",
)

_NONCE_BYTES = 16  # secrets.token_urlsafe(16) -> 22 url-safe chars, ample CSP nonce entropy


def build_ui_csp(nonce: str) -> str:
    """The /ui CSP for an effective-https response: the static self-only base with ``script-src``
    upgraded to a per-response nonce + ``strict-dynamic`` (3.4.7/3.4.8) and CSP reporting wired to
    :data:`CSP_REPORT_PATH`. ``strict-dynamic`` intentionally drops the host allowlist for scripts —
    only nonce'd first-party scripts (``app.js``, the shell's inline nonce'd scripts, and anything
    they load) run."""
    return (
        f"default-src 'self'; script-src 'nonce-{nonce}' 'strict-dynamic'; style-src 'self'; "
        "img-src 'self' data:; connect-src 'self'; font-src 'self'; frame-ancestors 'none'; "
        "base-uri 'none'; form-action 'self'; object-src 'none'; "
        f"report-uri {CSP_REPORT_PATH}; report-to {CSP_REPORT_GROUP}"
    )


def _is_ui_html_path(path: str) -> bool:
    """The engine's exact /ui-HTML scope: a /ui path that is not a /ui/static asset."""
    return (path == "/ui" or path.startswith("/ui/")) and not path.startswith("/ui/static")


def _is_ui_fetch_scope(path: str) -> bool:
    """Every /ui path INCLUDING the static mount -- deliberately WIDER than :func:`_is_ui_html_path`.

    The asset tier is exactly what a per-route validator cannot reach: ``/ui/static`` is mounted as a
    Starlette ``Mount``, not registered as an ``APIRoute``, so a route dependency never runs for it.
    THAT GAP IS THE REASON THIS CHECK IS MIDDLEWARE RATHER THAN A DEPENDENCY, so excluding the mount
    here would remove its only purpose. The narrower predicate above is correct for CSP headers, which
    only apply to HTML; do not collapse the two.
    """
    return path == "/ui" or path.startswith("/ui/")


#: A cross-site request that is a SAFE TOP-LEVEL NAVIGATION is allowed -- an intranet link into the
#: console is one, and so is the OIDC callback, where the IdP's redirect back is cross-site UNLESS
#: the IdP is on the console's own site, such as a sibling subdomain. That return is same-site, and
#: :func:`_is_safe_top_level_navigation` then demands ``Sec-Fetch-User: ?1`` of it
#: (``docs/BROWSER-SUPPORT.md``, federated sign-in). METHOD is part of safe: a cross-site navigation
#: carrying a POST is a CSRF form submission, and no supported flow makes one.
_SAFE_NAVIGATION_METHODS = frozenset({"GET", "HEAD"})


def _is_safe_top_level_navigation(
    site: str, mode: str | None, dest: str | None, user: str | None, method: str
) -> bool:
    """The carve-out, as a named rule: is this cross-site/same-site request a real navigation?

    Called only once ``site`` is known to be in :data:`._auth._CROSS_ORIGIN_FETCH`, so every test
    below is reached only after the browser proved it speaks fetch metadata (BACKLOG #1122).

    ``dest`` is an ALLOWLIST of ``document``, and that is the #1122 fix. It was a denylist of
    ``{object, embed}`` -- the two framing destinations anyone thinks of -- and the leak was measured
    on this tree rather than reasoned: a cross-site ``Sec-Fetch-Mode: navigate`` carrying
    ``Sec-Fetch-Dest: iframe``, ``frame``, or NO destination at all was served, while ``object`` and
    ``embed`` were refused in the same run. ``iframe``/``frame`` are the same cross-site framing the
    denylist was written to refuse, and omitting the header skipped it unread. ``frame-ancestors
    'none'`` does not make the allowlist redundant, although ``/ui/static`` -- the exact tier this
    middleware exists to reach -- does carry it: the engine's header floor
    (``messagefoundry.api.header_floor``) appends it to every response whose policies do not already
    name the directive (BACKLOG #1995). A CSP is a response header, so the browser acts on it only
    after the engine has served the response. The allowlist refuses the request itself, before
    anything is served.

    ``Sec-Fetch-User: ?1`` marks a navigation the USER started, a click or an Enter key; a scripted
    ``window.open``, a ``location =`` assignment and a ``<meta http-equiv=refresh>`` all navigate
    without it. It is demanded of ``same-site`` ONLY -- see the class docstring for why the two halves
    of the refused set are not alike. Written as ``site == "cross-site"`` rather than
    ``site != "same-site"`` deliberately: should a third value ever join that set, this form demands
    activation for it instead of waving it through.

    **The route-level twins are knowingly left un-hardened and are NOT shadowed by this.**
    ``routes/sso.py`` and ``routes/oidc.py`` ask the same question as ``mode is not None and mode !=
    "navigate"``, which has both defects this function fixes. They are not changed here because they
    also catch same-origin non-navigation fetches and they AUDIT the reject, which middleware cannot;
    unifying the four sites behind one predicate is filed, unallocated, on BACKLOG #1122.
    """
    return (
        mode == "navigate"
        and method.upper() in _SAFE_NAVIGATION_METHODS
        and dest == "document"
        and (site == "cross-site" or user == "?1")
    )


class UiFetchMetadataMiddleware:
    """Refuse a /ui request the BROWSER ITSELF labels cross-site (BACKLOG #1371, ASVS 3.5.3).

    It shares its membership set with ``_auth``'s per-route cross-site check, lifted to middleware so
    it ALSO covers the ``/ui/static`` Mount that route dependencies cannot see -- but it is NOT that
    check at a wider scope. The per-route helper guards hand-picked routes where nothing legitimate
    EVER arrives cross-site; applying that bare set to every /ui request would add top-level
    NAVIGATIONS, which those callers never see.

    **A CROSS-SITE TOP-LEVEL NAVIGATION IS LEGITIMATE AND MUST PASS.** An intranet link into the
    console is one; so is the OIDC callback when the IdP is on another site (a same-site IdP's return
    falls under the same-site half below). Without reading ``Sec-Fetch-Mode`` as well, every real
    SSO login would 403 while every hermetic test still passed.

    **ABSENT IS ALLOWED, AND THAT IS THE LOAD-BEARING HALF.** ``Sec-Fetch-Site`` is browser-populated:
    an old browser, an out-of-band reporting agent, and every non-browser client omit it entirely.
    Failing closed on absence would refuse the shipped Windows tray's own ``GET /ui`` probe, which
    builds its client with no headers at all. So the cross-site rules below reject only a header
    that is PRESENT and says cross-site or same-site. The one refusal that does not wait for it is
    the disagreeing-lines rule next.

    **LINES THAT DISAGREE ARE REFUSED, ON EVERY METHOD, for each of ``Sec-Fetch-Site``,
    ``Sec-Fetch-Mode``, ``Sec-Fetch-Dest`` and ``Sec-Fetch-User``, WHETHER OR NOT
    ``Sec-Fetch-Site`` ARRIVED.** A browser sets each header once. This walk used to keep the last
    line while ``_auth``'s checks and the sign-in routes read the first, so two checks could rule on
    different values of one request. Repeated lines with one value are that value. A request with no
    ``Sec-Fetch-Site`` but two different ``Sec-Fetch-Mode`` lines was passed before vault BACKLOG
    #3782 and is refused now, so the absence rule above no longer covers a request carrying two
    values of one header; no browser sends one. The refusal is this walk's 403, except for a
    request whose ``Sec-Fetch-Mode``, ``Sec-Fetch-Dest`` or ``Sec-Fetch-User`` lines disagree and
    which this walk passed before #3782 (:meth:`_passed_before_3782`). A sign-in leg
    (``_auth.SIGN_IN_MODE_AUDIT_ROUTES``) gets such a request and refuses it with the same text
    after an audit row (``_auth.sign_in_fetch_mode``), or answers first as it did then. Any other
    route gets it flagged (``_auth.FLAGGED_LINES_SCOPE_KEY``) and refuses it with the same text
    after the audit row it wrote before #3782 (Lander hold on PR 3569); this walk answers any
    response such a route did not refuse with that 403. The route
    reads of ``Sec-Fetch-Site`` (``_auth.request_header_line``) refuse disagreeing lines with the same
    403 (vault BACKLOG #3316 item 2). The sign-in legs read ``Sec-Fetch-Dest`` and
    ``Sec-Fetch-User`` only to find disagreeing lines; no route judges their values.

    **403, NEVER 404.** The tray classifies 404 as DISABLED and every other status as ENABLED, so a
    404 here would make it report a healthy console as switched off. A later "return 404 rather than
    disclose the route" hardening pass would look like an improvement and silently break the tray.

    **EVERY REQUIREMENT BELOW IS CONDITIONAL ON THE BROWSER HAVING ALREADY PROVED IT SPEAKS FETCH
    METADATA (BACKLOG #1122).** None of them is reached until ``Sec-Fetch-Site`` arrived and said
    cross-site or same-site, so a client that omits the family is unaffected by all of them. That is
    what lets them ship without assuming any browser sends fetch metadata -- the version table in
    ``docs/BROWSER-SUPPORT.md`` documents a floor, and nothing enforces it -- and it is exactly what
    an ABSENCE rule could not claim. A browser can speak only PART of the family; which browsers do
    is that table's ``Sec-Fetch-User`` row, and what that costs is the request-header table's, not
    restated here (SDS-3.5). Measured 2026-09-04 by inverting this one condition and running the suite: making absence itself refuse
    reds **231 of the 408 console tests**, and would refuse the tray probe; that limb is a
    browser-support decision, not a code change, and it is not taken here.

    **A SAME-SITE NAVIGATION MUST BE USER-ACTIVATED; A CROSS-SITE ONE MUST NOT BE ASKED TO BE.** The
    two halves of the refused set are not alike, and treating them alike is what left the hole:

    * ``SameSite=Strict`` strips the session cookie from every CROSS-site request, so a cross-site
      navigation reaches us with no authority and the carve-out costs nothing. It is also the half
      that must stay open -- an intranet link is one, and so is the IdP's redirect back to the OIDC
      callback when the IdP is on another site.
    * It does NOT strip the cookie from a SAME-site request. "Site" ignores the port, so on the
      shipped loopback default ``http://127.0.0.1:9999`` is same-site to the console: a page there can
      script ``window.open`` at a /ui URL and the operator's cookie rides along. ``Sec-Fetch-User``
      is what separates the operator's own click from that script. It was judged safe to demand
      HERE because a federated-login leg is cross-site, which does NOT hold for an IdP on the same
      site as the console, such as a sibling subdomain: its redirect back to the callback is then
      same-site and refused without ``?1`` (``docs/BROWSER-SUPPORT.md``, federated sign-in).

    **WHY ``Sec-Fetch-User`` IS NOT DEMANDED ON THE CROSS-SITE HALF, THOUGH IT WOULD LOOK SYMMETRICAL.**
    The IdP's redirect back is a server-driven 302. When the IdP session is already established there
    is no interaction on that hop, so a ``?1`` requirement would refuse silent re-authentication --
    a broken login that every hermetic test in this tree still passes, which is how a first cut of
    this middleware shipped a 403 on every real SSO login once already.
    """

    #: The headers this walks, as ASGI wire names, in the order it judges their lines (each a key
    #: of ``_auth.ONE_LINE_HEADERS``). Spelled here, in the class, because
    #: ``test_browser_support_doc.py`` derives the headers the server reads from this source.
    _FETCH_METADATA = (b"sec-fetch-site", b"sec-fetch-mode", b"sec-fetch-dest", b"sec-fetch-user")

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or not _is_ui_fetch_scope(scope.get("path", "")):
            await self.app(scope, receive, send)
            return
        # Read from the raw scope rather than building a Request: this runs for every /ui asset, and
        # header names on the wire are lower-cased bytes by ASGI contract.
        lines: dict[bytes, list[str]] = {name: [] for name in self._FETCH_METADATA}
        for key, value in scope.get("headers") or ():
            name = bytes(key)
            if name in lines:
                lines[name].append(bytes(value).decode("latin-1"))
        disagreeing = [name for name, values in lines.items() if _header_lines_disagree(values)]
        if disagreeing:
            refusal = conflicting_lines_refusal(disagreeing[0].decode("latin-1"))
            if not self._passed_before_3782(scope, lines, disagreeing):
                await PlainTextResponse(refusal, status_code=403)(scope, receive, send)
                return
            if (str(scope.get("method", "")), scope.get("path", "")) in SIGN_IN_MODE_AUDIT_ROUTES:
                # The sign-in leg refuses it itself, after its audit row (_auth.sign_in_fetch_mode).
                await self.app(scope, receive, send)
                return
            # Lander hold on PR 3569: the route refuses it after the row it wrote before #3782,
            # and the backstop refuses whatever no route did.
            scope[FLAGGED_LINES_SCOPE_KEY] = refusal
            await _serve_flagged(self.app, scope, receive, send, refusal)
            return
        # By name, never by position, so reordering the walk cannot hand one header's value to
        # another's check.
        one = {name: values[0] if values else None for name, values in lines.items()}
        site, mode = one[b"sec-fetch-site"], one[b"sec-fetch-mode"]
        dest, user = one[b"sec-fetch-dest"], one[b"sec-fetch-user"]
        if site is None or site not in _CROSS_ORIGIN_FETCH:
            await self.app(scope, receive, send)
            return
        if _is_safe_top_level_navigation(site, mode, dest, user, str(scope.get("method", ""))):
            await self.app(scope, receive, send)
            return
        await PlainTextResponse("cross-site request rejected", status_code=403)(
            scope, receive, send
        )

    @staticmethod
    def _passed_before_3782(
        scope: Scope, lines: dict[bytes, list[str]], disagreeing: list[bytes]
    ) -> bool:
        """Whether this walk passed a request with disagreeing lines before vault BACKLOG #3782,
        so it goes on to its route rather than taking the 403 here, unaudited.

        It did when ``Sec-Fetch-Site`` lines do not disagree (this walk refused those before #3782
        too) and the request passes the rule below with the LAST line of each header, as this walk
        then kept them. Such a request reached its route, which wrote whatever audit row it earned.
        A sign-in leg (``_auth.SIGN_IN_MODE_AUDIT_ROUTES``) refuses it itself after a row at
        ``_auth.sign_in_fetch_mode``; any other route gets it flagged under
        ``_auth.FLAGGED_LINES_SCOPE_KEY``, refuses it after the row it wrote before #3782, and the
        backstop here answers any it did not refuse with the same 403 (Lander hold on PR 3569)."""
        if b"sec-fetch-site" in disagreeing:
            return False
        method = str(scope.get("method", ""))
        last = {name: values[-1] if values else None for name, values in lines.items()}
        site = last[b"sec-fetch-site"]
        if site is None or site not in _CROSS_ORIGIN_FETCH:
            return True
        mode, dest, user = last[b"sec-fetch-mode"], last[b"sec-fetch-dest"], last[b"sec-fetch-user"]
        return _is_safe_top_level_navigation(site, mode, dest, user, method)


async def _serve_flagged(
    app: ASGIApp, scope: Scope, receive: Receive, send: Send, refusal: str
) -> None:
    """Run a flagged request's route, answering with the flag's 403 wherever the route did not
    refuse it (Lander hold on PR 3569). A route's own 403 goes out as it is: it refused, and it
    may carry headers of its own, such as a cleared session cookie. Any other answer, its headers
    included, is dropped, so a flagged request is never served; that includes a route's own other
    refusals, such as a 429 and its ``Retry-After``. So is a fault the route raises before it
    answered, which is logged here by type only and refused rather than turned into a 500."""
    started = replaced = False

    async def wrapped(message: Message) -> None:
        nonlocal started, replaced
        if replaced:
            return
        if message["type"] == "http.response.start":
            started = True
            if message.get("status") != 403:
                replaced = True
                await PlainTextResponse(refusal, status_code=403)(scope, receive, send)
                return
        await send(message)

    try:
        await app(scope, receive, wrapped)
    except Exception as exc:
        if started:
            raise
        # The type only, as the engine's own catch-all logs a fault: an exception's text may quote
        # message content, and this log is not the secured store.
        _log.error(
            "a /ui route faulted (%s) on a request refused for disagreeing header lines",
            type(exc).__name__,
        )
        await PlainTextResponse(refusal, status_code=403)(scope, receive, send)


class UiSecurityHeadersMiddleware:
    """Pure-ASGI /ui browser-security hardening (see the module docstring)."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or not _is_ui_html_path(scope.get("path", "")):
            await self.app(scope, receive, send)
            return
        app_state = getattr(scope.get("app"), "state", None)
        if not browser_hardening_enabled() or not security_headers_context(
            app_state, scope.get("scheme", "http")
        ):
            # Opt-out, or a cleartext NON-loopback context with no exposure_protected: strict no-op ->
            # the engine's static /ui CSP response stands byte-for-byte (the org opt-out reverts every
            # scheme; a loopback secure-context now ENGAGES the http-safe headers via
            # security_headers_context, ADR 0143 — see the module docstring).
            await self.app(scope, receive, send)
            return
        nonce = secrets.token_urlsafe(_NONCE_BYTES)
        csp = build_ui_csp(nonce)

        async def send_wrapper(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers["Content-Security-Policy"] = csp
                headers["Cross-Origin-Opener-Policy"] = COOP_VALUE
                headers["Cross-Origin-Resource-Policy"] = CORP_VALUE
                headers["Reporting-Endpoints"] = f'{CSP_REPORT_GROUP}="{CSP_REPORT_PATH}"'
            await send(message)

        token = set_csp_nonce(nonce)
        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            reset_csp_nonce(token)
