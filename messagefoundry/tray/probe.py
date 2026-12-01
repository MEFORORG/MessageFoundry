# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Tokenless engine probes for the tray (ADR 0113 §2/§5).

Two credential-free HTTP reads against the engine, with **pure** classifiers so the
status-vs-foreign-vs-down and console-enabled logic is unit-tested without a network:

- :func:`probe_health` — ``GET /health`` with **no** ``Authorization`` header. A bare-``Health``-model
  decode cannot tell a foreign ``{}`` responder from the real thing (both default to
  ``status="ok"``), so :func:`classify_health` inspects the raw body for the whole of
  :data:`ENGINE_HEALTH_KEYS`.
- :func:`probe_ui` — ``GET /ui`` with redirects **not** followed: ``404`` ⇒ ``serve_ui`` off,
  ``303``→``/ui/login`` (or any non-404 answer) ⇒ the console is mounted.

No bearer token is ever sent (that would defeat the engine's idle-timeout — CWE-613 — and cross the
not-a-console boundary). Uses ``httpx`` directly (a base dependency, shared with the apiclient),
never the authenticating apiclient session.

**TLS.** The engine serves https by default (ADR 0172), so the probe client must be able to
*verify* that server certificate. It trusts one of two things, and never neither:

- **A pinned PEM** (``cacert``) when the config carries one. That is the certificate the engine
  minted for itself, which no trust store holds, found by
  :func:`messagefoundry.tray.config.generated_cert_path` or set as ``engine_cacert`` in
  ``tray.toml``. It becomes the context's ONLY trust anchor, the same way ``cacert`` works in
  :mod:`messagefoundry.apiclient.client`.
- **The OS trust store** (``truststore``, a base dependency) otherwise, mirroring the engine
  client's default posture. On a domain-joined box an internal-CA/AD-CS operator chain then
  verifies with no per-machine wrangling.

Verification is **never** disabled: there is no ``verify=False`` path here, by
design, because a probe that trusts anything cannot distinguish the real engine from a
man-in-the-middle and the tray's whole job is to report which one answered.

Both contexts offer only the approved AEAD TLS 1.2 suites (BACKLOG #300, owner ruling R3 of
2026-09-27), from a pinned copy of the engine's list: see :data:`_APPROVED_TLS12_SUITES`. The TLS
1.3 list is narrowed only where the interpreter allows it, which CPython 3.14 does not, and so are
the SHA-224 signature schemes (BACKLOG #3414).

**Why ``truststore`` is safe here but not in** :mod:`messagefoundry.auth.oidc_http`. That module
rejects ``truststore`` for a real reason: its ``SSLContext`` flips a *shared inner* context to
``check_hostname=False`` / ``verify_mode=CERT_NONE`` for the duration of a handshake, and
``_verify_peercerts`` reads those attributes back afterwards — so two **concurrent** handshakes on
one context can let a peer through unverified. The tray never creates that condition: a context is
built per :func:`make_probe_client` (never shared between clients), each poller owns exactly one
client, and that client is driven only by the single ``mefor-tray-poller`` thread, which runs
``/health`` then ``/ui`` **sequentially**. Keeping ``truststore`` here means the tray and the web
console/`apiclient` trust the *same* engine certificate by the *same* rules — an operator who got
the console working does not then have to debug the tray. If a second concurrent probe is ever
added, this analysis must be redone (or the client moved to ``ssl.create_default_context()``,
which on Windows also reads the machine CA/ROOT stores; see ``auth/oidc_http``).
"""

from __future__ import annotations

import json
import logging
import ssl
import weakref
from pathlib import Path

import httpx

from messagefoundry.log_backoff import is_emission
from messagefoundry.tls_sigalgs import narrow_signature_algorithms
from messagefoundry.tray.config import is_tls_url
from messagefoundry.tray.state import HealthProbe, UiProbe

log = logging.getLogger("messagefoundry.tray.probe")

DEFAULT_TIMEOUT_S = 2.0

#: ASVS 15.2.2 (BACKLOG #1577): the ceiling on a reply body either probe will buffer.
#:
#: The tray reads exactly two things. ``/health`` is a small JSON object -- a status word, a version,
#: a little metadata. ``/ui`` is read for its STATUS CODE alone and its body is thrown away. 1 MiB is
#: generous for the first and irrelevant to the second, and it is the same shape of number, chosen
#: the same way, as the 256 KiB ceiling the engine applies to a token endpoint
#: (``transports.bounded_read.MAX_TOKEN_RESPONSE_BYTES``).
#:
#: It is deliberately far below the ``apiclient``'s 128 MiB. That client has to be able to receive a
#: whole HL7 message back inside a JSON envelope; the tray never asks for one, so a ceiling sized for
#: the apiclient's job would be dead headroom on this hop.
#:
#: The bound matters here more than its size suggests: the poller calls both probes on a repeating
#: schedule, and :func:`classify_health` explicitly models a NON-ENGINE server answering that port. A
#: local process squatting it would otherwise drive the tray's memory one poll at a time. Nothing
#: raises -- see :func:`_get_bounded` for what a probe does instead.
#:
#: The number is NOT imported from ``transports/``: ADR 0113 keeps ``tray/`` to stdlib plus httpx,
#: which is the same layering reason ``apiclient`` duplicates its own bounds.
MAX_PROBE_RESPONSE_BYTES = 1024 * 1024


#: Every key the engine's tokenless ``GET /health`` carries (BACKLOG #1715).
#:
#: The route answers through ``api/models.Health``, which declares ``status``, ``version`` and
#: ``observed_client`` and is serialized WITHOUT ``exclude_none``, so all three names are present on
#: every reply.
#:
#: **The NAMES are the contract; the VALUES are not, and must never be keyed on.** ``version`` is
#: ``null`` to an unauthenticated caller under ASVS 13.4.6, but is the real build string on an app
#: built with ``allow_no_auth=True``, which hands even a tokenless caller the system identity.
#: ``observed_client`` is ``null`` unless ``[security].allowed_client_networks`` is in use.
#: The key SET is the one thing steady across all of those, which is why :func:`classify_health`
#: keys on it.
#:
#: This set must stay a SUBSET of what the route actually sends, and
#: ``tests/test_client_network_allowlist.py`` pins that against the real app in-process. **That pin
#: is a SAME-TREE check and its limit matters:** it catches a ``Health`` change landing beside this
#: file, and it CANNOT catch an older tray probing a newer engine, which is the only way a key goes
#: missing at runtime. Nothing here gates that skew; containment (below) is what keeps it survivable.
ENGINE_HEALTH_KEYS = frozenset({"status", "version", "observed_client"})


def classify_health(status_code: int | None, body: object) -> HealthProbe:
    """Pure: map an HTTP status + parsed body to a :class:`HealthProbe`.

    ``None`` status ⇒ the socket did not answer ⇒ :data:`DOWN`. A ``200`` whose body is a JSON
    object carrying every one of :data:`ENGINE_HEALTH_KEYS` is our ``/health`` ⇒ :data:`OK`.
    Anything else that answered is some other server ⇒ :data:`FOREIGN`.

    Keying on the key set rather than on the ``status`` key alone is BACKLOG #1715: ``{"status":
    "ok"}`` is the commonest health body in the industry, so the old single-key test called every
    such responder our engine and left :data:`FOREIGN` reachable only for a non-JSON answer. See
    :data:`ENGINE_HEALTH_KEYS` for why the names and not the values.

    **Containment, not equality, and that is deliberate.** A body carrying the three names plus
    others still reads :data:`OK`, so a newer engine that added a ``Health`` field is still our
    engine. Under equality that engine would render as "another program answers on this port" -- a
    loud, wrong alarm from the one component whose job is naming that case. Containment cannot make
    that error: it fails only toward :data:`FOREIGN`, and only when a key goes away.
    """
    if status_code is None:
        return HealthProbe.DOWN
    if status_code == 200 and isinstance(body, dict) and ENGINE_HEALTH_KEYS.issubset(body):
        return HealthProbe.OK
    return HealthProbe.FOREIGN


def classify_ui(status_code: int | None) -> UiProbe:
    """Pure: map the ``/ui`` probe status to a :class:`UiProbe`.

    ``404`` ⇒ ``serve_ui`` off ⇒ :data:`DISABLED`. No answer ⇒ :data:`UNKNOWN` (engine down; the
    status icon already says so). Any other answer (``303``→login, ``2xx``, ``401``) ⇒ the console
    is mounted ⇒ :data:`ENABLED`.
    """
    if status_code is None:
        return UiProbe.UNKNOWN
    if status_code == 404:
        return UiProbe.DISABLED
    return UiProbe.ENABLED


def _safe_json(body: bytes | None) -> object:
    """Parse ``body`` as JSON, or return ``None`` when it is absent or not JSON.

    ``None`` in means the reply was over :data:`MAX_PROBE_RESPONSE_BYTES` and was discarded
    unread. A reply discarded for its content coding never reaches here: :func:`probe_health`
    reads it as FOREIGN itself (BACKLOG #1577).
    ``None`` out is what :func:`classify_health` already reads as "not our ``/health``", so an
    oversized reply classifies :data:`~messagefoundry.tray.state.HealthProbe.FOREIGN` with no extra
    branch -- which is the correct answer, not a fallback: the engine's ``/health`` is a few hundred
    bytes, so whatever sent a megabyte is some other server.
    """
    if body is None:
        return None
    try:
        return json.loads(body)
    except ValueError:
        return None


#: The statuses whose reply carries no body whatever its headers say (RFC 9110 section 6.4.1).
_BODILESS_STATUSES = frozenset({204, 304})


def _carries_coding(headers: httpx.Headers) -> bool:
    """Whether ``headers`` name a ``Content-Encoding`` other than ``identity``. A COPY of
    ``apiclient/client.py``'s: ADR 0113 lets the tray import that package, but this module takes
    no import of it, which would load ``api.models`` and pydantic here for one header test;
    ``tests/test_b1577_encoded_reply_refused.py`` pins the two to the same answers."""
    coding = headers.get("content-encoding")
    if coding is None:
        return False
    return any(token.strip().lower() not in ("", "identity") for token in coding.split(","))


def _has_encoded_body(method: str, status: int, headers: httpx.Headers) -> bool:
    """Whether a reply can carry a body in a content coding, which a probe discards unread
    (BACKLOG #1577). A COPY of ``apiclient/client.py``'s, pinned as :func:`_carries_coding` says;
    that copy's docstring gives the exemptions and why ``Transfer-Encoding`` must be absent for a
    ``Content-Length: 0`` to count as no body."""
    if not _carries_coding(headers):
        return False
    if method.upper() == "HEAD" or status < 200 or status in _BODILESS_STATUSES:
        return False
    if "transfer-encoding" not in headers:
        length = headers.get("content-length")
        if length is not None:
            digits = length.strip()
            if digits.isascii() and digits.isdigit() and not digits.strip("0"):
                return False
    return True


#: The current run of discarded encoded replies, per client and per probe path (BACKLOG #1577).
#: Per path, because ``/health`` and ``/ui`` answer independently: a proxy that compresses one
#: and not the other must not have the second end the first's run on every tick. Per client, so
#: each poller keeps its own, and a client that is dropped takes its runs with it.
_DISCARD_RUNS: weakref.WeakKeyDictionary[httpx.Client, dict[str, int]] = weakref.WeakKeyDictionary()


def _note_reply(client: httpx.Client, path: str, *, discarded: bool, plain_whole: bool) -> None:
    """Log a discarded encoded reply on ``path``, with a backoff, and one line when ``path``'s run
    ends. A run ends only on a reply on the same path that names no content coding and whose body
    was read whole, so a bodiless reply that still names one ends nothing and the recovery line is
    true when it is written. Logs no body and no header value, only the path and the count."""
    runs = _DISCARD_RUNS.setdefault(client, {})
    if discarded:
        count = runs.get(path, 0) + 1
        runs[path] = count
        if is_emission(count):
            log.warning(
                "tray probe %s: discarded a reply in a Content-Encoding other than identity, "
                "unread; the probe asks for identity (discarded in this run: %d)",
                path,
                count,
            )
    elif plain_whole and (count := runs.pop(path, 0)):
        log.warning(
            "tray probe %s: replies read without a content coding again, after %d discarded",
            path,
            count,
        )


def _get_bounded(client: httpx.Client, path: str) -> tuple[int, bytes | None, bool]:
    """``GET path`` and return its status, at most :data:`MAX_PROBE_RESPONSE_BYTES` of body, and
    whether the body was discarded for its content coding.

    ASVS 15.2.2 (BACKLOG #1577). The request is dispatched with ``stream=True`` so the body is read
    a chunk at a time and abandoned the moment it passes the ceiling -- the peak allocation is the
    ceiling plus one chunk, not whatever answered the port. Over the ceiling, the body comes back
    ``None``; the STATUS is still returned, because it arrived before any of the body did and both
    classifiers are keyed on it.

    Nothing raises for being too large. A tray probe reports a state, and an oversized reply has a
    correct state to report on both paths (``FOREIGN`` for ``/health``, the status's own verdict for
    ``/ui``). A transport failure still raises ``httpx.HTTPError`` for the callers to map to
    ``DOWN``/``UNKNOWN``, and it can now surface mid-body rather than only at connect.

    The body is drained rather than dropped unread so the connection returns to the pool: the poller
    runs ``/health`` then ``/ui`` sequentially on one client, and abandoning a socket per probe would
    force a fresh connect on every tick.

    ``follow_redirects`` is passed explicitly rather than left to the client default. ``/ui`` answers
    ``303``; a followed redirect would turn it into the ``200`` login page and destroy the only
    signal :func:`classify_ui` reads.

    **Nothing is inflated** (BACKLOG #1577). The request asks for ``Accept-Encoding: identity``,
    and no content coding is applied to what is read, so the ceiling counts the bytes as sent and
    one small compressed chunk cannot inflate past it. A reply that can carry a body in another
    coding (:func:`_has_encoded_body`) is drained raw under the same ceiling and comes back
    ``None``, as an oversized one does, and :func:`_note_reply` logs it.
    """
    request = client.build_request("GET", path, headers={"Accept-Encoding": "identity"})
    response = client.send(request, stream=True, follow_redirects=False)
    try:
        status = response.status_code
        coded = _carries_coding(response.headers)
        discarded = _has_encoded_body("GET", status, response.headers)
        if discarded:
            # The headers alone decide this reply, so it is logged and answered before the drain,
            # which only returns the connection to the pool: a body that stalls or resets would
            # otherwise raise out of here and read as DOWN, with no discard logged.
            _note_reply(client, path, discarded=True, plain_whole=False)
            _drain_raw(response)
            return status, None, True
        chunks: list[bytes] = []
        total = 0
        whole = True
        # A reply that names no coding reads through iter_bytes, whose decoder is then the
        # identity one; one that names a coding reads raw, so that coding is never applied.
        for chunk in response.iter_raw() if coded else response.iter_bytes():
            total += len(chunk)
            if total > MAX_PROBE_RESPONSE_BYTES:
                whole = False
                break
            chunks.append(chunk)
    finally:
        response.close()
    _note_reply(client, path, discarded=False, plain_whole=whole and not coded)
    if not whole:
        return status, None, False
    return status, b"".join(chunks), False


def _drain_raw(response: httpx.Response) -> None:
    """Read a discarded reply's body raw, under :data:`MAX_PROBE_RESPONSE_BYTES`, so a clean one
    returns its connection to the pool. A transport failure here is the end of a body nobody
    reads, so it ends the drain and changes nothing; the caller closes the response."""
    total = 0
    try:
        for chunk in response.iter_raw():
            total += len(chunk)
            if total > MAX_PROBE_RESPONSE_BYTES:
                return
    except httpx.HTTPError as exc:
        log.debug("tray probe: the discarded body ended early (%s)", type(exc).__name__)


def probe_health(client: httpx.Client) -> HealthProbe:
    """Probe ``GET /health`` tokenlessly via ``client`` (its ``base_url`` is the engine URL).

    **A reply discarded for its content coding reads FOREIGN** (BACKLOG #1577), as any answer
    the probe cannot read as the engine's ``/health`` does. That includes the engine behind a
    proxy that compresses regardless of ``Accept-Encoding``, which reads as another program on the
    port, and that is the chosen cost. The alternatives are worse: DOWN would, with the service
    running, read WEDGED and enable Stop and Restart on a healthy engine, and with it stopped would
    hide a process squatting the port; OK would vouch for a reply nobody read. FOREIGN greys out
    the service actions and still names a squatter. The discard itself is logged by
    :func:`_note_reply`, which is how an operator tells the proxy case apart."""
    try:
        status_code, body, discarded = _get_bounded(client, "/health")
    except httpx.HTTPError:
        return HealthProbe.DOWN
    if discarded:
        return HealthProbe.FOREIGN
    return classify_health(status_code, _safe_json(body))


def probe_ui(client: httpx.Client) -> UiProbe:
    """Probe ``GET /ui`` tokenlessly, without following the login redirect.

    The body is read only to keep the connection reusable and is never looked at --
    :func:`classify_ui` decides on the status code alone. A ``/ui`` page past the bound therefore
    cannot change this verdict, it just does not get buffered.
    """
    try:
        status_code, _, _ = _get_bounded(client, "/ui")
    except httpx.HTTPError:
        return UiProbe.UNKNOWN
    return classify_ui(status_code)


#: The TLS 1.2 suites the probe offers, in preference order (BACKLOG #300, owner ruling R3 of
#: 2026-09-27, which narrows the tray probe with ldap3 and hvac).
#:
#: A COPY of ``messagefoundry.config.tls_policy.APPROVED_TLS12_SUITES``, for the reason
#: ``apiclient/client.py`` keeps one: ADR 0113 keeps ``tray/`` to stdlib plus httpx, and
#: ``tests/test_dependency_boundaries.py`` refuses a tray that loads ``messagefoundry.config``.
#: ``tests/test_tls_default_suites.py`` pins this copy equal to the engine tuple, order included.
#: The engine's API listener offers exactly these by default, so the probe refuses nothing a stock
#: engine speaks.
_APPROVED_TLS12_SUITES = (
    "ECDHE-ECDSA-AES256-GCM-SHA384",
    "ECDHE-RSA-AES256-GCM-SHA384",
    "ECDHE-ECDSA-CHACHA20-POLY1305",
    "ECDHE-RSA-CHACHA20-POLY1305",
    "DHE-RSA-AES256-GCM-SHA384",
)

#: The TLS 1.3 suites, where the interpreter can say so. A COPY of
#: ``messagefoundry.config.tls_policy.APPROVED_TLS13_SUITES``, pinned by the same test file.
_APPROVED_TLS13_SUITES = (
    "TLS_AES_256_GCM_SHA384",
    "TLS_CHACHA20_POLY1305_SHA256",
)


def _narrow_to_approved_suites(ctx: ssl.SSLContext) -> ssl.SSLContext:
    """Offer only the approved suites on ``ctx``, and return it. The tray's copy of the engine's
    ``narrow_to_approved_suites`` and ``narrow_tls13_suites``, whose docstrings say why the security
    level is written back in front of the names, and why the TLS 1.3 half targets a ``truststore``
    wrapper's inner ``_ctx`` and is a no-op on an interpreter with no ``set_ciphersuites``. So on
    CPython 3.14 the probe still offers the interpreter's TLS 1.3 list, AES-128 included.

    A build that refuses the approved list raises ``RuntimeError`` naming it, as the engine's two
    narrowers do. The engine's wrappers turn theirs into a config refusal (BACKLOG #2484); the tray
    is not a config seam, so it keeps ``RuntimeError``. An ``ssl.SSLError`` here would read as
    "cannot load the engine certificate" to :func:`build_verify` and :func:`load_pin`, which is not
    what failed.

    The SHA-224 signature schemes are narrowed too, through the engine's one copy of that
    narrowing (:func:`messagefoundry.tls_sigalgs.narrow_signature_algorithms`, BACKLOG #3414; ADR
    0113, amendment of 2026-10-20)."""
    try:
        ctx.set_ciphers(f"@SECLEVEL={ctx.security_level}:" + ":".join(_APPROVED_TLS12_SUITES))
        target = getattr(ctx, "_ctx", ctx)
        if hasattr(target, "set_ciphersuites"):
            target.set_ciphersuites(":".join(_APPROVED_TLS13_SUITES))
    except ssl.SSLError as exc:
        raise RuntimeError(
            f"this Python/OpenSSL build refuses the tray's approved TLS suites: {exc}"
        ) from exc
    narrow_signature_algorithms(ctx)
    return ctx


def _pinned_context(cacert: str) -> ssl.SSLContext:
    """A verifying context whose ONLY trust anchor is ``cacert``. Raises if it cannot be loaded."""
    return _narrow_to_approved_suites(ssl.create_default_context(cafile=cacert))


def read_pin(cacert: str) -> bytes | None:
    """The pin file's bytes now, or ``None`` when it cannot be read. Quiet, for a caller that polls."""
    try:
        return Path(cacert).read_bytes()
    except OSError:
        return None


#: What :func:`load_pin` returns: the pin's bytes, and a context built from exactly those bytes.
type LoadedPin = tuple[bytes, ssl.SSLContext]


def load_pin(cacert: str) -> LoadedPin | None:
    """The pin's bytes and a context built from exactly those bytes, or ``None`` if it will not load.

    Quiet, for a caller that retries on its next tick. It tests LOADING rather than existence,
    because the engine writes the file non-atomically: a file that exists can still be empty or
    half-written, and an unreadable one exists too.

    The file is read on both sides of the load, and a difference returns ``None``. Without that, a
    rewrite landing between the read and the load would leave the caller recording one certificate
    for a tick while its context trusts another. A caller that rebuilds on a change of bytes would
    correct that on its next tick, so the second read saves a spare rebuild rather than closing a
    permanent gap. It cannot see a file that changes and changes back within the load. The context
    still loads through ``cafile``, so what a pin may hold is unchanged.

    A build that refuses the approved TLS lists is not a pin that will not load, so it raises
    ``RuntimeError`` (:func:`_narrow_to_approved_suites`) rather than returning ``None``.
    """
    before = read_pin(cacert)
    if before is None:
        return None
    try:
        context = _pinned_context(cacert)
    except (OSError, ssl.SSLError):
        return None
    if read_pin(cacert) != before:
        return None  # rewritten mid-load: which bytes the context holds is unknown
    return before, context


def build_verify(engine_url: str, cacert: str | None = None) -> ssl.SSLContext | bool:
    """The ``verify=`` httpx should use for ``engine_url`` — pinned TLS, OS-trust-store TLS, or ``True``.

    Only an https URL gets a context: httpx ignores ``verify`` for plaintext http, and building
    one there would make an http-only tray import ``truststore`` for nothing. The ``True`` returned
    for http is httpx's own default, not a relaxation — there is no code path that yields ``False``.

    ``cacert`` pins trust to exactly that PEM. **A pin that cannot be loaded falls back to the OS
    trust store, which still verifies.** The common cause is a tray started before the engine's
    first run, when the pair is not minted yet. The poller rebuilds its client once the pin loads
    (see :func:`load_pin`); until then the engine reads as down, and the warning names the path.
    """
    if not is_tls_url(engine_url):
        return True
    if cacert is not None:
        try:
            return _pinned_context(cacert)
        except (OSError, ssl.SSLError) as exc:
            log.warning(
                "cannot load the engine certificate %s (%s); verifying against the OS trust store "
                "until it can be loaded.",
                cacert,
                exc,
            )
    # Lazily imported so the http path never pays for it, matching apiclient's convention.
    import truststore

    # A FRESH context per call, never a module-level singleton: truststore mutates a shared inner
    # context mid-handshake, so two clients sharing one context could race into CERT_NONE (the
    # hazard auth/oidc_http.py documents). One context per client keeps that unreachable. Narrowed
    # like the pinned branch, so the suite list does not depend on which trust model was picked.
    return _narrow_to_approved_suites(truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT))


def make_probe_client(
    engine_url: str,
    timeout: float = DEFAULT_TIMEOUT_S,
    *,
    cacert: str | None = None,
    pinned: ssl.SSLContext | None = None,
) -> httpx.Client:
    """A tokenless httpx client for probing: short timeout, no redirect-follow by default.

    ``pinned`` is a context :func:`load_pin` already built from ``cacert``, and it is used as it is.
    That is how the poller keeps the context tied to the exact bytes it recorded: letting this
    function load the file again would reopen the gap :func:`load_pin` closes, and a half-written
    file at that moment would silently swap the pin for the OS trust store.

    Never carries an ``Authorization`` header — the whole point of the tray's boundary. An https
    engine URL gets a verifying TLS context (see :func:`build_verify`); a failed verification
    surfaces as an ``httpx.HTTPError`` and therefore as ``DOWN``/``UNKNOWN``, never as a silent
    downgrade to an unverified connection.

    **ASVS 4.2.5 — a NAMED residual, not an oversight.** ``engine_url`` is not length-bounded the way
    the outbound transports and ``apiclient`` are. Three facts make that proportionate rather than a
    gap, and all three must stay true or this needs revisiting: the client is **tokenless** (no
    credential can overflow), the URL is **local operator config** pointing at this host's own engine
    (not attacker-influenceable and not message-derived), and ``tray/`` is deliberately stdlib+httpx
    only (ADR 0113) — importing ``transports/`` to share the constant would breach the same layering
    ADR 0088 protects for ``apiclient``, and a third copy of an 8192 that nothing pins is worse than
    a documented absence. If the tray ever carries a token or takes a remote URL, close it.
    """
    return httpx.Client(
        base_url=engine_url.rstrip("/"),
        timeout=timeout,
        follow_redirects=False,
        verify=pinned if pinned is not None else build_verify(engine_url, cacert),
        # BACKLOG #300: never through a web proxy. httpx would read HTTPS_PROXY, ALL_PROXY and the
        # Windows system proxy, without that proxy's local-address bypass, and would run the TLS
        # leg to an https proxy on httpcore's own context rather than the narrowed one above. The
        # probe's target is this host's own engine, so no proxy belongs on it.
        trust_env=False,
    )
