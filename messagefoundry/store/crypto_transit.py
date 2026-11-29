# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""``vault_transit`` store cipher — bulk at-rest crypto INSIDE Vault/OpenBao Transit (ADR 0138).

This is a :class:`~messagefoundry.store.crypto.Cipher`, **not** a KeyProvider. The ADR 0019 KeyProvider
seam only *sources* the DEK bytes — ``make_cipher`` then feeds them to an **in-process** ``AESGCM``, so the
plaintext DEK lands in engine heap for the bulk work (the ASVS 13.3.3 residual). ``TransitCipher`` replaces
the cipher object itself: every ``encrypt``/``decrypt`` is a Transit ``encrypt_data``/``decrypt_data`` call,
so **the data-encryption key never leaves the isolated module** and never enters this process. ASVS 5.0's
13.3.3 names "a vault" as a qualifying isolated security module; sibling 13.3.1's L3 *hardware* clause still
wants the vault itself HSM-sealed (deployment tier — see the ADR).

**At-rest form.** Values are stored as ``mfenc:v3:`` + Transit's own ``vault:v1:…`` ciphertext (a new
marker version — the in-process ``mfenc:v1`` / ``mfenc:v2`` / ``mfenc:v4`` values are our-nonce AES-GCM and
stay unchanged). ``is_encrypted`` / the stores' ``mfenc:%`` find-all scans recognise it; only ``TransitCipher``
decodes it.

**Cell-binding (ASVS 11.3.3) for free.** The store passes ``aad=cell_aad(table, column, *pk)`` at every
call; we forward it as Transit's ``associated_data``, so a v3 blob cut-and-pasted into another cell fails
the tag inside Transit → :class:`CipherError` (verified against OpenBao 2.6.0). Encrypt and decrypt of the
same cell see the same stable AAD, so binding is symmetric by construction.

**Audit chain (keyed IN Transit).** :meth:`audit_mac_key` returns ``None`` — there is no in-heap DEK to
HKDF a raw HMAC key from — but the chain is **not** keyless: :meth:`audit_mac_fn` hands the store a
Transit-backed MAC (:meth:`audit_hmac` → Transit ``generate_hmac``), so every audit row's MAC is computed
INSIDE the isolated module and the key never enters heap. The walk checks each stored row MAC with
Transit ``verify`` (:meth:`verify_audit_hmac`), never by regenerating it. This lifts the audit chain
from keyless SHA-256 (tamper-evident) to forgery-**resistant** (ADR 0138 §To-resolve, closing the
ASVS 16.4.2 residual for this mode). The MAC key defaults to the data key and is overridable to a dedicated Transit key via
``MEFOR_STORE_TRANSIT_AUDIT_KEY`` for domain separation.

**Fail-closed (ADR 0138).** At least missing config, a key name that is not a Transit key name
(BACKLOG #6010), an unreachable/unknown Transit key, or a key whose TYPE cannot run the operation
asked of it (BACKLOG #1166) raises
:class:`~messagefoundry.store.keyprovider.KeyProviderError` at construction (``open_store`` propagates it
→ ``serve`` refuses to start, never an in-process fallback). A per-operation Transit failure raises :class:`CipherError` — the
store's existing at-rest error discipline. On ``encrypt`` and ``decrypt``, a failure that gave no verdict
on the value (Transit unreachable, or answering that it cannot serve now) raises its subclass
:class:`~messagefoundry.store.crypto.CipherUnavailableError` instead (BACKLOG #3734). **No plaintext/PHI is EVER placed in a message** (only the
exception TYPE): the base64 plaintext handed to Transit is the message body. The one exception is a
refusal of the Vault hop or its reply, whose text is fixed and is kept whole (BACKLOG #2318; see
:func:`~messagefoundry.store.keyprovider_vault.vault_failure_text`).

``hvac`` is the optional ``[vault]`` extra, lazy-imported via
:func:`~messagefoundry.store.keyprovider_vault._build_client` (shared with the KEK-unwrap provider so there
is ONE Vault client-construction path); the base install pulls zero Vault SDK.
"""

from __future__ import annotations

import base64
import contextlib
import logging
import queue
import sys
import threading
import time
import weakref
from collections.abc import Callable, Mapping, Sequence
from typing import TYPE_CHECKING, Any, Literal

from messagefoundry.logging_guard import _last_resort
from messagefoundry.redaction import json_loads_or_refusal
from messagefoundry.store.crypto import (
    _V3_PREFIX,
    AUDIT_TRANSIT_HASH_ALGO,
    BATCH_MAX_CHARS,
    BATCH_MAX_ITEMS,
    MARKER_PREFIX,
    AuditKeyVersionRefusedError,
    AuditKeyVersionUnverifiedError,
    AuditMacMalformedError,
    AuditMacVerifier,
    AuditVerifyTimedOutError,
    CipherError,
    CipherItem,
    CipherUnavailableError,
    TransitSealRefused,
    UnauthenticatedCipherError,
    UnboundAAD,
    _UnmarkedPolicy,
    b64_chars,
    batch_chars,
    decrypt_or_error,
    detached,
    gave_no_verdict,
    require_bound_aad,
)
from messagefoundry.store.keyprovider import KeyProviderError
from messagefoundry.store.keyprovider_vault import (
    _EXTRA,
    TRANSIT_KEY_TYPES_AUDIT,
    TRANSIT_KEY_TYPES_DATA,
    TRANSIT_MOUNT,
    _build_client,
    _recorded_refusal,
    _vault_ca_kwargs,
    checked_transit_key_name,
    is_transit_key_name,
    is_vault_bad_request,
    is_vault_forbidden,
    is_vault_timeout_reply,
    is_vault_unavailable,
    require_transit_key_type,
    store_vault_hop,
    transit_key_name_setting,
    vault_failure_text,
)
from messagefoundry.store.row_seal import configure_transit_bulk_workers, transit_mac_version
from messagefoundry.store.token_renewal_rule import renewable_flag, token_renewed

if TYPE_CHECKING:
    from messagefoundry.config.settings import StoreSettings
    from messagefoundry.config.tls_policy import HopPosture

log = logging.getLogger(__name__)

#: The `[store].cipher_provider` value that selects this cipher.
PROVIDER_NAME = "vault_transit"

#: The (connect, read) timeout, in seconds, of every Transit request this cipher sends (BACKLOG
#: #5983). It is the engine's own figure rather than hvac's 30-second default. The store calls the
#: cipher on the event loop, and this does NOT bound how long a stalled Vault can hold the loop:
#: at least name resolution is not timed, the connect figure applies to each address tried, the
#: read figure to each socket read rather than the whole reply, and one cipher call can send
#: several requests (one audit MAC check was measured sending eight, so at least eight). The read
#: figure is hvac's own 30 seconds kept as it was; the connect figure is the engine's tighter one.
#: A request it ends raises a requests timeout, which :func:`_transit_failure` reads as an outage
#: that gave no verdict on the value.
TRANSIT_REQUEST_TIMEOUT_S: tuple[float, float] = (5.0, 30.0)

# Connection reuses the shared Vault wiring (a deployment runs one Vault): the address and token are read
# through keyprovider_vault.store_vault_hop, which refuses either one unset rather
# than let hvac fall back to VAULT_ADDR, VAULT_TOKEN or ~/.vault-token (BACKLOG #2851), and the token goes
# through the one accessor (vault BACKLOG #2595). The DATA key is distinct from keyprovider_vault's KEK
# (that unwraps a DEK; this one encrypts the data directly), so it has its own name.
#: The Transit key the store data is encrypted/decrypted under (the isolated-module data key).
_ENV_TRANSIT_KEY = "MEFOR_STORE_TRANSIT_KEY"
#: The Transit key the audit-chain HMAC is computed under (ADR 0138 §To-resolve follow-up). Optional —
#: unset ⇒ reuse the data key (``_ENV_TRANSIT_KEY``): Transit ``generate_hmac`` works on the AEAD key
#: types (verified against an ``aes256-gcm96`` key), so the audit chain is keyed-in-Transit out of the
#: box in ``vault_transit`` mode. Set it to a DEDICATED Transit key for domain separation from the data
#: key. Either way the type is CHECKED at startup against
#: :data:`~messagefoundry.store.keyprovider_vault.TRANSIT_KEY_TYPES_AUDIT` (BACKLOG #1166); a shared key
#: is held to the narrower data-key set, because it has to do both jobs.
_ENV_AUDIT_KEY = "MEFOR_STORE_TRANSIT_AUDIT_KEY"
#: Texts Transit's ``hmac`` and ``verify`` endpoints answer a refused key VERSION with, lower-cased
#: (vault BACKLOG #6707). Read on 2026-11-10 from Vault ``builtin/logical/transit/path_hmac.go`` and
#: ``sdk/helper/keysutil/policy.go`` (``HMACKey``, ``safeGetKeyEntry``) at commit cbc874e2358f, and
#: from OpenBao, which says the same, at 80e208bf4f83 and 79e101fe2e59. ``version is too new`` was
#: read on 2026-11-11 from Vault's ``pathHMACVerify`` at cbc874e2358f only (BACKLOG #2720); OpenBao
#: was not read for it. They choose only the error's label, never whether the row is a break
#: (:func:`_names_no_version_reason` says where they are looked for).
_VERSION_REFUSAL_TEXTS = (
    "key version does not exist",
    "no such key version",
    "version is too old (disallowed by policy)",
    "no hmac key exists for that key version",
    "version is too new",
)
#: The longest reply body, in characters, that :func:`_reply_errors` parses when hvac parsed none
#: (vault BACKLOG #6707): a body over this many characters is not parsed, and one of up to this
#: many is. Vault's own refusal is far shorter. It bounds both readers of a 400, and a change here changes
#: both. The audit walk's version check reads nothing from a longer body, not even a list hvac
#: parsed. The data-key decrypt's AEAD check (BACKLOG #5650) does not re-parse one, but still reads
#: a list hvac parsed.
_REPARSED_BODY_MAX_CHARS = 64 * 1024
#: The fixed reasons :func:`_names_no_version_reason` gives, and the one a fault reading the 400
#: gives, so none is built while the read may be short of memory (vault BACKLOG #6707).
_OVERSIZE_BODY = f"its body is past the {_REPARSED_BODY_MAX_CHARS}-character bound and was not read"
_NO_ERRORS_LIST = "it carries no errors list"
_NO_VERSION_REFUSAL = "its errors list names no version refusal"
_READ_RAISED = "reading it raised"
#: The reason an audit-MAC 400 is labelled unconfirmed when the probe under the latest version
#: answered no well-formed MAC (vault BACKLOG #6707 item 73, Lander hold 7133673869 on PR 3238).
_PROBE_MALFORMED = "the probe under the latest version answered no well-formed MAC"
#: How :meth:`TransitCipher._refuses_only_version` reads an audit-MAC verify failure: ``""`` for
#: no version refusal, ``"version"`` for one the probe clears, and ``"malformed"`` for one whose
#: probe answered no well-formed MAC. Compare it by value; ``"malformed"`` is no refusal by Transit.
_ProbeReading = Literal["", "version", "malformed"]
#: The failures caught while a 400 is read, which then picks the unconfirmed label, and while that
#: label's warning is made and logged (vault BACKLOG #6707): a step short of memory or stack.
#: Anything else the read raises propagates. No reply is known to cause either: a body past
#: :data:`_REPARSED_BODY_MAX_CHARS` is not read, and the parser,
#: :func:`~messagefoundry.redaction.json_loads_or_refusal`, returns its ``RecursionError`` refusal
#: rather than raising it. Out of memory or stack, a fault on the unconfirmed label's path can still
#: propagate, including one raised after a caught one.
_READ_FAULTS = (MemoryError, RecursionError)
#: The texts Vault and OpenBao Transit answer a data-key ``decrypt`` with, lower-cased, when the
#: value's AEAD tag does not verify under its associated data (BACKLOG #5650): Go's own AEAD error
#: texts, ``crypto/cipher``'s GCM for ``aes256-gcm96`` and ``golang.org/x/crypto``'s
#: ``chacha20poly1305`` for both ChaCha key types, the three
#: :data:`~messagefoundry.store.keyprovider_vault.TRANSIT_KEY_TYPES_DATA` admits. Transit returns
#: the error's text as the 400's one reason. Matched whole, never as a substring. The two texts are
#: the Go libraries' own; that Transit returns them unwrapped was not read from the Vault or OpenBao
#: source here, so a release that wraps them would leave a refused tag plain CipherError, as before.
_AEAD_FAILURE_TEXTS = frozenset(
    {"cipher: message authentication failed", "chacha20poly1305: message authentication failed"}
)


def _reply_errors(exc: Exception, *, bound_parsed: bool = False) -> tuple[object, int | None]:
    """A Vault error's ``errors`` value, and, when it went unread because the body is too long,
    that body's length. hvac fills ``exc.errors`` only when the reply's Content-Type is exactly
    ``application/json``, so a proxy that adds a charset leaves the same JSON in ``exc.text``;
    that is parsed when hvac parsed no JSON (``exc.json`` is None) and the body is at most
    :data:`_REPARSED_BODY_MAX_CHARS` long. With ``bound_parsed``, a body past that bound is
    unread even when hvac parsed it. Callers read only a list."""
    errors: object = getattr(exc, "errors", None)
    body: object = getattr(exc, "text", None)
    if bound_parsed and isinstance(body, str) and len(body) > _REPARSED_BODY_MAX_CHARS:
        return None, len(body)
    if errors is None and getattr(exc, "json", None) is None and isinstance(body, str):
        if len(body) > _REPARSED_BODY_MAX_CHARS:
            return None, len(body)
        parsed, refused = json_loads_or_refusal(body)
        if refused is None and isinstance(parsed, dict):
            errors = parsed.get("errors")
    return errors, None


def _names_no_version_reason(exc: Exception) -> str | None:
    """Why an audit-MAC ``verify`` 400 is NOT read as Vault's own refusal of the key version, or
    ``None`` when it is (vault BACKLOG #6707). It is read as one only when its ``errors`` value
    (:func:`_reply_errors`, ``bound_parsed``) is a list with a text entry holding a
    :data:`_VERSION_REFUSAL_TEXTS` text, in any case. Any other 400 gets a fixed reason, never the
    reply's own text.

    A 400 with a reason may still be a refusal of the version, so the answer chooses only the
    error's text: :class:`~messagefoundry.store.crypto.AuditKeyVersionUnverifiedError` rather than
    its parent."""
    errors, oversize = _reply_errors(exc, bound_parsed=True)
    if oversize is not None:
        return _OVERSIZE_BODY
    if not isinstance(errors, list):
        return _NO_ERRORS_LIST
    for entry in errors:
        if isinstance(entry, str):
            text = entry.lower()
            if any(known in text for known in _VERSION_REFUSAL_TEXTS):
                return None
    return _NO_VERSION_REFUSAL


def _batches(costs: Sequence[int]) -> list[list[int]]:
    """The item indexes, in order, cut into runs under
    :data:`~messagefoundry.store.crypto.BATCH_MAX_ITEMS` and
    :data:`~messagefoundry.store.crypto.BATCH_MAX_CHARS`; an item over the character bound is a
    run of its own (BACKLOG #6706)."""
    runs: list[list[int]] = []
    run: list[int] = []
    size = 0
    for index, cost in enumerate(costs):
        if run and (len(run) >= BATCH_MAX_ITEMS or size + cost > BATCH_MAX_CHARS):
            runs.append(run)
            run, size = [], 0
        run.append(index)
        size += cost
    if run:
        runs.append(run)
    return runs


#: :func:`_batch_replies`' answer for a reply of the right length, every result an object, none
#: of which carries a ``reference`` other than an empty one: a Transit that does not echo it. Its
#: order cannot be checked, so it is not used, and the batch's values are asked for alone, as
#: before batching.
UNECHOED = "unechoed"


def _batch_replies(response: Any, sent: int) -> list[Mapping[str, Any]] | str | None:
    """Transit's ``batch_results``, when it is a list of ``sent`` objects whose ``reference`` is
    each one's own place in the request, as sent (BACKLOG #6706). :data:`UNECHOED` when it is
    ``sent`` objects none of which carries a non-empty ``reference``. ``None`` for any other
    reply, which
    the caller reads as no verdict on any value of the batch. So a reply that drops, adds or
    reorders a result is never zipped onto the request."""
    data = response.get("data") if isinstance(response, dict) else None
    replies = data.get("batch_results") if isinstance(data, dict) else None
    if not isinstance(replies, list) or len(replies) != sent:
        return None
    if not all(isinstance(reply, dict) for reply in replies):
        return None
    if not any(reply.get("reference") for reply in replies):
        return UNECHOED
    if not all(reply.get("reference") == str(place) for place, reply in enumerate(replies)):
        return None
    return replies


def _unasked(failure: CipherError, count: int) -> list[str | CipherError]:
    """``count`` :class:`CipherUnavailableError` copies of a failure that gave no verdict, for
    values of a batch Transit was not asked for, or not answered for, alone. Each carries
    ``failure``'s cause, as ``raise ... from`` sets it, which is what a reader that tells an
    outage from a refusal reads."""
    copies: list[str | CipherError] = []
    for _ in range(count):
        error = CipherUnavailableError(str(failure))
        error.__cause__ = failure.__cause__
        copies.append(error)
    return copies


def _classify_batch_failure(exc: Exception) -> tuple[bool, bool]:
    """Whether a batch request's ``exc`` is Transit giving no verdict
    (:func:`is_vault_unavailable`), and whether it is Vault's HTTP 400 (BACKLOG #6706). Flags
    only: Vault's 400 and 500 bodies to a batch are its whole ``batch_results``, other values'
    plaintext included, and hvac makes that body the error's message (BACKLOG #2085), so the
    caller keeps nothing of ``exc``. Runs inside the caller's handler, so a classifier that
    raises is caught here and logged by type alone. A failure it cannot read reads as a 400:
    the batch's values are asked for alone, and an unknown failure never turns batching off for
    the cipher. An outage is answered before the 400 check runs, so a fault in that check cannot
    discard it (vault BACKLOG #6706 item 7)."""
    unavailable = _classified(is_vault_unavailable, exc)
    if unavailable is None:
        return False, True
    if unavailable:
        return True, False
    bad_request = _classified(is_vault_bad_request, exc)
    return False, bad_request is None or bool(bad_request)


def _classified(check: Callable[[BaseException], bool], exc: Exception) -> bool | None:
    """``check(exc)``, or ``None`` when the check raises, logged by the fault's type alone."""
    try:
        return check(exc)
    except Exception as fault:  # noqa: BLE001 -- see _classify_batch_failure's docstring
        kind = type(fault)  # the class alone, so no frame is tied to the error
        _warn_quietly(
            lambda: ("Transit failure classifier raised %s; read as a 400", kind.__name__)
        )
        return None


#: The six ASCII whitespace characters :func:`_plaintext` removes, and no other character.
_B64_WHITESPACE = " \t\n\r\f\v"


def _plaintext(value: object) -> str | None:
    """Transit's base64 ``plaintext`` as text, with :data:`_B64_WHITESPACE` removed first, so a
    reply that a hop rewrapped opens as it does unwrapped, with one exception (BACKLOG #5964): a
    reply of whitespace alone is refused even if the sealed value was empty, which differs from
    the earlier non-strict decode. ``None`` for at least that reply, a value that is not a
    ``str``, any other character outside the alphabet, bad padding, or bytes that are not UTF-8.
    The empty string opens as itself, and non-zero trailing bits in the last character are still
    accepted. A decode failure returns
    ``None`` rather than raising, so its error cannot carry the decrypted bytes (BACKLOG #2085);
    only ``ValueError`` is caught, so a ``MemoryError`` still propagates."""
    if not isinstance(value, str):
        return None
    # binascii.Error and UnicodeDecodeError are ValueErrors.
    # validate=True: the default drops characters outside the alphabet, so "!!!!" would open as "".
    with contextlib.suppress(ValueError):
        compact = value
        # Checked first so a reply with no whitespace skips the translate.
        if any(c in value for c in _B64_WHITESPACE):
            compact = value.translate(str.maketrans("", "", _B64_WHITESPACE))
            if not compact:
                return None
        return base64.b64decode(compact, validate=True).decode("utf-8")
    return None


#: The fixed input of the probe that tells a refused key version from an outage (BACKLOG #2337).
#: It carries no row data, so no row can decide the probe's answer.
_VERSION_PROBE_BYTES = b"messagefoundry audit key version probe"
#: :data:`_VERSION_PROBE_BYTES` in base64, as Transit takes it.
_VERSION_PROBE_INPUT = base64.b64encode(_VERSION_PROBE_BYTES).decode("ascii")


def _is_aead_failure_text(text: object) -> bool:
    """Whether ``text`` is, whole once stripped and lower-cased, one of
    :data:`_AEAD_FAILURE_TEXTS`."""
    return isinstance(text, str) and text.strip().lower() in _AEAD_FAILURE_TEXTS


def _names_aead_failure(exc: Exception) -> bool:
    """Whether a data-key ``decrypt`` failure is Vault's HTTP 400 whose every reason is the AEAD's
    own authentication failure (BACKLOG #5650): the value's tag did not verify under its
    associated data. Only an ``errors`` list is read (:func:`_reply_errors`). Any other 400, a
    key-version refusal or a malformed ciphertext among them, and any other status, is False."""
    if not is_vault_bad_request(exc):
        return False
    errors, oversize = _reply_errors(exc)
    if oversize is not None:
        _log_unread_decrypt_body(oversize)
        return False
    return isinstance(errors, list) and bool(errors) and all(map(_is_aead_failure_text, errors))


#: The seconds within which each :func:`_warn_when_due` warning is logged at most once per process
#: unless logging it raises, and :func:`_report_unlogged`'s rate limit (vault BACKLOG #5650, #6707). A proxy can cause one on every
#: read or every row; once is the signal.
_WARNING_LOG_INTERVAL_S = 3600.0
#: When each such warning, by kind, was last logged.
_logged_at: dict[object, float] = {}
_logged_at_lock = threading.Lock()


#: What :func:`_report_unlogged` writes, by the step that failed, when even naming the failure's
#: class fails: the log call, building the warning, or the warning's rate limit.
_WARNING_UNLOGGED = "a Transit cipher warning could not be logged"
_WARNING_UNBUILT = "a Transit cipher warning could not be built"
_WARNING_UNTHROTTLED = "a Transit cipher warning's rate limit failed"
#: What :func:`_report_unlogged` writes when its own rate limit fails, before its report.
_REPORT_UNTHROTTLED = "a Transit cipher warning report's rate limit failed"

#: A warning built on demand: the ``log.warning`` message and its arguments.
_WarningParts = Callable[[], tuple[object, ...]]


def _report_unlogged(
    fault: BaseException, site: object = None, what: str = _WARNING_UNLOGGED
) -> None:
    """Report, on the last-resort stderr line, that a warning failed at the step ``what`` names,
    by the failure's class alone. The line is written at most once in
    :data:`_WARNING_LOG_INTERVAL_S` for each ``site``, step and failure class, a callable ``site``
    standing for its code, so a log path that fails on every read cannot flood stderr. When that
    bookkeeping itself fails, :data:`_REPORT_UNTHROTTLED` is written, then the line. The text falls
    back to ``what`` alone when building it fails, and
    :func:`~messagefoundry.logging_guard._last_resort` suppresses a failure of the write."""
    try:
        slot = ("unlogged", getattr(site, "__code__", site), what, type(fault))
        now = time.monotonic()
        with _logged_at_lock:
            last = _logged_at.get(slot)
            if last is not None and now - last < _WARNING_LOG_INTERVAL_S:
                return
            _logged_at[slot] = now
    except Exception:  # noqa: BLE001 -- reported by a fixed literal, then the line is written
        _last_resort(_REPORT_UNTHROTTLED)
    text = what
    with contextlib.suppress(Exception):
        text = f"{what} ({ascii(type(fault).__name__)})"
    _last_resort(text)


def _warn_quietly(
    build: _WarningParts, *, stacklevel: int = 2, site: object = None, error: bool = False
) -> bool:
    """``log.warning(*build())`` under a guard, and whether that call returned without raising
    (vault BACKLOG #6707); a handler that swallows its own write failure still counts as returned.
    ``build`` is called inside the guard. A failure is reported by :func:`_report_unlogged` under
    ``site``, by default ``build``, so each call site is rate-limited apart. The record names the
    caller ``stacklevel`` frames up. ``error`` logs it with ``log.error`` instead, under the same
    guard (BACKLOG #5609)."""
    where = build if site is None else site
    try:
        parts = build()
    except Exception as fault:  # noqa: BLE001 -- see the docstring; reported, not swallowed
        _report_unlogged(fault, where, _WARNING_UNBUILT)
        return False
    try:
        (log.error if error else log.warning)(*parts, stacklevel=stacklevel)
    except Exception as fault:  # noqa: BLE001 -- see the docstring; reported, not swallowed
        _report_unlogged(fault, where)
        return False
    return True


def _warn_when_due(kind: Callable[[], object], build: _WarningParts) -> None:
    """Log the warning ``build`` makes, rate-limited per key ``kind()`` returns by
    :data:`_WARNING_LOG_INTERVAL_S`, with at least the exceptions below. The slot is taken before
    the warning, so concurrent callers emit it at most once. When building or logging the warning
    fails, or a fault escapes it, the slot is given back, to the time it held before or to empty,
    unless a later caller has taken it since; when giving it back fails too, the slot stays taken
    for the interval. A failure building the key, or in the slot's bookkeeping, is reported by
    :func:`_report_unlogged` naming that step, and the warning is then not logged. Where
    :func:`_report_unlogged` itself raises, out of memory or stack, the exception propagates."""
    try:
        key = kind()
    except Exception as fault:  # noqa: BLE001 -- see the docstring; reported, not swallowed
        _report_unlogged(fault, kind, _WARNING_UNBUILT)
        return
    try:
        with _logged_at_lock:
            last = _logged_at.get(key)
            now = time.monotonic()
            if last is not None and now - last < _WARNING_LOG_INTERVAL_S:
                return
            _logged_at[key] = now
    except Exception as fault:  # noqa: BLE001 -- see the docstring; reported, not swallowed
        _report_unlogged(fault, kind, _WARNING_UNTHROTTLED)
        return
    emitted = False
    try:
        emitted = _warn_quietly(build, stacklevel=3, site=key)
    finally:
        if not emitted:
            try:
                with _logged_at_lock:
                    if _logged_at.get(key) == now:  # give it back unless a later caller took it
                        if last is None:
                            del _logged_at[key]
                        else:
                            _logged_at[key] = last
            except Exception as fault:  # noqa: BLE001 -- see the docstring; reported, not swallowed
                _report_unlogged(fault, kind, _WARNING_UNTHROTTLED)


def _log_unread_decrypt_body(length: int) -> None:
    """Log, when due (:func:`_warn_when_due`), that a data-key decrypt 400 was not read for its
    AEAD reason because its body is past :data:`_REPARSED_BODY_MAX_CHARS`, so the refusal stays
    the cipher's plain error."""
    _warn_when_due(
        lambda: "decrypt-body-unread",
        lambda: (
            "a Transit data-key decrypt got a 400 whose %d-character body is past the "
            "%d-character bound; not read as a tag refusal, so the value keeps the cipher's "
            "plain error",
            length,
            _REPARSED_BODY_MAX_CHARS,
        ),
    )


def _probe_mac_version(answer: object) -> int | None:
    """The key version a probe's ``answer`` names when it is a well-formed Transit MAC, by
    :func:`~messagefoundry.store.row_seal.transit_mac_version`; ``None`` for any other answer,
    whatever its type (vault BACKLOG #6707 item 73)."""
    return transit_mac_version(answer) if isinstance(answer, str) else None


def _unconfirmed_warning(
    audit_key: str, version: int, cause: str, raised: str
) -> tuple[Callable[[], object], _WarningParts]:
    """The :func:`_warn_when_due` key and text for an audit-MAC 400 labelled unconfirmed because
    of ``cause`` (vault BACKLOG #6707); ``raised`` names the read's fault class, or is empty."""
    return (
        lambda: ("unconfirmed", audit_key, cause, raised),
        lambda: (
            "an audit MAC verify at key version %d got a 400 labelled unconfirmed, because %s%s "
            "(key=%r); logged at most once in %d seconds per process for this key and this cause "
            "unless logging it raises",
            version,
            cause,
            " " + raised if raised else "",
            audit_key,
            _WARNING_LOG_INTERVAL_S,
        ),
    )


def _transit_failure(op: str, key: str, exc: Exception) -> CipherError:
    """The error an ``encrypt`` or ``decrypt`` raises for ``exc``: :class:`CipherUnavailableError`
    where Transit gave no verdict on the value (BACKLOG #3734); for a ``decrypt``,
    :class:`UnauthenticatedCipherError` where Vault refused the value's AEAD tag
    (:func:`_names_aead_failure`, BACKLOG #5650); else plain :class:`CipherError`. The audit HMAC
    keeps plain :class:`CipherError`; this split is for the data key alone, and the tag refusal for
    its decrypt alone.

    The outage's text is the key id and ``exc``'s type name only, a reply refusal's fixed text
    left out, because the upload routes log it; a refusal keeps :func:`vault_failure_text`.

    Runs inside the caller's ``except``, so a classifier fault must not replace the type-only
    error: anything it raises reads as a plain refusal, the side the split keeps when it cannot
    tell."""
    try:
        unavailable = is_vault_unavailable(exc)
        unauthenticated = op == "decrypt" and not unavailable and _names_aead_failure(exc)
    except Exception as fault:  # noqa: BLE001 -- see the docstring; the caller raises CipherError
        kind = type(fault)  # the class alone, so no frame is tied to the error
        _warn_quietly(
            lambda: ("Transit failure classifier raised %s; read as a refusal", kind.__name__)
        )
        unavailable = unauthenticated = False
    if unavailable:
        return CipherUnavailableError(f"Transit {op} failed (key={key!r}): {type(exc).__name__}")
    refused = f"Transit {op} failed (key={key!r}): {vault_failure_text(exc)}"
    return UnauthenticatedCipherError(refused) if unauthenticated else CipherError(refused)


def _build_failure(op: str, key: str, exc: Exception) -> CipherError:
    """The error a data-key ``encrypt`` or ``decrypt`` gives when the calling thread's client
    could not be built (BACKLOG #5963), its text the one :func:`_transit_failure` gives ``exc``.

    For a ``decrypt`` it is always :class:`CipherUnavailableError`: Transit was never asked, so it
    gave no verdict on the value, and a cell walk that reads :func:`gave_no_verdict` would stop as
    could-not-run rather than mark every cell damaged. For an ``encrypt`` it stays what
    :func:`_transit_failure` reads ``exc`` as, so a build failure that classifier does not read as
    an outage is not raised as :class:`CipherUnavailableError`. :func:`gave_no_verdict` also reads
    the cause, so a build failure whose cause is an ``OSError`` still reads as no verdict there. A
    stage handoff does not read the class at all."""
    error = _transit_failure(op, key, exc)
    if op == "decrypt" and not isinstance(error, CipherUnavailableError):
        error = CipherUnavailableError(str(error))
    return error


def _close_client(client: object, owner: int) -> None:
    """Close an hvac client's pooled connections, best-effort, only on ``owner``, the thread that
    holds the client (BACKLOG #5963). On any other thread it does nothing, and the client is left
    to garbage collection. A close that raises is logged by the exception's type alone, through
    :func:`_warn_quietly`, so a failing log handler does not raise out of here either."""
    if threading.get_ident() != owner:
        return
    closer = getattr(getattr(client, "adapter", None), "close", None)
    if not callable(closer):
        return
    try:
        closer()
    except Exception as exc:  # noqa: BLE001 -- a close is best-effort; logged, not raised
        name = type(exc).__name__
        _warn_quietly(lambda: ("closing a Transit client's connections raised %s", name))


def _connection_pools(client: object) -> list[Any]:
    """The urllib3 connection pools behind an hvac client's requests session, read without
    closing anything: each mounted adapter's pool manager and proxy managers. Reading a pool marks
    it recently used in its manager. A client that is not built that way, such as a test's fake or
    a client from a requests or urllib3 release laid out otherwise, has none."""
    session = getattr(getattr(client, "adapter", None), "session", None)
    mounted = getattr(session, "adapters", None)
    if not isinstance(mounted, Mapping):
        return []
    pools: list[Any] = []
    for http_adapter in list(mounted.values()):
        proxies = getattr(http_adapter, "proxy_manager", None)
        managers = [getattr(http_adapter, "poolmanager", None)]
        if isinstance(proxies, Mapping):
            managers.extend(proxies.values())
        for manager in managers:
            container: Any = getattr(manager, "pools", None)
            keys = getattr(container, "keys", None)
            if not callable(keys):
                continue
            for key in keys():
                pool = container.get(key)
                # One adapter can be mounted on several prefixes; each pool is listed once.
                if pool is not None and all(pool is not seen for seen in pools):
                    pools.append(pool)
    return pools


def _close_one(conn: Any) -> None:
    """Close one idle pooled connection, a close that raises logged by its type alone."""
    try:
        conn.close()
    except OSError as exc:  # ssl.SSLError included; a close is best-effort, logged, not raised
        name = type(exc).__name__
        _warn_quietly(lambda: ("closing an idle Transit connection raised %s", name))


def _close_idle_connections(client: object) -> None:
    """Close the connections idle in an hvac client's pools, from any thread (BACKLOG #5963,
    #8288 item 1), best effort, without closing the client, its session or its pools.

    An idle connection sits in its pool's queue and no thread is using it, and urllib3 takes
    and returns connections through that queue, which is thread-safe. Each idle connection is taken
    out and closed, and an empty slot is put back so the pool keeps its size. A connection checked
    out by a request in flight is not in the queue, so it is never touched: it returns to its pool
    when its request ends, and stays open until its own thread releases the client. A request
    that asks its pool for a connection while the queue is drained opens a new one, which urllib3
    may then close as surplus when it is returned. A close that raises ``OSError`` is logged by its
    type alone, and the drain goes on; any other failure ends this client's drain and is logged
    the same way."""
    try:
        for pool in _connection_pools(client):
            slots = getattr(pool, "pool", None)
            if slots is None:  # a pool already closed
                continue
            # Drained whole before any slot goes back: the queue is LIFO, so a slot put back at
            # once would be the next one taken.
            idle: list[Any] = []
            with contextlib.suppress(queue.Empty):
                while True:
                    idle.append(slots.get(block=False))
            for conn in idle:
                try:
                    if conn:
                        _close_one(conn)
                finally:  # one slot back per item taken, whatever the close did
                    with contextlib.suppress(queue.Full):  # a request returned its own meanwhile
                        slots.put(None, block=False)
    except Exception as exc:  # noqa: BLE001 -- a close is best-effort; logged, not raised
        name = type(exc).__name__
        _warn_quietly(lambda: ("closing a Transit client's idle connections raised %s", name))


class _ThreadClient:
    """One thread's own hvac client (BACKLOG #5963). :attr:`release` closes it only when it runs
    on that thread. Run on any other thread, as when the cipher is collected there, it leaves the
    client to garbage collection. weakref's exit hook does not run it."""

    __slots__ = ("__weakref__", "client", "generation", "release")

    def __init__(self, client: Any, generation: int) -> None:
        self.client = client
        self.generation = generation
        self.release = weakref.finalize(self, _close_client, client, threading.get_ident())
        self.release.atexit = False


#: How long after a failed client build, token lookup or renewal the next try is made, in seconds,
#: unless the token lapses sooner (BACKLOG #5609).
_RENEW_RETRY_S = 60.0
#: The shortest wait between two renewal steps, so a token with a TTL of a second or two cannot
#: spin the renewal thread.
_RENEW_MIN_WAIT_S = 1.0
#: The longest single wait of the renewal thread. It waits in slices this long and reads the wall
#: clock after each, so a suspended host renews soon after it resumes rather than a suspend late,
#: and no wait passes ``threading.TIMEOUT_MAX``, which a long TTL would on Windows.
_RENEW_SLICE_S = 30.0
#: The shortest time between two ERROR lines for one kind of renewal failure, in seconds. A
#: failure that repeats at each retry is logged once in this window; a new kind is logged at once.
_RENEW_ERROR_INTERVAL_S = 600.0
#: What a refusal for a lapsed token says.
_EXPIRED_TEXT = (
    "the store Vault token has expired; calls are refused until the token renewal reads it as live "
    "again, where it still can, or the store is opened again with a token it can renew"
)
#: What the last-resort stderr line says when logging a renewal step's own fault failed.
_STEP_FAULT_UNLOGGED = "a store Vault token renewal step failed and its error could not be logged"
#: Whether :func:`build_transit_cipher` starts the renewal thread. The test suite turns it off for
#: every test (``tests/conftest.py``), because most of its fake clients answer no token endpoint;
#: the renewal tests drive :meth:`_TokenRenewal.step` themselves or start the thread by hand.
_RENEW_IN_BACKGROUND = True
#: The running renewal for each store token in this process (:class:`_TokenKey`), so every cipher
#: built on one token shares one thread rather than each reopen of a store leaving one more behind
#: (BACKLOG #5609). Guarded by :data:`_RENEWALS_LOCK`; an entry leaves once its thread ends.
_RENEWALS: dict[_TokenKey, _TokenRenewal] = {}
_RENEWALS_LOCK = threading.Lock()


class _TokenKey:
    """A :data:`_RENEWALS` key: a Vault address and a store token. It holds the token each cipher's
    client factory already holds in memory, and its ``repr`` names neither, so no dump of the map
    shows the token."""

    __slots__ = ("_addr", "_token")

    def __init__(self, addr: str, token: str) -> None:
        self._addr = addr
        self._token = token

    def __eq__(self, other: object) -> bool:
        return (
            isinstance(other, _TokenKey)
            and self._addr == other._addr
            and self._token == other._token
        )

    def __hash__(self) -> int:
        return hash((self._addr, self._token))

    def __repr__(self) -> str:
        return "_TokenKey(<store Vault token>)"


class StoreVaultTokenExpired(Exception):  # noqa: N818 -- the name is what a refusal's text shows
    """The store Vault token has lapsed, as the renewal thread confirmed with a failed
    ``auth/token/lookup-self`` past the token's expiry that Vault refused with its 403 (BACKLOG
    #5609). Raised where a Transit call reads its client, in place of the request, so each path
    handles it as it handles a client that could not be built: a data-key ``decrypt`` raises
    :class:`CipherUnavailableError`, no verdict on the value, and the other paths their own
    refusal. Its text is fixed and names no token."""

    def __init__(self, *args: object) -> None:
        # Any args are taken, so copy and pickle can rebuild it from its own.
        super().__init__(*(args or (_EXPIRED_TEXT,)))


def _int_field(mapping: object, key: str) -> int | None:
    """``mapping[key]`` when ``mapping`` is a mapping and the value a real int, else ``None``."""
    value = mapping.get(key) if isinstance(mapping, Mapping) else None
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _renewable(mapping: object) -> bool:
    """Whether a Vault token reply leaves the token renewable: only ``renewable: false`` says it is
    not. A reply that leaves the flag out, as a trimmed body could, is read as renewable, so the
    renewal is attempted, as the renew path reads its own reply; a token Vault will not renew then
    fails that renewal, which is logged at ERROR, rather than lapsing unrenewed. The rule is
    :func:`~messagefoundry.store.token_renewal_rule.renewable_flag`, which check-privileges reads
    too."""
    return renewable_flag(mapping.get("renewable") if isinstance(mapping, Mapping) else None)


def _monotonic_clock() -> Callable[[], float]:
    """The clock the renewal is scheduled on: a monotonic clock, so a step of the wall clock,
    backward or forward, cannot move a renewal past the token's expiry. Where the platform has one
    (Linux), the monotonic clock that also counts the time the host or VM was suspended, since
    Vault counts a token's TTL through a suspension; elsewhere ``time.monotonic``."""
    if sys.platform == "linux":
        return lambda: time.clock_gettime(time.CLOCK_BOOTTIME)
    return time.monotonic


def _log_error(build: _WarningParts) -> bool:
    """``log.error(*build())`` under :func:`_warn_quietly`'s guard, so a failing log handler
    cannot end the renewal thread; whether the log call returned without raising."""
    return _warn_quietly(build, stacklevel=3, error=True)


class _TokenRenewal:
    """Keeps the store token a :class:`TransitCipher` holds alive, on a thread of its own (BACKLOG
    #5609).

    :func:`build_transit_cipher` reads the token once, so without this a periodic token, or a
    renewable token with a TTL, would lapse in a long-running ``serve`` and every Transit call
    after that would be refused until the store was opened again. :meth:`start` runs
    :meth:`step` on a daemon thread, never on the event loop or on a Transit caller's thread, so
    no store call waits on a token round trip. Each step builds a client of its own with the
    cipher's factory, so it shares no requests session with any other thread, and closes it after.

    The first step reads the token's TTL and renewability with ``auth/token/lookup-self``. A
    renewable token with a TTL is then renewed with ``auth/token/renew-self`` once half of the TTL
    it has left has passed, and again after each renewal on the lease it grants. A token with no
    TTL does not expire, so the thread ends. A token that is not renewable is logged at WARNING
    with its TTL and looked up again once it should have lapsed. Vault still ends a token at its
    max TTL where it has one, and a renewal that grants less than the one before is logged at
    WARNING. What that does to how long a token stays valid is stated once, in the Transit
    cipher's row of ``docs/SECURITY.md``.

    A failed client build, lookup or renewal is logged at ERROR by its exception class alone, never
    its text or the reply, so no log line carries the token, at most once per
    :data:`_RENEW_ERROR_INTERVAL_S` for one kind of failure, and is tried again after
    :data:`_RENEW_RETRY_S`, or sooner when the token lapses sooner. Once the token's expiry has
    passed, the next step looks it up rather than renewing it; when Vault refuses that lookup with
    its 403, the token is read as lapsed, that is logged at ERROR, and :meth:`check` then refuses
    every Transit call with :class:`StoreVaultTokenExpired`. Any other lookup failure, an outage
    among them, is logged and retried and refuses nothing. Lookups go on at the retry interval, and
    one that answers with a TTL again lifts the refusal. A lookup refused with its 403 while the
    token is not read as lapsed is a token without the lookup-self capability:
    :meth:`_lookup_refused` renews it instead, or, when renew-self is refused too, watches the
    last read expiry without calling Vault (:meth:`_watch`), logging it once at ERROR either way;
    a renew-only token is read as lapsed from a renewal refused past its expiry. The schedule runs
    on a monotonic clock (:func:`_monotonic_clock`). One renewal serves every cipher built on the
    same token in the process while it renews normally (:func:`_shared_renewal`), so reopening a
    store adds no thread. The thread stops once every cipher it serves is collected, or on
    :meth:`stop`; no store close stops it, because stores can share a cipher."""

    def __init__(
        self, client_factory: Callable[[], Any], *, clock: Callable[[], float] | None = None
    ) -> None:
        self._client_factory = client_factory
        # Monotonic, so a wall-clock step cannot delay a renewal past the expiry (_monotonic_clock).
        self._clock = _monotonic_clock() if clock is None else clock
        self._stop = threading.Event()
        #: When the token lapses unless renewed, as last read, on ``clock``; ``None`` until read.
        self._expires_at: float | None = None
        #: The next step looks the token up rather than renewing it.
        self._lookup_due = True
        #: The lease the last renewal granted, so a shorter one (the max TTL near) is reported.
        self._last_lease: int | None = None
        #: The token lacks ``auth/token/lookup-self`` but renews, so every step renews instead.
        self._renew_only = False
        #: The token can be neither looked up nor renewed, so no step calls Vault: the next step
        #: only reads the token as lapsed once its last read expiry passes (:meth:`_watch`).
        self._watch_only = False
        #: Why renew-self failed when the token went to :attr:`_watch_only`, for the lapse line.
        self._watch_cause = ""
        #: Set by the renewal thread once Vault refused a lookup past the expiry; read by
        #: :meth:`check`.
        self.expired = False
        #: When each kind of failure was last logged, on the monotonic clock, for :meth:`_error`.
        self._errors_at: dict[tuple[str, str], float] = {}
        #: The running thread; the ciphers it was started or claimed for; whether it has ended;
        #: and its :data:`_RENEWALS` key, all under :attr:`_owners_lock`.
        self._thread: threading.Thread | None = None
        self._owners = 0
        self._ended = False
        self._owners_lock = threading.Lock()
        self._key: _TokenKey | None = None
        #: One entry per collected owner not yet counted off :attr:`_owners`, put by
        #: :meth:`_release` with no lock taken and drained under :attr:`_owners_lock`.
        self._released: queue.SimpleQueue[None] = queue.SimpleQueue()
        #: What the thread waits on, so :meth:`_release` and :meth:`stop` wake it at once.
        #: ``SimpleQueue.put`` is safe from a finalizer, which an ``Event.set`` is not.
        self._wake: queue.SimpleQueue[None] = queue.SimpleQueue()
        #: :meth:`_lookup_refused` gave up on a token whose expiry it never read.
        self._gave_up = False

    def _error(self, key: tuple[str, str], build: _WarningParts) -> None:
        """Log ``build`` at ERROR unless ``key`` was logged in the last
        :data:`_RENEW_ERROR_INTERVAL_S`. The slot is taken only once the log call returned, so a
        failed log silences no later try. Only one thread steps a renewal, so no lock is taken."""
        now = time.monotonic()
        last = self._errors_at.get(key)
        if last is not None and now - last < _RENEW_ERROR_INTERVAL_S:
            return
        if _log_error(build):
            self._errors_at[key] = now

    def _step_fault(self, name: str) -> None:
        """Log, by class name alone, a fault a step raised past its own handlers."""
        self._error(
            ("step", name), lambda: ("store Vault token renewal step raised %s; tried again", name)
        )

    def check(self) -> None:
        """Raise :class:`StoreVaultTokenExpired` once the token is read as lapsed, else nothing.
        No I/O: it reads the flag the renewal thread sets, and in :attr:`_watch_only` the clock
        against the last read expiry, so the refusal starts at the expiry, not at the next step."""
        if self.expired:
            raise StoreVaultTokenExpired
        expires_at = self._expires_at
        if self._watch_only and expires_at is not None and self._clock() >= expires_at:
            raise StoreVaultTokenExpired

    def start(self, owner: object) -> threading.Thread:
        """Start the renewal thread, which stops once ``owner``, the cipher, and every cipher
        :meth:`serve` bound since, is collected."""
        thread = threading.Thread(target=self._run, name="transit-token-renewal", daemon=True)
        with self._owners_lock:  # counted before the thread first reads the count
            self._owners += 1
            try:
                thread.start()
            except BaseException:
                self._owners -= 1
                raise
            self._thread = thread
        weakref.finalize(owner, self._release)
        return thread

    def _count_released(self) -> int:
        """Count the collected owners off :attr:`_owners`, and return how many are left. Under
        :attr:`_owners_lock`."""
        while True:
            try:
                self._released.get_nowait()
            except queue.Empty:
                return self._owners
            self._owners -= 1

    def _shareable(self) -> bool:
        """Whether a cipher built now may share this renewal: its thread is alive, not asked to
        stop, still serves a cipher, and renews, with or without lookups. One that went
        watch-only, read the token as lapsed, or gave up, is not shared, so opening the store
        again after the token's policy is fixed tries the token afresh. Under
        :attr:`_owners_lock`."""
        thread = self._thread
        return not (
            thread is None
            or not thread.is_alive()
            or self._ended
            or self._stop.is_set()
            or self._count_released() <= 0
            or self._watch_only
            or self._gave_up
            or self.expired
        )

    def _claim(self) -> bool:
        """Count one more owner when :meth:`_shareable`, for a cipher about to be built; ``False``,
        and nothing counted, otherwise. Under the lock the thread takes to end itself, so it does
        not end for want of owners between this and :meth:`serve`. A step already running can still
        end it, as on a token with no TTL; the new cipher then holds a renewal that ended as a
        fresh one on the same token would have."""
        with self._owners_lock:
            if not self._shareable():
                return False
            self._owners += 1
            return True

    def serve(self, owner: object) -> None:
        """Bind the owner :meth:`_claim` counted to ``owner``, the cipher built on the claim."""
        weakref.finalize(owner, self._release)

    def _release(self) -> None:
        """An owner was collected. A finalizer runs this, possibly inside garbage collection on a
        thread that holds :attr:`_owners_lock` or :data:`_RENEWALS_LOCK`, so it takes no lock: it
        records the release and wakes the thread, which ends itself once no owner is left.
        ``SimpleQueue.put`` is documented as safe to call from a finalizer."""
        self._released.put(None)
        self._wake.put(None)

    def stop(self) -> None:
        """Stop the renewal thread at its next wait; a step already running finishes first."""
        self._stop.set()
        self._wake.put(None)

    def _end(self, *, unowned_only: bool) -> bool:
        """End the thread, marking it ended and leaving :data:`_RENEWALS`, and return ``True``;
        with ``unowned_only``, only once every owner is collected or :meth:`stop` was called."""
        with self._owners_lock:
            if unowned_only and self._count_released() > 0 and not self._stop.is_set():
                return False
            self._ended = True
            self._stop.set()
            key = self._key
        if key is not None:
            with _RENEWALS_LOCK:
                if _RENEWALS.get(key) is self:
                    del _RENEWALS[key]
        return True

    def _run(self) -> None:
        try:
            self._loop()
        finally:  # any exit, a BaseException included, so a dead thread is never shared
            self._end(unowned_only=False)

    def _loop(self) -> None:
        due = self._clock()
        while not self._end(unowned_only=True):
            left = due - self._clock()
            if left > 0:
                with contextlib.suppress(queue.Empty):
                    self._wake.get(timeout=min(left, _RENEW_SLICE_S))
                continue
            try:
                delay = self.step()
            except Exception as exc:  # noqa: BLE001 -- logged by class; the thread keeps going
                try:
                    self._step_fault(type(exc).__name__)
                except Exception:  # noqa: BLE001 -- out of memory or stack: the fixed stderr line
                    _last_resort(_STEP_FAULT_UNLOGGED)
                delay = _RENEW_RETRY_S
            if delay is None:
                return
            due = self._clock() + delay

    def step(self) -> float | None:
        """One lookup or renewal, on the calling thread: the seconds to wait before the next, or
        ``None`` when no further one is needed. Blocking; :meth:`start` runs it off the loop."""
        if self._watch_only:
            return self._watch(self._clock())
        try:
            client = self._client_factory()
        except Exception as exc:  # noqa: BLE001 -- logged by class; tried again
            kind = type(exc)
            self._error(
                ("build", kind.__name__),
                lambda: (
                    "store Vault token renewal could not build a Vault client (%s); tried again",
                    kind.__name__,
                ),
            )
            return self._retry_wait(self._clock())
        try:
            now = self._clock()
            lapsed = self._expires_at is not None and now >= self._expires_at
            if not self._renew_only and (self._lookup_due or lapsed):
                return self._lookup(client, now)
            return self._renew(client, now)
        finally:
            _close_client(client, threading.get_ident())

    def _retry_wait(self, now: float) -> float:
        """The wait after a failure: :data:`_RENEW_RETRY_S`, or half the TTL left when sooner."""
        left = None if self._expires_at is None else self._expires_at - now
        if left is None or left <= 0:
            return _RENEW_RETRY_S
        return max(_RENEW_MIN_WAIT_S, min(_RENEW_RETRY_S, left / 2))

    def _lookup(self, client: Any, now: float) -> float | None:
        try:
            response: Any = client.auth.token.lookup_self()
        except Exception as exc:  # noqa: BLE001 -- logged by class; tried again
            kind = type(exc)
            past = self._expires_at is not None and now >= self._expires_at
            if past and is_vault_forbidden(exc):
                self._lapsed(f"lookup-self failed: {kind.__name__}")
            elif is_vault_forbidden(exc):
                # A 403 before the expiry, or before any is known, is a token without the
                # lookup-self capability, not a lapsed one: renew instead of looking up again.
                return self._lookup_refused(client, now)
            else:
                self._error(
                    ("lookup", kind.__name__),
                    lambda: (
                        "store Vault token: lookup-self failed (%s), so the engine cannot tell "
                        "when the token expires; tried again",
                        kind.__name__,
                    ),
                )
            self._lookup_due = True
            return self._retry_wait(now)
        data = response.get("data") if isinstance(response, Mapping) else None
        ttl = _int_field(data, "ttl")
        if ttl is None or ttl < 0:
            # Vault reports a token with no expiry as ttl 0, so a reply with no int ttl says
            # nothing; it is looked up again rather than read as never expiring.
            self._error(
                ("no ttl", ""),
                lambda: (
                    "store Vault token: lookup-self answered with no ttl, so the engine cannot "
                    "tell when the token expires; tried again",
                ),
            )
            self._lookup_due = True
            return self._retry_wait(now)
        expire_time = data.get("expire_time") if isinstance(data, Mapping) else None
        if ttl == 0 and (self._expires_at is not None or expire_time is not None):
            # A token with a TTL answers 0 in its last second, and only a token with no expiry
            # has no expire_time: lapsing, not never expiring. Looked up again shortly, so its
            # lapse is confirmed.
            self._expires_at = now
            self._lookup_due = True
            return _RENEW_MIN_WAIT_S
        self._answered()
        if ttl == 0:
            return None  # no TTL: the token does not expire, so nothing is left to do
        # The rule check-privileges reads too (token_renewal_rule), so the two cannot disagree.
        flag = data.get("renewable") if isinstance(data, Mapping) else None  # a Mapping: ttl read
        return self._schedule(now, ttl, token_renewed(ttl, flag))

    def _lookup_refused(self, client: Any, now: float) -> float | None:
        """A lookup Vault refused with its 403 while the token is not read as lapsed: the token
        lacks ``auth/token/lookup-self``. A renewal is tried at once. When it renews, the token is
        renewed from then on without lookups, and that is logged at ERROR once. When it fails for
        Vault refusing it (its 403, or its 400 for a token it will not renew), no further call is
        made, rather than draw a refusal at every retry, and that is logged at ERROR once with the
        capability and the remedy. Where an expiry
        was read before, the thread watches it without calling Vault and reads the token as lapsed
        once it passes (:meth:`_watch`), so every Transit call is then refused with
        :class:`StoreVaultTokenExpired`; where none was, the thread ends, since nothing it can call
        tells it when the token lapses. Any other failure, an outage among them, is logged and
        retried."""
        try:
            renewed: Any = client.auth.token.renew_self()
        except Exception as exc:  # noqa: BLE001 -- logged by class
            kind = type(exc)
            if not (is_vault_forbidden(exc) or is_vault_bad_request(exc)):
                # Not Vault refusing the renewal itself (its 403, or its 400 for a token it will
                # not renew): an outage, a 504 or another fault a later try may clear.
                self._error(
                    ("lookup refused", kind.__name__),
                    lambda: (
                        "store Vault token: lookup-self was refused and renew-self failed (%s); "
                        "tried again",
                        kind.__name__,
                    ),
                )
                self._lookup_due = True
                return self._retry_wait(now)
            remedy = (
                "grant the token's policy read on auth/token/lookup-self, and update on "
                "auth/token/renew-self for a renewable token, then open the store again"
            )
            if self._expires_at is None:
                _log_error(
                    lambda: (
                        "store Vault token: lookup-self was refused (Forbidden) and renew-self "
                        "failed (%s), so the token is not renewed and the engine cannot tell when "
                        "it lapses; Transit calls fail with Vault's own refusal after that; %s",
                        kind.__name__,
                        remedy,
                    )
                )
                self._gave_up = True
                return None
            self._watch_only = True
            self._watch_cause = kind.__name__
            left = max(0, int(self._expires_at - now))
            _log_error(
                lambda: (
                    "store Vault token: lookup-self was refused (Forbidden) and renew-self failed "
                    "(%s), so the token is not renewed, and every Transit call is refused once its "
                    "last read expiry passes, in %d s; %s",
                    kind.__name__,
                    left,
                    remedy,
                )
            )
            return self._watch(now)
        self._renew_only = True
        _log_error(
            lambda: (
                "store Vault token: lookup-self was refused (Forbidden), so the token is renewed "
                "with renew-self without lookups, and a lapse is read only from a refused "
                "renewal; grant the token's policy read on auth/token/lookup-self",
            )
        )
        return self._renewed(renewed, now)

    def _renew(self, client: Any, now: float) -> float | None:
        try:
            response: Any = client.auth.token.renew_self()
        except Exception as exc:  # noqa: BLE001 -- logged by class; tried again
            kind = type(exc)
            lapsed = self._expires_at is not None and now >= self._expires_at
            if self._renew_only and lapsed and is_vault_forbidden(exc):
                # No lookup confirms a lapse for this token, so the refused renewal does.
                self._lapsed(f"renew-self failed: {kind.__name__}")
                return self._retry_wait(now)
            if self._expires_at is None:
                state, when = "unknown", "the engine has not read when the token lapses"
            elif now >= self._expires_at:
                state, when = "passed", "the token's last read expiry has passed"
            else:
                state = "ahead"
                left = int(self._expires_at - now)
                when = f"the token lapses in {left} s unless a renewal succeeds"
            self._error(
                ("renew", f"{kind.__name__} {state}"),
                lambda: (
                    "store Vault token renewal failed (%s); tried again, and %s",
                    kind.__name__,
                    when,
                ),
            )
            return self._retry_wait(now)
        return self._renewed(response, now)

    def _renewed(self, response: Any, now: float) -> float | None:
        """Read a renew-self reply: the wait before the next step."""
        if self.expired:  # only a renew-only token is read as lapsed on a renewal; lift it
            self.expired = False
            _warn_quietly(
                lambda: ("store Vault token answers renew-self again; Transit calls resume",)
            )
        auth = response.get("auth") if isinstance(response, Mapping) else None
        lease = _int_field(auth, "lease_duration")
        if lease is None or lease <= 0:
            # A renewal reply with no lease says nothing about when the token ends: look it up.
            self._error(
                ("no lease", ""),
                lambda: (
                    "store Vault token renewal answered with no lease, so the engine looks the "
                    "token up again",
                ),
            )
            self._lookup_due = True
            return self._retry_wait(now)
        before = self._last_lease
        if before is not None and lease < before:
            # Vault grants less than before once the token nears its max TTL.
            _warn_quietly(
                lambda: (
                    "store Vault token renewal granted %d s, less than the %d s before, so the "
                    "token is near its max TTL; replace it before it ends",
                    lease,
                    before,
                )
            )
        self._last_lease = lease
        # Renewed, so renewable unless the reply says outright that it no longer is: a reply that
        # leaves the flag out, as a trimmed body could, does not end the renewal.
        still = _renewable(auth)
        return self._schedule(now, lease, still)

    def _schedule(self, now: float, ttl: int, renewable: bool) -> float:
        """Record a TTL just read, and the wait before the step that acts on it."""
        self._expires_at = now + ttl
        if renewable:
            self._lookup_due = False
            return max(_RENEW_MIN_WAIT_S, ttl / 2)
        # Nothing renews it, so look again once it should have lapsed, to confirm and report it.
        self._lookup_due = True
        _warn_quietly(
            lambda: (
                "store Vault token is not renewable and expires in %d s; Transit calls are "
                "refused after that until the store is opened again with a new token",
                ttl,
            )
        )
        return float(ttl) + _RENEW_MIN_WAIT_S  # just past the expiry, so the lookup confirms it

    def _watch(self, now: float) -> float | None:
        """A step in :attr:`_watch_only`: read the token as lapsed once its last read expiry has
        passed, ending the thread, else the wait until just past it. No call reaches Vault."""
        expires_at = self._expires_at
        if expires_at is not None and now < expires_at:
            return expires_at - now + _RENEW_MIN_WAIT_S
        self._lapsed(f"its expiry passed unrenewed; renew-self failed: {self._watch_cause}")
        return None

    def _lapsed(self, cause: str) -> None:
        """Read the token as lapsed, logging ``cause``, which holds class names only, at ERROR."""
        if self.expired:
            return
        self.expired = True
        if self._watch_only:
            lifted = "until the store is opened again with a token it can renew"
        elif self._renew_only:
            lifted = "until a renewal answers again or the store is opened again with a new token"
        else:
            lifted = "until a lookup answers again or the store is opened again with a new token"
        _log_error(
            lambda: (
                "store Vault token has expired (%s); every Transit call is refused %s",
                cause,
                lifted,
            )
        )

    def _answered(self) -> None:
        """A lookup answered with a TTL: lift a lapsed reading, saying so."""
        if self.expired:
            self.expired = False
            _warn_quietly(
                lambda: ("store Vault token answers lookup-self again; Transit calls resume",)
            )


class TransitCipher(_UnmarkedPolicy):
    """Bulk at-rest cipher whose crypto runs inside Vault/OpenBao Transit — the DEK never enters heap."""

    encrypts = True
    #: Every call is a Transit HTTP round trip, so :func:`~messagefoundry.store.row_seal.cipher_call`
    #: runs it on the row-seal Transit pool rather than inline, and ``cipher_bulk_call`` on the
    #: Transit bulk pool (BACKLOG #3929).
    blocks_on_io = True
    #: This cipher cannot name the keys it holds, and its UnauthenticatedCipherError is Vault's
    #: AEAD refusal of the value itself, never a key it lacks, so
    #: :func:`~messagefoundry.store.cell_tag.open_tagged_cell` reads it as tag drift (BACKLOG #5650).
    names_no_keys = True

    def __init__(
        self,
        client: Any,
        key_name: str,
        audit_key: str | None = None,
        *,
        allow_unmarked: bool = False,
        client_factory: Callable[[], Any] | None = None,
        token_renewal: _TokenRenewal | None = None,
    ) -> None:
        #: Keeps the store token alive on its own thread, and refuses a call once the token has
        #: lapsed (BACKLOG #5609); ``None``: no renewal and no refusal.
        self._token_renewal = token_renewal
        # Both names go into request paths, so they are checked here as well as where the
        # environment is read (BACKLOG #6010 item 9), before the cipher holds any client. Each
        # refusal names the variable the name comes from there.
        checked_transit_key_name(key_name, selector=_ENV_TRANSIT_KEY)
        if audit_key:
            checked_transit_key_name(audit_key, selector=_ENV_AUDIT_KEY)
        # BACKLOG #5963: requests does not document its Session as thread-safe, and this cipher is
        # called on the event loop and in worker threads. With a ``client_factory`` each thread
        # keeps its own client, ``client`` serving the thread that builds the cipher, and this
        # cipher never closes a thread's client from another thread. Without one, every thread
        # shares ``client``.
        self._client_factory = client_factory
        self._shared_client = client
        self._thread_clients = threading.local()
        #: Bumped by :meth:`close_connections`; a thread holding an older one replaces its client.
        self._generation = 0
        #: Every thread's held client, so :meth:`close_connections` can close the connections idle
        #: in another thread's pools without touching that thread's client (BACKLOG #5963).
        self._all_held: weakref.WeakSet[_ThreadClient] = weakref.WeakSet()
        self._all_held_lock = threading.Lock()
        if client_factory is not None:
            self._hold(client, 0)
        self._key = key_name
        # The same unmarked-value refusal as the in-process cipher (BACKLOG #1169, ASVS 11.3.3).
        self._init_unmarked_policy(allow_unmarked)
        # The Transit key the audit-chain HMAC runs under. Defaults to the data key (Transit HMAC works
        # on any key type) so the chain is keyed-in-Transit by default; a dedicated key domain-separates.
        self._audit_key = audit_key or key_name
        # Set once Transit refused a batch, or answered one without a `reference`, and then
        # served its values alone: every later value goes alone too (BACKLOG #6706).
        self._batch_alone = False

    @property
    def _client(self) -> Any:
        """The hvac client the calling thread uses (BACKLOG #5963). With a factory, a thread with no
        current client of its own builds one. A build failure propagates unchanged and is not
        cached: the thread's next call builds again. The data-key paths, ``encrypt`` and
        ``decrypt`` single and batch, read it through :meth:`_thread_client` before their request's
        handler, which turns a build failure into :func:`_build_failure`'s error. The audit-key
        paths read it where they send their request, so a build failure there meets the handling
        a failed request does. Once the renewal thread has read the token as lapsed, this raises
        :class:`StoreVaultTokenExpired` instead, which both paths handle as that build failure
        (BACKLOG #5609); the check reads a flag and makes no request."""
        if self._token_renewal is not None:
            self._token_renewal.check()
        if self._client_factory is None:
            return self._shared_client
        held: _ThreadClient | None = getattr(self._thread_clients, "held", None)
        if held is not None:
            if held.generation == self._generation:
                return held.client
            # Stale: close it before the build, so a build that raises cannot leave it open.
            self._drop_held(held)
        generation = self._generation
        return self._hold(self._client_factory(), generation)

    def _thread_client(self, op: str) -> Any:
        """:attr:`_client` for a data-key ``op``, a build failure raised as
        :func:`_build_failure`'s error with the failure as its cause (BACKLOG #5963)."""
        try:
            return self._client
        except Exception as exc:
            raise _build_failure(op, self._key, exc) from exc

    def _hold(self, client: Any, generation: int) -> Any:
        """Keep ``client`` as the calling thread's own; this cipher closes it only on this thread."""
        held = _ThreadClient(client, generation)
        self._thread_clients.held = held
        with self._all_held_lock:
            self._all_held.add(held)
        return client

    def _drop_held(self, held: _ThreadClient) -> None:
        """Detach the calling thread's ``held`` client, then close it here, under the owner the
        finalizer recorded. The close is called directly rather than through the finalizer,
        which does nothing once weakref's exit hook has run."""
        del self._thread_clients.held
        with self._all_held_lock:
            self._all_held.discard(held)
        if (parts := held.release.detach()) is not None:
            _close_client(*parts[2])

    def close_connections(self) -> None:
        """Close the calling thread's client, close the idle connections of every other thread's,
        and mark those clients stale (BACKLOG #5963).

        This cipher never closes a thread's client from another thread. It does close, best
        effort, from the calling thread, the connections idle in every other thread's pools then
        (:func:`_close_idle_connections`, #8288 item 1), which no thread is using; a connection a
        request has checked out is left alone. Each other thread releases its own client at least
        on its next Transit request, which builds a fresh client, or when it ends before
        interpreter shutdown. The cipher stays usable, since stores can share it. Without a
        factory, the one shared client is left open."""
        if self._client_factory is None:
            return
        held: _ThreadClient | None = getattr(self._thread_clients, "held", None)
        with self._all_held_lock:
            self._generation += 1
            # The clients alone, so a thread that ends meanwhile still releases its own on exit.
            others = [entry.client for entry in self._all_held if entry is not held]
        if held is not None:
            self._drop_held(held)
        for client in others:
            _close_idle_connections(client)

    @property
    def transit_key_name(self) -> str:
        """The Transit data key's NAME, never key material. ``serve`` checks that a recorded
        attestation names it (BACKLOG #2337), because the engine counts no AES-GCM invocations here."""
        return self._key

    def _associated_data(self, aad: bytes | None) -> str | None:
        # Transit's associated_data is base64; None → omit it (symmetric with a None-aad encrypt).
        # BACKLOG #5962: a cell_aad with a None or bool key component never reaches Vault.
        require_bound_aad(aad)
        return base64.b64encode(aad).decode("ascii") if aad is not None else None

    def encrypt(self, plaintext: str, *, aad: bytes | None = None) -> str:
        pt_b64 = base64.b64encode(plaintext.encode("utf-8")).decode("ascii")
        assoc = self._associated_data(aad)
        client = self._thread_client("encrypt")
        try:
            kwargs: dict[str, Any] = {"name": self._key, "plaintext": pt_b64}
            if assoc is not None:
                kwargs["associated_data"] = assoc
            response: Any = client.secrets.transit.encrypt_data(**kwargs)
            ciphertext = response["data"]["ciphertext"]  # "vault:v1:…" — no plaintext, no key
        except Exception as exc:
            # Type-only message: the plaintext going in is PHI; never surface it or the key material.
            raise _transit_failure("encrypt", self._key, exc) from exc
        return self._stored(ciphertext)

    def _stored(self, ciphertext: object) -> str:
        """Transit's ciphertext as the store keeps it, refused when it is not non-empty text."""
        if not isinstance(ciphertext, str) or not ciphertext:
            raise CipherError(f"Transit returned an empty ciphertext (key={self._key!r})")
        return f"{_V3_PREFIX}{ciphertext}"

    def decrypt(
        self, stored: str, *, aad: bytes | None = None, allow_unmarked: bool = False
    ) -> str:
        if not stored.startswith(MARKER_PREFIX):
            # A purged '' passes; any other unmarked value is refused unless policy allows it
            # (BACKLOG #1169) -- the byte-identical twin of the in-process cipher's seam.
            return self._pass_unmarked(stored, aad, allow_unmarked)
        if not stored.startswith(_V3_PREFIX):
            # An mfenc:v1/v2/v4 value is in-process AES-GCM; Transit holds no key that can read it. Fail
            # closed, never mis-decrypt. No command moves such a value into Transit (BACKLOG #2109), so
            # the refusal names none.
            raise CipherError(
                "value was encrypted in-process (mfenc:v1, v2 or v4); the Transit cipher cannot read it, "
                "and no command moves it into Transit (BACKLOG #2109)"
            )
        ciphertext = stored[len(_V3_PREFIX) :]  # the full "vault:v1:…" blob (may contain ':')
        assoc = self._associated_data(aad)
        client = self._thread_client("decrypt")
        try:
            kwargs: dict[str, Any] = {"name": self._key, "ciphertext": ciphertext}
            if assoc is not None:
                kwargs["associated_data"] = assoc
            response: Any = client.secrets.transit.decrypt_data(**kwargs)
            plaintext_b64 = response["data"]["plaintext"]
        except Exception as exc:
            # Covers a failed AEAD tag (wrong cell AAD / corrupt blob) AND transport failure — both fail
            # closed: the first is UnauthenticatedCipherError (BACKLOG #5650), the second
            # CipherUnavailableError (BACKLOG #3734). Type-only: a Transit error can echo
            # ciphertext, and we never surface key material.
            raise _transit_failure("decrypt", self._key, exc) from exc
        # Refused OUTSIDE the handler: a UnicodeDecodeError's .object is the decrypted plaintext, so
        # chaining it would put the PHI this cipher protects on the error (BACKLOG #2085).
        plaintext = _plaintext(plaintext_b64)
        if plaintext is None:
            raise self._malformed_plaintext()
        return plaintext

    def _malformed_plaintext(self) -> CipherError:
        return CipherError(f"Transit returned malformed plaintext (key={self._key!r})")

    def _batch_input(self, field: str, values: Sequence[CipherItem]) -> list[dict[str, str]]:
        """Transit's ``batch_input``: each value under ``field``, its AAD as ``associated_data``
        when it has one, and its place in the request as ``reference`` (BACKLOG #6706)."""
        batch_input: list[dict[str, str]] = []
        for place, (value, aad) in enumerate(values):
            item = {field: value, "reference": str(place)}
            assoc = self._associated_data(aad)
            if assoc is not None:
                item["associated_data"] = assoc
            batch_input.append(item)
        return batch_input

    def _send_alone_from_now(self, op: str, why: str, failure_type: str = "") -> None:
        """Turn batching off for this cipher, with a WARNING naming why and, for a refused batch,
        the failure's type (vault BACKLOG #6706 item 2)."""
        if not self._batch_alone:
            _warn_quietly(
                lambda: (
                    "Transit %s a batch %s%s (key=%r); sending each value alone from now on",
                    why,
                    op,
                    f" ({failure_type})" if failure_type else "",
                    self._key,
                )
            )
        self._batch_alone = True

    @property
    def batches_now(self) -> bool:
        """Whether :meth:`encrypt_many` and :meth:`decrypt_many` still send batches: False once
        this cipher sends every value alone (BACKLOG #6706). At least a batch Transit answers with
        HTTP 400, and a failure the classifier could not read, are sent value by value without
        turning batching off, so this stays True then."""
        return not self._batch_alone

    def decrypt_many(self, items: Sequence[CipherItem]) -> list[str | CipherError]:
        """Each ``(stored, aad)`` of ``items`` opened, in order, in as few Transit ``decrypt``
        requests as the batch bounds allow (BACKLOG #6706). Each result is the plaintext or a
        :class:`CipherError` for that value; one value's failure is never another's result.

        A value that is not ``mfenc:v3`` goes to :meth:`decrypt`, which answers it without Transit.
        A batch request Transit could not serve fails every value not yet answered with a
        :class:`CipherUnavailableError`, and no later request is sent. Any other failure of a batch
        request, Vault's HTTP 400 when one value in it fails or a proxy's size refusal among them,
        asks for each value of that batch alone, so each gets the verdict :meth:`decrypt` gives it.
        So does a reply with no ``reference`` echo (:data:`UNECHOED`). Asking alone stops at the
        first value that gives no verdict (:func:`~messagefoundry.store.crypto.gave_no_verdict`),
        and every value not yet answered then fails, unasked, with a
        :class:`CipherUnavailableError`. When a refusal other than a 400, or an unechoed reply, is
        followed by single requests Transit serves, this cipher sends every later value alone. Any
        other reply :func:`_batch_replies` refuses is no verdict on any value of the batch. A batch
        of one is a single request."""
        results: dict[int, str | CipherError] = {}
        sealed: list[int] = []
        for index, (stored, aad) in enumerate(items):
            # An UnboundAAD is answered alone: decrypt refuses it, and in a batch it fails the request.
            if stored.startswith(_V3_PREFIX) and not isinstance(aad, UnboundAAD):
                sealed.append(index)
            else:
                results[index] = decrypt_or_error(self, stored, aad)
        down: CipherError | None = None
        for run in _batches([batch_chars(*items[i]) for i in sealed]):
            picked = [sealed[i] for i in run]
            batch = [items[i] for i in picked]
            if down is not None:
                opened = _unasked(down, len(picked))
            elif self._batch_alone or len(batch) == 1:
                opened = self._decrypt_alone(batch)
            else:
                opened = self._decrypt_batch(batch)
            down = next(
                (r for r in opened if isinstance(r, CipherError) and gave_no_verdict(r)), None
            )
            for index, result in zip(picked, opened, strict=True):
                results[index] = result
        return [results[index] for index in range(len(items))]

    def _decrypt_alone(self, batch: list[CipherItem]) -> list[str | CipherError]:
        """Each value of ``batch`` in its own request, until one gives no verdict
        (:func:`~messagefoundry.store.crypto.gave_no_verdict`); the values after it fail, unasked,
        with a :class:`CipherUnavailableError`."""
        opened: list[str | CipherError] = []
        for stored, aad in batch:
            result = decrypt_or_error(self, stored, aad)
            opened.append(result)
            if isinstance(result, CipherError) and gave_no_verdict(result):
                opened.extend(_unasked(result, len(batch) - len(opened)))
                break
        return opened

    def _decrypt_batch(self, batch: list[CipherItem]) -> list[str | CipherError]:
        """One batch request of :meth:`decrypt_many`, every value ``mfenc:v3``: the results in
        its order."""
        sent = [(stored[len(_V3_PREFIX) :], aad) for stored, aad in batch]
        try:
            # Outside the batch handler: a thread whose client could not be built never asked
            # Transit, so it must not read as Transit refusing the batch, which turns batching off.
            client = self._thread_client("decrypt")
        except CipherError as failure:
            # Detached as every returned error is: the cause's traceback reaches decrypt_many's
            # frame, which holds the plaintext of the values already opened (BACKLOG #6706). The
            # copies share that one cause.
            return _unasked(detached(failure), len(batch))
        response: Any = None
        failed = unavailable = bad_request = False
        failure_type = ""
        try:
            response = client.secrets.transit.decrypt_data(
                name=self._key, batch_input=self._batch_input("ciphertext", sent)
            )
        except Exception as exc:
            # Only flags and a type name leave this handler (see _classify_batch_failure).
            failed, failure_type = True, type(exc).__name__
            unavailable, bad_request = _classify_batch_failure(exc)
        if unavailable:
            down = CipherUnavailableError(
                f"Transit decrypt failed (key={self._key!r}): {failure_type}"
            )
            return _unasked(down, len(batch))
        replies = None if failed else _batch_replies(response, len(batch))
        if failed or replies == UNECHOED:
            opened = self._decrypt_alone(batch)
            served = not any(isinstance(r, CipherError) and gave_no_verdict(r) for r in opened)
            if served and not bad_request:
                why = "refused" if failed else "did not echo the reference of"
                self._send_alone_from_now("decrypt", why, failure_type)
            return opened
        if not isinstance(replies, list):
            mismatch = CipherUnavailableError(
                f"Transit's batch decrypt reply does not match the request (key={self._key!r})"
            )
            return _unasked(mismatch, len(batch))
        opened = []
        for reply in replies:
            if error := reply.get("error"):
                # Vault's own text is not quoted: it is a reply this process did not write. It is
                # read only to give the value the class decrypt gives it (BACKLOG #5650).
                kind = UnauthenticatedCipherError if _is_aead_failure_text(error) else CipherError
                opened.append(kind(f"Transit refused the value (key={self._key!r})"))
                continue
            plaintext = _plaintext(reply.get("plaintext"))
            opened.append(plaintext if plaintext is not None else self._malformed_plaintext())
        return opened

    def encrypt_many(self, items: Sequence[CipherItem]) -> list[str]:
        """Each ``(plaintext, aad)`` of ``items`` sealed, in order, in as few Transit ``encrypt``
        requests as the batch bounds allow (BACKLOG #6706). Any failure raises as :meth:`encrypt`
        does, so no value is returned unless all sealed. A batch request Transit could not serve
        raises :class:`CipherUnavailableError`, and so does a reply :func:`_batch_replies` refuses,
        except one with no ``reference`` echo (:data:`UNECHOED`). That reply, or a batch Transit
        refused, a proxy's request-size bound among them, seals each value of the batch alone, and
        this cipher then sends every later value alone. Vault's 400 to a batch, or a failure the
        classifier could not read (:func:`_classify_batch_failure`), seals that batch alone and
        leaves batching on. A batch of one is a single request."""
        for _, aad in items:
            # Refused before any request: in a batch the refusal would read as Transit's, and the
            # values ahead of it would each be sealed alone first (BACKLOG #5962).
            require_bound_aad(aad)
        costs = [
            b64_chars(len(plaintext.encode("utf-8"))) + batch_chars("", aad)
            for plaintext, aad in items
        ]
        sealed: list[str] = []
        for run in _batches(costs):
            batch = [items[i] for i in run]
            if self._batch_alone or len(batch) == 1:
                sealed.extend(self.encrypt(plaintext, aad=aad) for plaintext, aad in batch)
                continue
            outcome = self._encrypt_batch(batch)
            if isinstance(outcome, list):
                sealed.extend(outcome)
                continue
            sealed.extend(self.encrypt(plaintext, aad=aad) for plaintext, aad in batch)
            if outcome is not None:
                self._send_alone_from_now("encrypt", *outcome)
        return sealed

    def _encrypt_batch(self, batch: list[CipherItem]) -> list[str] | tuple[str, str] | None:
        """One batch request of :meth:`encrypt_many`: the sealed values in its order; else why the
        values must be sealed alone and later ones too, with the refused batch's failure type,
        ``("refused", <type>)`` or ``("did not echo the reference of", "")``; else ``None``, for Vault's 400 or an unread failure, sealed alone with
        batching left on."""
        sent = [
            (base64.b64encode(plaintext.encode("utf-8")).decode("ascii"), aad)
            for plaintext, aad in batch
        ]
        # Raised as encrypt raises it, outside the batch handler (see _decrypt_batch).
        client = self._thread_client("encrypt")
        response: Any = None
        failed = unavailable = bad_request = False
        failure_type = ""
        try:
            response = client.secrets.transit.encrypt_data(
                name=self._key, batch_input=self._batch_input("plaintext", sent)
            )
        except Exception as exc:
            # Type-only message: the plaintext going in is PHI; never surface it or the key material.
            failed, failure_type = True, type(exc).__name__
            unavailable, bad_request = _classify_batch_failure(exc)
        if unavailable:
            raise CipherUnavailableError(
                f"Transit encrypt failed (key={self._key!r}): {failure_type}"
            )
        if failed:
            return None if bad_request else ("refused", failure_type)
        replies = _batch_replies(response, len(batch))
        if replies == UNECHOED:
            return ("did not echo the reference of", "")
        if not isinstance(replies, list):
            raise CipherUnavailableError(
                f"Transit's batch encrypt reply does not match the request (key={self._key!r})"
            )
        out: list[str] = []
        for reply in replies:
            if reply.get("error"):
                raise CipherError(f"Transit refused a value (key={self._key!r})")
            out.append(self._stored(reply.get("ciphertext")))
        return out

    def is_encrypted(self, stored: str) -> bool:
        return stored.startswith(MARKER_PREFIX)

    def audit_mac_key(self) -> None:
        """No in-heap DEK to HKDF a raw HMAC key from — so there is NO in-process key. The chain is still
        keyed, but the MAC runs inside Transit via :meth:`audit_mac_fn` / :meth:`audit_hmac`, NOT here.
        Returning ``None`` keeps this the honest signal 'no in-heap key material'."""
        return None

    def audit_mac_keyring(self) -> Mapping[str, bytes]:
        """No in-heap audit keys. Transit versions its own audit key, so the engine sees one range."""
        return {}

    def authz_root(self) -> None:
        """No in-heap DEK, so no in-process authorization root (BACKLOG #2592). Row seals under this
        provider are Transit's own HMAC under the audit key: the store's
        :class:`~messagefoundry.store.row_seal.TransitRowSealer` (ADR 0217 slice 1b-iii), which
        ``row_sealer_for_cipher`` builds for this cipher, not a sealer keyed from this root."""
        return None

    def row_seal_backend(self) -> TransitCipher:
        """This cipher: it makes the Transit ``hmac`` and ``verify`` calls the store's
        :class:`~messagefoundry.store.row_seal.TransitRowSealer` seals authority rows through, under
        the audit key (ADR 0217 slice 1b-iii, item 3.7)."""
        return self

    def retired_authz_roots(self) -> Sequence[bytes]:
        """No in-heap DEK, so no retired roots either (BACKLOG #2592)."""
        return ()

    def audit_hmac(self, data: bytes) -> str:
        """Compute the audit-chain row MAC INSIDE Transit (``generate_hmac``) — no key ever enters heap.

        Returns Transit's own ``vault:v<N>:…`` HMAC string under the key's latest version; the
        string names that version, which is what :meth:`verify_audit_hmac` later checks the row at.
        ADR 0138 §To-resolve: this moves the audit chain from keyless SHA-256 to
        forgery-**resistant** without an in-heap key, closing the ASVS 16.4.2 residual for
        ``vault_transit`` mode. Fail-closed: any Transit error raises :class:`CipherError`
        (type-only — the canonical row bytes are PHI-derived and never surfaced). A reply that
        :func:`~messagefoundry.store.row_seal.transit_mac_version` does not accept raises
        :class:`CipherError` too, so no malformed MAC is written; for a non-empty string it is the
        subclass :class:`~messagefoundry.store.crypto.AuditMacMalformedError`. A well-formed MAC can still read
        as a break later, for example one a proxy or the wrong key answered."""
        inp = base64.b64encode(data).decode("ascii")
        try:
            response: Any = self._client.secrets.transit.generate_hmac(
                name=self._audit_key, hash_input=inp, algorithm=AUDIT_TRANSIT_HASH_ALGO
            )
            mac = response["data"]["hmac"]  # "vault:v1:…" — no key, no plaintext
        except Exception as exc:
            raise CipherError(
                f"Transit audit HMAC failed (key={self._audit_key!r}): {vault_failure_text(exc)}"
            ) from exc
        # The writer refuses what the reader is certain to reject: a reply ``transit_mac_version``
        # does not accept would be written as a row :meth:`verify_audit_hmac` reads as a break
        # (BACKLOG #2720), so the append fails loudly here instead.
        if not isinstance(mac, str) or transit_mac_version(mac) is None:
            # A non-empty string is its own subclass, which the chain walk's handover-tag check
            # reads as a mismatch (BACKLOG #8222); an empty or non-string reply stays plain.
            error = AuditMacMalformedError if isinstance(mac, str) and mac else CipherError
            raise error(
                f"Transit returned an audit HMAC that is not a well-formed Transit MAC "
                f"(key={self._audit_key!r})"
            )
        return mac

    def verify_audit_hmac(self, data: bytes, stored: str) -> bool:
        """Whether ``stored`` is Transit's HMAC of ``data`` under the audit key: Transit's own
        ``verify`` call, at the version ``stored`` names (BACKLOG #2720). It never regenerates and
        compares. Transit verifies an HMAC at a version from the key's ``min_decryption_version``
        up to its latest that the key still holds with an HMAC key, so a row made under a version
        below ``min_encryption_version`` still verifies. A version trimmed below
        ``min_available_version`` is never inside that span: Vault keeps ``min_available_version``
        at or below ``min_decryption_version``, both in its ``trim`` call and in its key config
        write, so a trimmed version is refused as below ``min_decryption_version``. Read on
        2026-11-11 from Vault ``pathHMACVerify``, ``path_trim.go``, ``path_keys_config.go`` and
        ``keysutil.Policy.HMACKey`` at cbc874e2358f; OpenBao was not read for it.

        ``stored`` that :func:`~messagefoundry.store.row_seal.transit_mac_version` does not accept
        is ``False`` with no ``verify`` call, so no malformed value reaches Transit to draw a 400.
        It still costs one round trip, an :meth:`audit_hmac` of ``data`` whose answer is
        discarded, so a malformed row is no cheaper to check than a clean one; a failure of that
        call is logged, and the answer stays ``False``. ``False`` is also
        Transit's ``valid: false``.

        A 400 that hvac raises as ``InvalidRequest``, while a probe under the latest version
        answers a well-formed MAC naming a version other than the one ``stored`` names, raises
        :class:`AuditKeyVersionRefusedError` (see :meth:`_refuses_only_version`);
        Transit refusing the version is one cause, not the only one. It raises the subclass
        :class:`AuditKeyVersionUnverifiedError` when :func:`_names_no_version_reason` gives a
        reason, for example for a proxy's page, or when it raises one of :data:`_READ_FAULTS`,
        both except as :data:`_READ_FAULTS` says (vault BACKLOG #6707). Anything else it raises
        propagates. Such a 400 whose probe answers anything that is no well-formed MAC raises the
        subclass too, without reading the reply (vault BACKLOG #6707 item 73).

        A 400 on which hvac raises something other than ``InvalidRequest`` raises neither of
        those, and is read as the next paragraph says (vault BACKLOG #6707). hvac 2.4.0 raises
        ``AttributeError`` or ``TypeError`` when it parses the body as JSON (see
        :func:`_reply_errors` for when it does) and the value is not an object, or its ``errors``
        value is truthy and is a number, ``true``, or a list holding an entry that is not text. A
        ``MemoryError`` hvac raises while it joins a truthy ``errors`` value is read the same way,
        though out of memory or stack a later fault can still propagate.

        A failure of the verify call not read as a refused version or its subclass, and not an
        outage (:meth:`_is_outage`), is checked once the handler has let go
        of the failed request (BACKLOG #2720): a verify over FIXED input must succeed
        (:meth:`_fixed_input_verifies`), and then the row's own verify is asked once more
        (:meth:`_recheck_refused_row`, which says how the second ask is read). Where that reads
        the row as refused, the answer is ``False``, a break at that row, as a forged MAC is; a
        Vault that answers HTTP 413 past ``max_request_size`` to a planted oversize row is one
        such case. Both asks failing with an HTTP 408 or 504, when the fixed input verifies after
        the second, raises :class:`~messagefoundry.store.crypto.AuditVerifyTimedOutError` instead,
        which only the chain walk reads as could not run (BACKLOG #8222). Every other
        failure, a failed fixed-input verify among them, and a reply of an
        unexpected shape, raises plain :class:`CipherError`, so the walk could not run and no
        tamper alert fires. Blocking."""
        version = transit_mac_version(stored)
        if version is None:
            # Still one round trip, as a clean row costs, so a malformed row is not cheaper to
            # check (``verify_audit_chain``, ASVS 11.2.4). Its answer cannot match ``stored``, and
            # its failure must not turn this row's break into a walk that could not run.
            try:
                self.audit_hmac(data)
            except CipherError as exc:
                failure = exc  # a closure may not name the except variable (ruff F821)
                _warn_quietly(
                    lambda: (
                        "the cost-only audit HMAC beside a malformed stored MAC failed: %s",
                        failure,
                    )
                )
                del failure  # else the error's traceback and this frame hold each other
            return False
        failed: Exception | None = None
        try:
            response: Any = self._transit_verify_call(self._audit_key, data, stored)
        except Exception as exc:
            settled = self._settled_verify_failure(exc, version)
            if settled is not None:
                raise settled from exc
            # Checked below, once this handler has let go of the failed request, which for a
            # planted oversize row holds the whole upload (BACKLOG #2720). The traceback goes
            # with it; the error itself stays as the cause of whatever is raised.
            failed = exc.with_traceback(None)
        if failed is not None:
            return self._recheck_refused_row(data, stored, version, failed)
        return self._verify_answer(response)

    def _settled_verify_failure(self, exc: Exception, version: int) -> CipherError | None:
        """The error an audit-MAC verify failure at ``version`` raises at once, or ``None`` for one
        :meth:`_recheck_refused_row` must check: a refused version (:meth:`_refuses_only_version`)
        is :class:`AuditKeyVersionRefusedError` or :class:`AuditKeyVersionUnverifiedError`, and an
        outage (:meth:`_is_outage`) is plain :class:`CipherError`. Runs inside the caller's
        handler. Blocking."""
        reading = self._refuses_only_version(exc, version)
        if reading in ("version", "malformed"):
            # The same flow, labelled apart (vault BACKLOG #6707). Reading the reply only picks the
            # label, so a failure in _READ_FAULTS picks the unconfirmed one rather than ending the
            # walk, except as _READ_FAULTS says. Any other exception propagates. A malformed probe
            # answer takes the unconfirmed label without reading the reply: it keeps the row's
            # break and its alert, but it is no evidence that Transit refused the version.
            reason: str | None
            raised = ""  # the read's fault, by its class's existing name, so nothing is built
            if reading == "malformed":
                reason = _PROBE_MALFORMED
            else:
                try:
                    reason = _names_no_version_reason(exc)
                except _READ_FAULTS as read_exc:
                    reason, raised = _READ_RAISED, type(read_exc).__name__
            if reason is None:
                return AuditKeyVersionRefusedError(version)
            unverified = AuditKeyVersionUnverifiedError(version)
            # Making the warning's closures runs outside _warn_when_due's guard, so a fault there
            # writes a fixed literal on stderr in place of the warning. A fault in _READ_FAULTS
            # escaping the warning or that write is handed to :func:`_report_unlogged`, which
            # names its class under a rate limit; the label and the row's break survive a second
            # such fault in that report.
            try:
                try:
                    kind, build = _unconfirmed_warning(self._audit_key, version, reason, raised)
                except _READ_FAULTS:
                    _last_resort(_WARNING_UNBUILT)
                else:
                    _warn_when_due(kind, build)
            except _READ_FAULTS as fault:
                try:  # noqa: SIM105 -- constructing contextlib.suppress can itself raise here
                    _report_unlogged(fault, "unconfirmed-warning-escaped")
                except _READ_FAULTS:
                    pass
            return unverified
        if self._is_outage(exc):
            return self._verify_failed(exc)
        return None

    def _verify_failed(self, exc: Exception) -> CipherError:
        """The could-not-run error for an audit-MAC verify that failed with ``exc``; the caller
        raises it ``from exc``, so a reader of the cause's class still tells an outage from a
        refusal."""
        return CipherError(
            f"Transit audit HMAC verify failed (key={self._audit_key!r}): {vault_failure_text(exc)}"
        )

    def _recheck_refused_row(
        self, data: bytes, stored: str, version: int, failed: Exception
    ) -> bool:
        """:meth:`verify_audit_hmac` for a row whose verify at ``version`` failed with ``failed``,
        which :meth:`_settled_verify_failure` left to this (BACKLOG #2720). Raises
        :class:`CipherError` from ``failed`` unless a verify over fixed input succeeds. Then asks
        the row's own verify once more, so a failure that cleared is not read as the row's: an
        answer is read as usual, and a failure goes through :meth:`_settled_verify_failure` again.
        A failure that leaves unsettled is ``False``, logged, only when a verify over fixed input
        succeeds once more after it; otherwise it raises :class:`CipherError`, since the service
        failed between the asks. When that fixed-input verify succeeds and both asks failed with an
        HTTP 408 or 504 (:func:`is_vault_timeout_reply`), it raises
        :class:`~messagefoundry.store.crypto.AuditVerifyTimedOutError` in place of ``False``
        (BACKLOG #8222: owner ruling 2026-11-13 on a row's timeout, read as both asks by a Manager
        decision, and in the chain walk only). Blocking."""
        if not self._fixed_input_verifies():
            raise self._verify_failed(failed) from failed
        again: Exception | None = None
        try:
            response: Any = self._transit_verify_call(self._audit_key, data, stored)
        except Exception as exc:
            settled = self._settled_verify_failure(exc, version)
            if settled is not None:
                raise settled from exc
            again = exc.with_traceback(None)
        if again is None:
            return self._verify_answer(response)
        if not self._fixed_input_verifies():
            raise self._verify_failed(again) from again
        if is_vault_timeout_reply(failed) and is_vault_timeout_reply(again):
            raise AuditVerifyTimedOutError(
                f"Transit audit HMAC verify timed out on both asks (key={self._audit_key!r}): "
                f"{vault_failure_text(again)}"
            ) from again
        _warn_quietly(
            lambda: (
                "Transit refused the audit MAC verify of one row twice while a verify over fixed "
                "input succeeded before and after (key=%r): %s; read as a break at that row",
                self._audit_key,
                vault_failure_text(again),
            )
        )
        return False

    def _verify_answer(self, response: Any) -> bool:
        """Transit's ``valid`` from a ``verify`` reply; :class:`CipherError` for a reply of an
        unexpected shape, a ``valid`` that is not a bool among them."""
        try:
            valid = response["data"]["valid"]
        except (KeyError, TypeError, IndexError):
            valid = None
        if not isinstance(valid, bool):
            raise CipherError(
                f"Transit returned an audit HMAC verify reply of an unexpected shape "
                f"(key={self._audit_key!r})"
            )
        return valid

    def _transit_verify_call(self, key_name: str, data: bytes, mac: str) -> object:
        """Transit's ``verify`` of ``mac`` over ``data`` under ``key_name``: the raw reply. Any
        failure of the call propagates as raised, for the caller to classify. Blocking."""
        response: object = self._client.secrets.transit.verify_signed_data(
            name=key_name,
            hash_input=base64.b64encode(data).decode("ascii"),
            hmac=mac,
            hash_algorithm=AUDIT_TRANSIT_HASH_ALGO,
        )
        return response

    def _transit_verify(self, key_name: str, data: bytes, mac: str) -> object:
        """Transit's raw ``valid`` from :meth:`_transit_verify_call`. Any failure, a reply of an
        unexpected shape included, propagates as raised. Blocking."""
        response: Any = self._transit_verify_call(key_name, data, mac)
        return response["data"]["valid"]

    def _probe_mac(self) -> object:
        """Transit's ``hmac`` over FIXED input under the audit key's latest version, raw. Fixed
        input keeps a row's own content from deciding a probe. Any failure propagates. Blocking."""
        probe: Any = self._client.secrets.transit.generate_hmac(
            name=self._audit_key,
            hash_input=_VERSION_PROBE_INPUT,
            algorithm=AUDIT_TRANSIT_HASH_ALGO,
        )
        return probe["data"]["hmac"]

    def _refuses_only_version(self, exc: Exception, key_version: int) -> _ProbeReading:
        """Whether ``exc``, raised by an audit-MAC verify at ``key_version``, reads as Transit
        refusing that version rather than an outage (BACKLOG #2337), as a :data:`_ProbeReading`.

        Transit's ``verify`` answers a version above the latest, or below the key's
        ``min_decryption_version``, with HTTP 400, which hvac raises as ``InvalidRequest``. A
        dropped connection, a rate limit or a sealed node raises another class, so none of those
        reads as a refused version. A 400 can also mean the
        key itself is missing, so a probe under the latest version, over FIXED input, must succeed
        too. Fixed input keeps a row's own content from deciding the answer. A probe answering a
        MAC :func:`~messagefoundry.store.row_seal.transit_mac_version` accepts, naming a version
        other than ``key_version``, reads ``"version"``. A well-formed MAC naming ``key_version``,
        or a probe that raises, reads ``""``. Any answer that is no well-formed MAC, at least an
        empty, versionless or non-text one, reads ``"malformed"`` (vault BACKLOG #6707 item 73): no
        evidence that Transit refused the version, but the caller still reads it as a break at the
        row. Before item 73 such an answer was a break too, except a text one starting
        ``vault:v<key_version>:`` or a non-text one, which went to the fixed-input recheck and
        raised plain :class:`CipherError`.

        This infers the cause from the reply; it does not read the key's version range. So a node
        whose copy of the key lags a rotation can refuse a real, newer version and still pass."""
        if not is_vault_bad_request(exc):
            return ""
        try:
            answered = self._probe_mac()
        except Exception as probe_exc:  # the latest version fails too: not a version refusal
            text = vault_failure_text(probe_exc)  # a str ties no frame to it
            _warn_quietly(
                lambda: (
                    "an audit MAC verify at key version %d got HTTP 400, and the probe under the "
                    "latest version failed too (key=%r): %s",
                    key_version,
                    self._audit_key,
                    text,
                )
            )
            return ""
        named = _probe_mac_version(answered)
        if named is None:
            return "malformed"
        return "version" if named != key_version else ""

    def _is_outage(self, exc: Exception) -> bool:
        """:func:`is_vault_unavailable` for an audit-MAC verify failure. Runs inside the caller's
        handler, so a classifier that raises is logged by type alone and read as an outage, the
        reading that keeps a failure a walk that could not run."""
        try:
            return is_vault_unavailable(exc)
        except Exception as fault:  # noqa: BLE001 -- see the docstring
            kind = type(fault)  # the class alone, so no frame is tied to the error
            _warn_quietly(
                lambda: ("Transit failure classifier raised %s; read as an outage", kind.__name__)
            )
            return True

    def _fixed_input_verifies(self) -> bool:
        """Whether Transit's ``verify`` works over FIXED input: :meth:`_probe_mac` under the latest
        version, then a ``verify`` of that MAC answering ``valid: true`` (BACKLOG #2720). A token
        refused the ``verify`` path, a missing key or a gateway that is down fails it, so such a
        failure on a row stays a walk that could not run. Any failure is ``False``, logged.
        Blocking."""
        try:
            mac = self._probe_mac()
            if not isinstance(mac, str) or _probe_mac_version(mac) is None:
                _warn_quietly(
                    lambda: (
                        "an audit MAC verify failed, and the fixed-input probe answered no "
                        "well-formed MAC (key=%r)",
                        self._audit_key,
                    )
                )
                return False
            valid = self._transit_verify(self._audit_key, _VERSION_PROBE_BYTES, mac)
        except Exception as probe_exc:  # the fixed input fails too: the service, not the row
            text = vault_failure_text(probe_exc)  # a str ties no frame to it
            _warn_quietly(
                lambda: (
                    "an audit MAC verify failed, and a verify over fixed input failed too "
                    "(key=%r): %s",
                    self._audit_key,
                    text,
                )
            )
            return False
        if valid is not True:
            _warn_quietly(
                lambda: (
                    "an audit MAC verify failed, and a verify over fixed input did not answer "
                    "valid (key=%r)",
                    self._audit_key,
                )
            )
            return False
        return True

    # --- The row seal backend (ADR 0217; TransitSealBackend in store/row_seal.py) -----------------

    @property
    def seal_key_name(self) -> str:
        """The Transit key row seals are made under: the audit key, which is the data key when no
        audit key is set. Transit receives only a 32-byte digest per seal, so a seal stays apart from
        the key's other MACs only while no other caller MACs a bare 32-byte value under it; the
        seal's label sits inside the digest's preimage and plays no part in that (ADR 0217)."""
        return self._audit_key

    @property
    def seal_mount(self) -> str:
        """The Transit mount every call here reaches (hvac's default)."""
        return TRANSIT_MOUNT

    def _seal_generate(self, hash_input: str, what: str) -> object:
        """One Transit ``hmac`` under the active audit key's latest version, for a row seal or its
        probe. Returns Transit's raw value; the sealer checks its shape. Any failure raises
        :class:`CipherError` naming the key and Vault's failure text, never the input."""
        try:
            response: Any = self._client.secrets.transit.generate_hmac(
                name=self._audit_key, hash_input=hash_input, algorithm=AUDIT_TRANSIT_HASH_ALGO
            )
            return response["data"]["hmac"]
        except Exception as exc:
            raise CipherError(
                f"Transit row seal {what} failed (key={self._audit_key!r}): "
                f"{vault_failure_text(exc)}"
            ) from exc

    def seal_hmac(self, digest: bytes) -> object:
        """Transit's ``hmac`` of a row seal input's 32-byte ``digest`` under the latest version.
        Blocking."""
        return self._seal_generate(base64.b64encode(digest).decode("ascii"), "HMAC")

    def seal_probe(self) -> object:
        """Transit's ``hmac`` over fixed input under the active audit key's latest version: the
        probe that tells an unverifiable seal from an outage. Fixed input, so no row decides it.
        Blocking."""
        return self._seal_generate(_VERSION_PROBE_INPUT, "probe")

    def verify_seal_hmac(self, key_name: str, digest: bytes, mac: str) -> object:
        """Transit's ``verify`` of ``mac`` over ``digest`` under ``key_name``, at the version ``mac``
        names; it never regenerates and compares, since a MAC under a newer version differs from
        every stored one. Returns Transit's raw ``valid`` (``False`` is ``valid: false``); the sealer
        checks its shape. An HTTP 400 or 403 raises
        :class:`~messagefoundry.store.crypto.TransitSealRefused` with that status, raised outside the
        handler so no chain carries Vault's reply; anything else raises :class:`CipherError`.
        Blocking.

        ``key_name`` goes into the request path, so a name that is not a Transit key name raises
        :class:`CipherError` before any request (BACKLOG #6010 item 9)."""
        if not is_transit_key_name(key_name):
            raise CipherError(
                "Transit row seal verify was given a key name that is not a Transit key name"
            )
        refused = 0
        try:
            return self._transit_verify(key_name, digest, mac)
        except Exception as exc:
            refused = 400 if is_vault_bad_request(exc) else 403 if is_vault_forbidden(exc) else 0
            if not refused:
                raise CipherError(
                    f"Transit row seal verify failed (key={key_name!r}): {vault_failure_text(exc)}"
                ) from exc
        raise TransitSealRefused(refused)

    def audit_mac_fn(self) -> AuditMacVerifier:
        """The audit-chain MAC provider: route each row's MAC through Transit (:meth:`audit_hmac`),
        and check each stored one with Transit's ``verify`` (:meth:`verify_audit_hmac`). The store
        uses this INSTEAD of an in-heap ``hmac.new(key, …)`` when present, so the audit chain is
        keyed even though :meth:`audit_mac_key` is ``None`` (the key stays inside the isolated module)."""
        return _TransitAuditMac(self)


class _TransitAuditMac:
    """:meth:`TransitCipher.audit_mac_fn`'s provider: an
    :class:`~messagefoundry.store.crypto.AuditMacVerifier` over one cipher (BACKLOG #2720)."""

    __slots__ = ("_cipher",)
    #: Each MAC and each check is a Transit round trip (BACKLOG #3929).
    blocks_on_io = True

    def __init__(self, cipher: TransitCipher) -> None:
        self._cipher = cipher

    def __call__(self, data: bytes, /) -> str:
        return self._cipher.audit_hmac(data)

    def verify(self, data: bytes, stored: str, /) -> bool:
        return self._cipher.verify_audit_hmac(data, stored)


def _refusal_text(exc: KeyProviderError, selector: str) -> str:
    """The text the engine recorded for ``exc`` when it built it, else a fixed text naming
    ``selector``. The instance's own text is never read, so a refusal raised by code this module
    did not vet cannot pass its text through the store's fixed-text seams."""
    from messagefoundry.store.base import _recorded_text

    return _recorded_text(exc) or f"{selector} could not be read as a Vault transit key name."


def _key_names() -> tuple[str, str]:
    """The Transit data key and audit key from the environment, read in one place for the cipher
    and for :func:`transit_cipher_required_capabilities`. Raises :class:`KeyProviderError` when the
    data-key name is not set, and when either name is not a Transit key name (BACKLOG #6010): both
    go into Transit request paths, so each is checked here, before any client is built. Both are
    read before either refuses, so one refusal names each variable to fix (BACKLOG #6010 item 7),
    as :func:`~messagefoundry.store.keyprovider_vault.store_vault_hop` does for the address and
    token."""
    refusals: list[str] = []
    key_name: str | None = None
    audit_key: str | None = None
    try:
        key_name = transit_key_name_setting(_ENV_TRANSIT_KEY)
    except KeyProviderError as exc:
        refusals.append(_refusal_text(exc, _ENV_TRANSIT_KEY))
    else:
        if key_name is None:
            refusals.append(
                f"[store].cipher_provider={PROVIDER_NAME!r} is selected but {_ENV_TRANSIT_KEY} is "
                f"not set — supply the Transit data-key name via the environment."
            )
    # Optional dedicated audit-HMAC key; unset ⇒ reuse the data key. Either way the type is checked
    # at build — see the _ENV_AUDIT_KEY comment above for which types each use admits and why.
    try:
        audit_key = transit_key_name_setting(_ENV_AUDIT_KEY)
    except KeyProviderError as exc:
        refusals.append(_refusal_text(exc, _ENV_AUDIT_KEY))
    # Raised outside the handlers, so nothing a read held rides along on the chain (BACKLOG #2307).
    # Each text is one the engine built from a variable name alone, read from its record, so the
    # joined text is recorded and the store's fixed-text seams keep it (BACKLOG #6010 item 3).
    if refusals or key_name is None:
        raise _recorded_refusal(" ".join(refusals))
    return key_name, audit_key or key_name


def build_transit_cipher(
    settings: StoreSettings, *, posture: HopPosture | None = None
) -> TransitCipher:
    """Construct the Transit cipher from the environment, failing **closed** at startup.

    ``posture`` is the instance posture the caller holds, for the revocation guard on this hop
    (vault BACKLOG #2983). ``None`` counts as enforcing.

    ``settings`` is accepted for signature parity with ``make_cipher``/``build_store_cipher`` (the Vault
    address/token/key are env-only secrets/provisioning outputs, like the KEK-unwrap provider). At
    least a missing or malformed key name (:func:`_key_names`), a missing extra, or an
    unreachable/unknown Transit key raises :class:`KeyProviderError` so ``open_store`` refuses to
    start rather than degrading to plaintext."""
    key_name, audit_key = _key_names()
    # Read once, and every client this cipher builds takes this token: the startup client below,
    # each thread's own on its first call there, and each rebuild after close_connections (BACKLOG
    # #5963). A token replaced afterwards, in the environment or the secrets directory, is not seen
    # by any of them until the store is opened again. The token itself is kept alive on a thread of
    # its own while it is renewable (BACKLOG #5609, _TokenRenewal).
    addr, token = store_vault_hop()
    # The CA anchor is read once too, like the address and token, and handed to every thread's own
    # client (BACKLOG #5963). Not everything is: each build still reads the settings object, and
    # hvac and requests read their own environment (at least proxies) as each client is made.
    ca_kwargs = _vault_ca_kwargs(addr)

    def build_client() -> Any:
        # One construction for the first client and for each thread's own (BACKLOG #5963), so every
        # client asserts the same TLS suites, mounts the same strict reader and carries the
        # engine's request timeout (BACKLOG #5983).
        return _build_client(
            addr,
            token,
            revocation_attested=settings.vault_revocation_attested,
            posture=posture,
            revocation_reason=settings.vault_revocation_attested_reason,
            timeout=TRANSIT_REQUEST_TIMEOUT_S,
            ca_kwargs=ca_kwargs,
        )

    # OUTSIDE the try on purpose. `_build_client` asserts this hop's TLS suites (ADR 0180) and raises
    # ValueError; the `except Exception` below would relabel that "could not reach a Vault Transit
    # key", turning a configuration refusal into what reads as a connectivity failure. Fail-closed is
    # unchanged either way: both paths propagate and the cipher provider refuses to come up.
    # lazy hvac import; fails closed naming the [vault] extra
    client = build_client()
    try:
        # Startup connectivity + key-existence + key-TYPE check: read the key metadata (no crypto, no
        # secrets). This turns a mis-provisioned Vault into a refuse-to-start rather than a first-write
        # dead-letter. BACKLOG #1166, owner ruling 2026-08-22: the round trip was already being paid for
        # and the ANSWER was thrown away, so an operator could back every at-rest PHI encrypt with a
        # signing-only, MAC-only or sub-128-bit key and nothing objected. The answer is now read.
        require_transit_key_type(
            client,
            key_name,
            allowed=TRANSIT_KEY_TYPES_DATA,
            use="at-rest PHI encryption (Transit encrypt/decrypt with cell associated_data)",
            selector=_ENV_TRANSIT_KEY,
            # This key encrypts the cells themselves, so unlike the KEK there is nothing to re-wrap,
            # and `rotate-key` does not re-encrypt between two Transit keys. Say so, rather than let
            # a store that holds data be repointed into one no key can fully read.
            after_switch=(
                "Only a store with no data yet can switch this way: cells already encrypted under "
                "the old key, and audit rows MACed under it while "
                f"{_ENV_AUDIT_KEY} is unset, would not read or verify under the new one, and no "
                "command moves Transit ciphertext between keys."
            ),
        )
        # Same fail-closed existence + type check for a DEDICATED audit key (skip the redundant read
        # when it is the data key we just verified) — a mis-set audit key must refuse to start, not
        # dead-letter the first audit-row append. A SHARED key therefore lands on the narrower
        # data-key set, which is correct: it has to do both jobs.
        if audit_key != key_name:
            require_transit_key_type(
                client,
                audit_key,
                allowed=TRANSIT_KEY_TYPES_AUDIT,
                use="the audit-chain MAC (Transit generate_hmac)",
                selector=_ENV_AUDIT_KEY,
                after_switch=(
                    "Vault's `hmac` type is the dedicated choice for this key. Audit rows already "
                    "MACed under the old key would not verify under the new one."
                ),
            )
    except KeyProviderError:
        raise
    except Exception as exc:
        raise KeyProviderError(
            f"[store].cipher_provider={PROVIDER_NAME!r} could not reach a Vault transit key "
            f"(data={key_name!r}, audit={audit_key!r}, extra {_EXTRA!r}): {vault_failure_text(exc)}."
        ) from exc
    # The bulk pool is process-wide, so this sizes it for every Transit store in the process; the
    # last build's value wins for the next pool built (BACKLOG #3929).
    configure_transit_bulk_workers(settings.transit_bulk_workers)
    renewal, shared = _shared_renewal(addr, token, build_client)
    try:
        cipher = TransitCipher(
            client,
            key_name,
            audit_key=audit_key,
            allow_unmarked=settings.allow_unmarked_ciphertext,
            client_factory=build_client,
            token_renewal=renewal,
        )
    except BaseException:
        if shared:
            renewal._release()  # the claim had no cipher to serve
        raise
    if shared:
        renewal.serve(cipher)
    elif _RENEW_IN_BACKGROUND:
        try:
            renewal.start(cipher)  # its first lookup runs on that thread, not here
        except RuntimeError as exc:  # no thread could be made: fail closed, as a build failure
            # Recorded as the engine's own, so build_store_cipher raises it with this text rather
            # than its fixed text for a Transit build failure, which names the Vault settings.
            from messagefoundry.store.base import _recorded  # noqa: PLC0415 -- base imports this

            text = (
                f"[store].cipher_provider={PROVIDER_NAME!r} could not start the store Vault token "
                f"renewal thread: {type(exc).__name__}."
            )
            raise _recorded(KeyProviderError(text), text) from exc
        _keep_renewal(addr, token, renewal)
    return cipher


def _shared_renewal(
    addr: str, token: str, build_client: Callable[[], Any]
) -> tuple[_TokenRenewal, bool]:
    """The renewal already running for this token in this process, claimed for the cipher about to
    be built and taking ``build_client`` so its next step builds its client the newest way, with
    ``True``; else a new one, not started, with ``False`` (BACKLOG #5609). Every renewal of one
    token renews the same token, so one thread serves every cipher built on it. Only a renewal that
    is still running is shared: one whose thread ended, such as on a token it could not renew, is
    replaced, so opening the store again after fixing the token's policy tries the token again."""
    if not _RENEW_IN_BACKGROUND:
        return _TokenRenewal(build_client), False
    with _RENEWALS_LOCK:
        running = _RENEWALS.get(_TokenKey(addr, token))
        if running is not None and running._claim():
            running._client_factory = build_client
            return running, True
    fresh = _TokenRenewal(build_client)
    if running is not None:
        # The expiry the one replaced last read, so a token that can neither be looked up nor
        # renewed is still read as lapsed at it, by the replacement too.
        fresh._expires_at = running._expires_at
    return fresh, False


def _keep_renewal(addr: str, token: str, renewal: _TokenRenewal) -> None:
    """Record ``renewal``, now started, as the one the next cipher on this token shares."""
    key = _TokenKey(addr, token)
    with _RENEWALS_LOCK:
        held = _RENEWALS.get(key)
        if held is not None and held is not renewal:
            with held._owners_lock:
                if held._shareable():
                    return  # a build at the same time recorded its own first; that one is shared
        # Under the lock the thread takes to end itself, so an ended renewal is never recorded.
        with renewal._owners_lock:
            renewal._key = key
            live = not renewal._ended
        if live:
            _RENEWALS[key] = renewal


def transit_cipher_required_capabilities() -> dict[str, frozenset[str]]:
    """Every Vault path the Transit cipher calls, with the capability each call needs (BACKLOG #305).

    Kept beside the calls so the two cannot drift. :func:`build_transit_cipher` reads each key's
    metadata (``transit/keys/<key>``, read); :meth:`TransitCipher.encrypt` and
    :meth:`TransitCipher.decrypt` update ``transit/encrypt/<data key>`` and
    ``transit/decrypt/<data key>``; :meth:`TransitCipher.audit_hmac` updates
    ``transit/hmac/<audit key>``, which is the data key when no audit key is set, and the audit
    walk's check (:meth:`TransitCipher.verify_audit_hmac`, BACKLOG #2720) and the row seal check
    (:meth:`TransitCipher.verify_seal_hmac`, ADR 0217) update ``transit/verify/<audit key>``. The
    token renewal (:class:`_TokenRenewal`, BACKLOG #5609) reads ``auth/token/lookup-self`` for
    every token, and updates ``auth/token/renew-self`` on the tokens
    :func:`~messagefoundry.store.token_renewal_rule.renew_self_needed` names, the rule the
    privilege check reads too. Raises
    :class:`KeyProviderError` when the data-key name is not set or either name is malformed, as
    the cipher itself does (:func:`_key_names`)."""
    key_name, audit_key = _key_names()
    read, update = frozenset({"read"}), frozenset({"update"})
    return {
        f"{TRANSIT_MOUNT}/keys/{key_name}": read,
        f"{TRANSIT_MOUNT}/encrypt/{key_name}": update,
        f"{TRANSIT_MOUNT}/decrypt/{key_name}": update,
        f"{TRANSIT_MOUNT}/keys/{audit_key}": read,
        f"{TRANSIT_MOUNT}/hmac/{audit_key}": update,
        f"{TRANSIT_MOUNT}/verify/{audit_key}": update,
        "auth/token/lookup-self": read,
        "auth/token/renew-self": update,
    }
