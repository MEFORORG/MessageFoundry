# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The engine's ``ldap3.Tls``: LDAPS wraps its socket with a context the engine built (BACKLOG #2494).

ldap3 2.9.1 builds its TLS context inside ``Tls.wrap_socket`` and offers no parameter to supply one.
Its only suite lever, ``ciphers=``, reaches TLS 1.2 and not TLS 1.3, so on Python 3.15 the LDAPS hop
could not drop ``TLS_AES_128_GCM_SHA256`` and the engine refused to bind. :class:`NarrowedTls`
replaces the one method that builds the context. The context comes from
:func:`messagefoundry.config.tls_policy.assert_ldap3_tls_suites`, whose docstring says what it holds.

**What is copied from ldap3, and why.** The wrap step below is ldap3's own, for the arguments the
engine passes: wrap the socket client-side. **Deliberate differences, at least these; keep each
when re-deriving.** ldap3 checks the host name itself after the handshake, and on Python 3.12 and
later that check is its backport of the Python 3.4 matcher, which accepts a subject common name and
a partial wildcard and refuses an IP address SAN. Here, with verification on, OpenSSL checks the
name during the handshake instead, against :func:`_check_name` (BACKLOG #5623): the context has
``check_hostname`` on and ``hostname_checks_common_name`` off. A handshake that fails that check is
closed by ``ssl`` itself, so no TLS socket is left open behind the refusal (BACKLOG #3017). The
ClientHello names the host the connection dials, in the form :func:`_sni_name` gives, where ldap3
sends its ``sni`` attribute, normally none; this copy never reads ``sni``, and nothing in the
engine sets it (BACKLOG #6879).
The alternative was to patch ``ldap3.core.tls.create_default_context`` for the length of one call.
That is a module global, and ``AuthService`` runs binds on worker threads, so two concurrent binds
could each see the other's patch. ``tests/test_ldap_tls.py`` pins the source of ldap3's
``wrap_socket``, so an ldap3 that changes it goes red rather than drifting from this copy.

Imported lazily by :mod:`messagefoundry.auth.ldap`, like ldap3 itself, so a local-only deployment
never loads it.
"""

from __future__ import annotations

import ipaddress
import logging
import socket
import ssl
import threading
from typing import Any

import ldap3

from messagefoundry.config.tls_policy import assert_ldap3_tls_suites
from messagefoundry.netaddr import host_address

__all__ = ["NarrowedTls"]

logger = logging.getLogger(__name__)

#: The context refusals logged, so a bind that fails the same way on
#: every connection logs once, and the same fault coming back after a recovery logs again. Binds
#: run on worker threads, hence the lock.
_REFUSALS_LOGGED: set[str] = set()
_REFUSALS_LOCK = threading.Lock()


def _warn_context_refusal(text: str, because: str = "its TLS context could not be built") -> None:
    """Log a bind's refusal before the handshake at WARNING, once per text.
    ldap3 reports the refusal by type alone, so this is the only line naming the cause."""
    with _REFUSALS_LOCK:
        if text in _REFUSALS_LOGGED:
            return
        _REFUSALS_LOGGED.add(text)
    logger.warning(
        "LDAPS bind refused before the handshake, because %s: %s.",
        because,
        text.rstrip().rstrip("."),
    )


#: The characters of every legacy IPv4 spelling ``inet_aton`` reads (decimal, octal, hex). Checked
#: first because ``inet_aton`` itself also accepts an address followed by whitespace and any text.
_IPV4_LEGACY_CHARS = frozenset("0123456789abcdefxABCDEFX.")


#: The characters a checked host name may hold, in its lower-case SNI form (BACKLOG #5623).
_HOST_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-_.")


def _ip_literal(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """``text`` as an address when it is a strict IP literal, else ``None``.

    That is :func:`messagefoundry.netaddr.host_address`'s reading, the forms ``ipaddress`` parses
    (dotted-quad IPv4 with no leading zeros, and IPv6), which drops an IPv6 zone and reads an
    IPv4-mapped address as its IPv4 address. A legacy IPv4 spelling such as ``127.1`` is not one:
    glibc dials it as an address, but Windows' ``getaddrinfo`` resolves it as a DNS name, so
    checking it as an address could check one peer and dial another (BACKLOG #5623)."""
    return host_address(text)


def _legacy_ipv4(text: str) -> bool:
    """Whether ``text`` is a legacy IPv4 spelling ``inet_aton`` reads, such as ``127.1``."""
    if not text or not _IPV4_LEGACY_CHARS.issuperset(text):
        return False
    try:
        socket.inet_aton(text)
    except (OSError, ValueError):
        return False
    return True


def _sni_name(host: str) -> str | None:
    """The ``server_name`` a ClientHello to ``host`` carries, or ``None`` for none (BACKLOG #6879).

    RFC 6066 section 3 bars an IP literal and a trailing dot. These rules run on the IDNA form,
    which ssl and ``getaddrinfo`` also use, so a full-width dot counts as a dot. An IP literal is
    what :func:`_ip_literal` reads as one, a scoped IPv6 one included, or a legacy IPv4 spelling
    (:func:`_legacy_ipv4`), which some resolvers dial as an address. A host with no IDNA form gets
    none, and so does one longer than a DNS name's 253 bytes: that limit is the engine's choice,
    under the 255 above which OpenSSL refuses the name at the wrap. Lower case is not an RFC rule:
    it is there because some SNI routers match case-sensitively."""
    try:
        name = host.encode("idna").decode("ascii").rstrip(".")
    except UnicodeError:
        return None
    name = name.lower()
    if not name or len(name) > 253 or _ip_literal(name) is not None or _legacy_ipv4(name):
        return None
    if not _HOST_CHARS.issuperset(name):  # e.g. an address followed by text: no host name
        return None
    return name


def _check_name(host: str) -> str:
    """The name a verifying bind to ``host`` has OpenSSL check the certificate against (BACKLOG
    #5623). Raises ``ValueError``, a configuration refusal rather than a certificate one, before
    any ClientHello when there is none.

    ``ssl`` sends this name as SNI too, so for a host name it must be the :func:`_sni_name` form.
    That form folds the host (IDNA 2003 maps sharp s to ``ss``, a full-width dot becomes a dot, a
    trailing dot goes), and checking a folded name would let a certificate for a different name
    match. So a host name is checked only when it is ASCII and its SNI form is the host as
    written, up to case; any other host is refused, as ldap3's own check refused nearly all of
    them. An IP literal, as :func:`_ip_literal` reads the host as written, is checked as its
    canonical address against the certificate's IP address SANs, and ``ssl`` sends no SNI for it;
    an IPv4-mapped IPv6 host is checked as its IPv4 address, so only a 4-byte IP SAN matches it.
    A name is letters, digits, ``-``, ``_`` and dots only, so ``*`` is refused and no host is
    ever a wildcard pattern.

    Not built: refusing such an ``[auth].ad_server`` at settings load, so it is refused per bind,
    after ldap3 has connected and before any ClientHello."""
    address = _ip_literal(host)
    if address is not None:
        return str(address)
    name = _sni_name(host)
    if name is None or not host.isascii() or name != host.lower():
        raise ValueError(
            "the LDAPS host name has no exact form to check the domain controller's certificate "
            "against; give [auth].ad_server as an ASCII host name with no trailing dot, or as an "
            "IP address"
        )
    return name


def _context_recovered() -> None:
    """Forget the logged refusals, so a fault that returns is logged again."""
    if _REFUSALS_LOGGED:  # unlocked read: a stale answer costs one lock or one repeat line
        with _REFUSALS_LOCK:
            _REFUSALS_LOGGED.clear()


class NarrowedTls(ldap3.Tls):  # type: ignore[misc]  # ldap3 ships no type information
    """An ``ldap3.Tls`` whose ``wrap_socket`` uses a context the engine built and asserted.

    The constructor builds the context factory from ``validate`` and ``ca_certs_data`` and runs it
    once, so a bad context fails here. It hands the same two values to ``ldap3.Tls``, so what ldap3
    reads off this object stays true: ``validate`` decides whether the name is checked. It takes no
    other ldap3 argument, because the engine's context would not carry one. ``ciphers=`` in particular
    reached TLS 1.2 only.

    **Not reached: a followed referral, which is why the engine follows none.** ldap3 builds a plain
    ``ldap3.Tls`` for the referred server from a few of these attributes (``strategy/base.py``,
    ``create_referral_connection``). That copy carries neither the checked CA bytes nor any of the
    narrowing, and this class does not change it. :mod:`messagefoundry.auth.ldap` turns referral
    following off and refuses a referral instead (BACKLOG #2530).
    """

    def __init__(
        self,
        *,
        validate: ssl.VerifyMode,
        ca_certs_data: str | None,
        connector: str,
        crl_file: str | None = None,
        crl_check_chain: bool = False,
    ) -> None:
        self._context_factory = assert_ldap3_tls_suites(
            validate=validate,
            ca_certs_data=ca_certs_data,
            connector=connector,
            crl_file=crl_file,
            crl_check_chain=crl_check_chain,
        )
        super().__init__(validate=validate, ca_certs_data=ca_certs_data)

    def handshake_context(self) -> ssl.SSLContext:
        """The context built and asserted at construction, from the recipe :meth:`wrap_socket`
        runs for each bind. No bind handshakes on it.

        The LDAPS revocation guard reads it (BACKLOG #2193), so the guard judges what a bind's
        handshake really loads, ``[auth].ad_tls_crl_file`` included, and never the setting, with no
        second build at start."""
        return self._context_factory.constructed

    def wrap_socket(self, connection: Any, do_handshake: bool = False) -> None:
        """ldap3's wrap step on a fresh engine context; ldap3 calls this for LDAPS and StartTLS.

        A context that cannot be built refuses the bind. Since BACKLOG #2193 that is most often an
        ``[auth].ad_tls_crl_file`` that went missing, stale or unreadable after start. ldap3 wraps
        the refusal into ``LDAPSocketOpenError`` and the engine reports that by type alone, so the
        refusal's own text, the only place that names the setting, is logged here at WARNING, once
        per distinct text, or an operator would read a lapsed CRL as a directory outage. A
        ``ValueError`` is the refusals' own type; an ``OSError``, which ``ssl.SSLError`` is, covers a
        file the account cannot read and an OpenSSL load fault.

        On a verifying context the host name is OpenSSL's check, during the handshake (BACKLOG
        #5623): a mismatch raises ``ssl.SSLCertVerificationError``, which ldap3 turns into
        ``LDAPSocketOpenError``. A host :func:`_check_name` refuses raises ``ValueError`` before
        any ClientHello, and is logged like a context refusal, since it names the setting.
        Neither leaves a TLS socket for this method to close. The name check is tied to
        ``validate``, not only to the context: a verifying bind whose context would check no name
        is refused rather than handshaking unchecked."""
        try:
            context = self._context_factory()
        except (ValueError, OSError) as exc:
            _warn_context_refusal(str(exc))
            raise
        host = connection.server.host
        verifying = self.validate in (ssl.CERT_REQUIRED, ssl.CERT_OPTIONAL)
        server_hostname: str | None
        try:
            if verifying != context.check_hostname:
                raise ValueError(
                    "the LDAPS TLS context's host name check does not match its verification mode"
                )
            server_hostname = _check_name(host) if verifying else _sni_name(host)
        except ValueError as exc:
            _warn_context_refusal(str(exc), because="its host name cannot be checked")
            raise
        # Only once every refusal above has passed, or a refusal that repeats on every bind would
        # be forgotten by each bind's own build and logged every time.
        _context_recovered()
        connection.socket = context.wrap_socket(
            connection.socket,
            server_side=False,
            do_handshake_on_connect=do_handshake,
            server_hostname=server_hostname,
        )
