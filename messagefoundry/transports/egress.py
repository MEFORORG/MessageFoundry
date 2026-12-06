# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The ``[egress]`` destination allowlist matcher (WP-11c; ASVS 13.2.4/13.2.5/14.2.3).

Every check that decides whether the engine may dial a host lives here, beside the connector build
seam that runs it: :func:`~messagefoundry.transports.base.build_destination` and
:func:`~messagefoundry.transports.base.build_source` take a required ``egress`` policy and refuse a
destination this module refuses, and so do both live-lookup executors (vault BACKLOG #2605). It sits
in ``transports/`` rather than ``pipeline/`` so the build seam can call it: ``transports/`` must not
import ``pipeline/``.

This is a load-time check on the configured host string. It does not see the address a connection
finally reaches, and it does not see a native driver that dials on its own.
"""

from __future__ import annotations

import logging
import urllib.parse
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from messagefoundry.config.models import ConnectorType, Destination, Source
from messagefoundry.config.settings import (
    BLOCK_UNLISTED_OUTBOUND_IN_FORCE,
    EgressSettings,
    loopback_host_port,
    pinned_host_port,
)
from messagefoundry.config.wiring import WiringError, resolve_env_settings
from messagefoundry.hostlist import (
    bracketed_host_refusal,
    canonical_host,
    host_is_bracketed,
    parse_allow_entry,
    port_number,
    port_or_zero,
)
from messagefoundry.secretscrub import credential_query_params
from messagefoundry.transports.base import _ECH_ROUTING_DESTINATIONS
from messagefoundry.transports.db_endpoint import database_dial_endpoint
from messagefoundry.transports.email import envelope_address_problem, envelope_recipients
from messagefoundry.transports.proxy_address import ProxyAddress, parse_proxy_url
from messagefoundry.transports.rest import (
    PROXY_DEFAULT,
    ech_sidecar_url_from_settings,
    refuse_url_credentials,
    url_host_label,
    url_scheme,
)
from messagefoundry.urlscreen import HTTP_DEFAULT_PORTS, UNCACHED_URLSPLIT

log = logging.getLogger(__name__)


#: The connector types delivered through the stdlib HTTP opener family. They share the
#: ``[egress].allowed_http`` destination arm AND read the ADR 0126 forward-proxy settings, so both the
#: destination gate and :func:`_check_forward_proxy_egress` key off this one tuple.
_HTTP_FAMILY_DEST_TYPES: tuple[ConnectorType, ...] = (
    ConnectorType.REST,
    ConnectorType.SOAP,
    ConnectorType.FHIR,
    ConnectorType.DICOMWEB,
)


def _allowlist_for(conn_type: ConnectorType, egress: EgressSettings) -> list[str]:
    """The ``[egress]`` allowlist that governs a connector type (X12 shares TCP's; REST/SOAP/FHIR share
    the HTTP list). Returns ``[]`` for a type with no egress list — which under ``deny_by_default`` means
    'nothing is configured to permit it', so the destination is refused."""
    if conn_type is ConnectorType.MLLP:
        return egress.allowed_mllp
    if conn_type in (ConnectorType.TCP, ConnectorType.X12, ConnectorType.DIMSE):
        return egress.allowed_tcp  # DIMSE is a raw socket (the Phase-2 C-STORE SCU dials it out)
    if conn_type is ConnectorType.FILE:
        return egress.allowed_file_dirs
    if conn_type in _HTTP_FAMILY_DEST_TYPES:
        return egress.allowed_http  # DICOMWEB is STOW-RS over HTTP (gated like REST/SOAP/FHIR)
    if conn_type is ConnectorType.DATABASE:
        return egress.allowed_db
    if conn_type is ConnectorType.REMOTEFILE:
        return egress.allowed_remote
    if conn_type is ConnectorType.EMAIL:
        return egress.allowed_smtp  # SMTP destination (ADR 0029)
    if conn_type is ConnectorType.DIRECT:
        return egress.allowed_direct  # Direct S/MIME-over-SMTP HISP relay (ADR 0085)
    return []


def refuse_bracketed_host(settings: Mapping[str, Any], label: str) -> None:
    """Refuse (raise :class:`WiringError`) a connection whose ``host`` setting is written in
    brackets, such as ``[::1]`` (BACKLOG #5915 step 8, a fail-closed tightening).

    Brackets belong to a URL and to an ``[egress]`` allowlist entry, where they set an IPv6 address
    apart from its port. A bracketed ``host`` matches no allowlist entry, and resolvers disagree on
    it (:func:`~messagefoundry.hostlist.host_is_bracketed`), so the configured text, the allowlist
    check and the dialled host would not be one address. Refused at every build, whatever the
    allowlists say, rather than stripped. The value is not quoted: a pasted URL may carry a
    credential. A host that is not text is left to its connector's own checks."""
    host = settings.get("host")
    if not isinstance(host, str) or not host_is_bracketed(host):
        return
    log.warning("connection refused at build: %s host is written in brackets", label)
    raise WiringError(
        bracketed_host_refusal(
            f"{label}: its host",
            ", and keep the brackets for the [egress] allowlist entry that admits it, such as "
            "'[::1]' or '[::1]:<port>'",
        )
    )


def check_source_allowed(source: Source, name: str, egress: EgressSettings) -> None:
    """Fail-closed connect-allowlist for an inbound connector that **dials out** to a server to receive
    (today: the DATABASE source, which polls a SQL host). Reuses ``[egress].allowed_db``: although the
    DB source pulls data *in* rather than exfiltrating it, it still opens an outbound connection to an
    operator-named host, so the same allowlist guards against pointing the engine at an arbitrary
    server. Matches destinations: an empty list refuses under the default ``deny_by_default`` and is
    unrestricted only under the audited opt-out; checked at load/reload/start.

    A TCP/MLLP/File *source* is a local **listener** (it binds ``[inbound].bind_host`` and waits for
    peers, never dialing out), so there is nothing to connect-gate here — ``[egress].allowed_tcp``
    governs only the TCP *destination* (see :func:`check_egress_allowed`).

    Under ``[egress].deny_by_default`` a DATABASE/REMOTEFILE source whose allowlist is empty is refused
    outright; a listener source (TCP/MLLP/File) never dials out, so it is unaffected.

    Every source is first refused when its ``host`` is written in brackets
    (:func:`refuse_bracketed_host`). A listener's ``host`` is its bind address, which
    ``inbound()`` and ``[inbound].bind_host`` already refuse in brackets at load."""
    refuse_bracketed_host(source.settings, f"inbound {name!r}")
    if egress.deny_by_default:
        if source.type is ConnectorType.DATABASE and not egress.allowed_db:
            raise WiringError(
                f"inbound {name!r}: {BLOCK_UNLISTED_OUTBOUND_IN_FORCE} and "
                "[egress].allowed_db is empty — list the DATABASE server to permit it"
            )
        if source.type is ConnectorType.REMOTEFILE and not egress.allowed_remote:
            raise WiringError(
                f"inbound {name!r}: {BLOCK_UNLISTED_OUTBOUND_IN_FORCE} and "
                "[egress].allowed_remote is empty — list the REMOTEFILE host to permit it"
            )
    if source.type is ConnectorType.DATABASE and egress.allowed_db:
        refusal = _database_refusal(source.settings, egress.allowed_db)
        if refusal is not None:
            log.warning("connect denied: inbound %r DATABASE %s", name, refusal)
            raise WiringError(f"inbound {name!r}: DATABASE {refusal}")
    elif source.type is ConnectorType.REMOTEFILE and egress.allowed_remote:
        host = str(source.settings.get("host", ""))
        port = source.settings.get("port")
        if not host_port_allowed(host, port, egress.allowed_remote):  # same host[:port] matching
            log.warning(
                "connect denied: inbound %r REMOTEFILE host %r not in [egress].allowed_remote",
                name,
                host,
            )
            raise WiringError(
                f"inbound {name!r}: REMOTEFILE host {host!r} is not in the "
                "[egress].allowed_remote allowlist"
            )


def check_lookup_allowed(
    name: str,
    settings: Mapping[str, Any],
    egress: EgressSettings,
    *,
    label: str = "DatabaseLookup",
) -> None:
    """Fail-closed connect-allowlist for a ``DatabaseLookup`` (it dials out to a SQL host for a live,
    read-only ``db_lookup``). Reuses ``[egress].allowed_db`` (an empty list refuses unless opted out), like
    the DATABASE source — checked at load/reload/start so the engine is never pointed at a non-allowlisted
    server. ``settings`` are the already-``env()``-resolved connection settings. Under
    ``[egress].deny_by_default`` an empty ``allowed_db`` refuses the lookup outright. ``label`` names
    the kind of dial-out in a refusal: a DATABASE reference source shares this rule."""
    if egress.deny_by_default and not egress.allowed_db:
        raise WiringError(
            f"{label} {name!r}: {BLOCK_UNLISTED_OUTBOUND_IN_FORCE} and "
            "[egress].allowed_db is empty — list the server to permit it"
        )
    if egress.allowed_db:
        # Both callers build the SQL Server preset whatever `settings` say (neither DatabaseLookup
        # nor DatabaseRef takes a dialect), so the port sent is the `port` setting, and a driver the
        # preset refuses is refused here too (BACKLOG #4873).
        refusal = _database_refusal(settings, egress.allowed_db, dialect="sqlserver")
        if refusal is not None:
            log.warning("connect denied: %s %r %s", label, name, refusal)
            raise WiringError(f"{label} {name!r}: {refusal}")


# Every settings key naming a SECOND egress host that the HTTP family POSTs **credentials** to — a
# host distinct from the data ``url`` the caller's own gate already checks — AND that is itself a PHI
# DESTINATION-class host. Each one rides the same ``[egress].allowed_http`` allowlist; an ungated one
# would be a fail-open credential-exfiltration hole, the allowlist gating the data host while the
# credential leaves for anywhere.
#
# ADD A KEY HERE when a new credential-bearing endpoint setting is introduced. That is the whole
# maintenance contract — both call sites iterate this table, so a new key is gated on both arms at
# once and cannot repeat the DELTA-04 drift (one arm gated, the other not).
#
# ``proxy_url`` IS credential-bearing and is DELIBERATELY NOT IN THIS TABLE (BACKLOG #1659). ADR 0126
# rules the proxy host out of this gate's scope in terms: "The forward proxy is an operator-chosen
# transport intermediary, not a PHI destination; gating it against ``allowed_http`` would be wrong
# (one corporate proxy fronts many hosts, and it would have to be co-listed with every destination)."
# It is gated instead by its own ``[egress].allowed_proxy`` list — see
# :func:`_check_forward_proxy_egress`, called from BOTH arms beside this table's helper. Adding
# ``proxy_url`` here would re-create the co-listing the ADR rejected; do not.
_CREDENTIAL_EGRESS_URL_KEYS: tuple[tuple[str, str], ...] = (
    # ADR 0024 — the connector POSTs a signed ``client_assertion`` here.
    ("smart_token_url", "SMART token endpoint"),
    # ADR 0126 — the client-credentials grant POSTs ``client_id`` + ``client_secret`` here, either as
    # form fields or as a Basic header (``transports/http_auth.py`` ``_grant``). Ungated until
    # 2026-07-31: the scheme was constrained to http(s) and nothing else, so a crafted
    # ``oauth2_token_url`` exfiltrated the client credentials to any host while ``[egress]
    # .allowed_http`` gated only the data URL. Found re-scoring ASVS 14.2.3.
    ("oauth2_token_url", "OAuth2 token endpoint"),
)


def _check_credential_token_url_egress(
    label: str, settings: Mapping[str, Any], allowed_http: list[str]
) -> None:
    """Gate every credential-bearing token endpoint on an HTTP-family connection against
    ``[egress].allowed_http`` — see :data:`_CREDENTIAL_EGRESS_URL_KEYS` for the keys and why each one
    carries a secret. A crafted token URL pointing at an un-allowlisted host would exfiltrate the
    credential (a fail-open hole), so this is checked at config load/reload/start alongside the data
    host. Shared by the FHIR/REST **outbound** and the **FhirLookup** read arm so the two never drift
    out of lockstep — DELTA-04 was exactly that drift (the read arm gated only ``url``). An unset key
    is a no-op. Call only when ``allowed_http`` is non-empty (matching the host gate's own guard)."""
    for key, what in _CREDENTIAL_EGRESS_URL_KEYS:
        token_url = str(settings.get(key, "") or "")
        if not token_url:
            continue
        refuse_url_credentials(
            token_url,
            f"{label} {key}",
            use="the connection's client credential settings",
            error=WiringError,
        )
        if not http_egress_allowed(token_url, allowed_http):
            host = url_host_label(token_url)
            log.warning(
                "egress denied: %s %s host %r not in [egress].allowed_http",
                label,
                what,
                host,
            )
            raise WiringError(
                f"{label}: {what} host {host!r} is not in the [egress].allowed_http allowlist"
            )


def _check_forward_proxy_egress(
    label: str, settings: Mapping[str, Any], allowed_proxy: list[str]
) -> None:
    """Gate the resolved forward/egress web proxy host (ADR 0126) against ``[egress].allowed_proxy``.

    The proxy is a THIRD egress host on an http-family connection — distinct from the data ``url`` and
    from the token endpoints :data:`_CREDENTIAL_EGRESS_URL_KEYS` covers — and it is credential-bearing:
    under the default ``proxy_auth_type = basic`` the connector mints a pre-emptive
    ``Proxy-Authorization: Basic …`` that urllib carries to the proxy on an ``http`` destination as a
    request header and on an ``https`` one inside the ``CONNECT`` tunnel, so it reaches the proxy on
    BOTH schemes. An un-listed proxy would therefore receive that credential on first delivery.

    **Its own list, not ``allowed_http``.** ADR 0126 puts the proxy host out of ``allowed_http``'s
    scope — that list gates the PHI destination, and one corporate proxy fronts many destinations, so
    folding it in would force the proxy to be co-listed with every host. A dedicated list answers the
    objection instead of evading it, and leaves the ADR's scope sentence literally true.

    **Deny-by-default on its own terms**, following ``[ai].allowed_endpoints`` (ADR 0135): a configured
    proxy with an EMPTY ``allowed_proxy`` is refused even under the
    ``[security].block_unlisted_outbound = false`` opt-out that makes the destination lists
    permissive when empty. An empty list refuses nothing until a proxy is actually configured.

    The ``"default"`` sentinel is exempt: it names no address at config time (urllib resolves the OS
    proxy at request time), and ``proxy_config_from_settings`` refuses to combine it with proxy
    credentials, so that path mints no ``Proxy-Authorization``. ``settings`` are the already-``env()``-
    resolved settings with the ``[egress]`` site-wide default merged in by
    :func:`_apply_egress_proxy_default`, so this sees the EFFECTIVE proxy either way. An unset
    ``proxy_url`` is a no-op.

    **The gate judges the host that is dialled (vault BACKLOG #2965).** Before the allow-list is
    read, at least these are refused, each in text that names no part of the value: a URL
    ``urlsplit`` cannot parse, a scheme other than ``http`` or ``https``, and any value
    :func:`~messagefoundry.transports.proxy_address.parse_proxy_url` refuses, such as one with a
    path, query or fragment, or one urllib's proxy parser would read as naming another host. The
    allow-list then matches the parsed host and port, which are what the connector dials, because
    ``proxy_config_from_settings`` rebuilds the URL from the same parse."""
    proxy_url = str(settings.get("proxy_url", "") or "").strip()
    if not proxy_url or proxy_url.lower() == PROXY_DEFAULT:
        return
    if not allowed_proxy:
        log.warning(
            "egress denied: %s forward proxy set with an empty [egress].allowed_proxy", label
        )
        raise WiringError(
            f"{label}: a forward proxy is configured but [egress].allowed_proxy is empty — list the "
            "proxy host to permit it (the proxy receives a Proxy-Authorization credential, so this "
            "list is deny-by-default even under [security].block_unlisted_outbound = false)"
        )
    # A URL urlsplit cannot parse is said to be one, rather than reported as an allowlist miss that
    # no entry could ever clear. Its own ValueError quotes the netloc, so it is never let out.
    try:
        scheme = url_scheme(
            proxy_url, f"{label} proxy_url", use="proxy_user/proxy_password", error=WiringError
        )
    except WiringError:
        # The egress-denied WARNING this arm's other refusals write; it names the connection only.
        log.warning("egress denied: %s forward proxy URL cannot be parsed", label)
        raise
    if scheme not in ("http", "https"):
        # The build's own refusal, said here because the gate is reached first. The scheme is not
        # printed: a value with no scheme reads its user name as one.
        log.warning("egress denied: %s forward proxy URL has no http(s) scheme", label)
        raise WiringError(f"{label}: proxy_url must be 'default' or an http(s):// address")
    try:
        # The one parse the connector dials from (vault BACKLOG #2965). urlsplit and urllib's
        # proxy parser read another host from some values, so the gate judges the parsed host and
        # port, and a value the two could read differently is refused here, at load. The refusal
        # is fixed text and carries no part of the value.
        address: ProxyAddress | None = parse_proxy_url(proxy_url)
        refusal = ""
    except ValueError as exc:
        address, refusal = None, str(exc)
    # Raised after the handler ends, so the refusal carries no exception context.
    if address is None:
        log.warning("egress denied: %s forward proxy URL refused (vault BACKLOG #2965)", label)
        raise WiringError(
            f"{label}: the forward proxy URL is refused before the [egress].allowed_proxy check, "
            f"and its host is withheld. {refusal}"
        )
    if not host_port_allowed(address.hostname, address.port, allowed_proxy):
        # The four HTTP-family allowlist arms in this module print the host through
        # url_host_label. refuse_url_credentials, which the other three run first and this one
        # does not (a proxy_url's userinfo has its own refusal, when the connector is built), still
        # passes shapes whose hostname is a username or token head, so none of them may print it
        # raw (BACKLOG #1793, #2686). Here it reads the rebuilt URL, which carries no userinfo,
        # path, query or fragment.
        host = url_host_label(address.label_url)
        log.warning(
            "egress denied: %s forward proxy host %r not in [egress].allowed_proxy", label, host
        )
        raise WiringError(
            f"{label}: forward proxy host {host!r} is not in the [egress].allowed_proxy allowlist"
        )


def http_dial_port(scheme: str, port: int | None) -> int:
    """The port urllib dials for an ``http`` or ``https`` URL: ``port`` when the URL names one,
    else the scheme's default. The ``[egress].allowed_ech_sidecar`` gate judges the sidecar at it
    (BACKLOG #5528).

    Raises ``ValueError`` for any other scheme, whether or not ``port`` is set: it knows only what
    urllib dials for these two. The message does not quote ``scheme``."""
    default = HTTP_DEFAULT_PORTS.get(scheme.lower())
    if default is None:
        raise ValueError("http_dial_port reads only an http or https URL")
    return default if port is None else port


def ech_sidecar_dialled(sidecar: str) -> tuple[str, int] | None:
    """The host and port urllib dials for a sidecar URL
    :func:`~messagefoundry.transports.rest.ech_sidecar_url_from_settings` accepted, in the form
    :func:`~messagefoundry.config.settings.pinned_host_port` reads an ``allowed_ech_sidecar`` entry
    in, or ``None`` when no entry could list it. Never raises.

    One derivation of the dialled address (BACKLOG #5528 items 18 and 23), which at least the gate
    below and the test egress policy read. The port is the URL's, or 80 for ``http`` and 443 for
    ``https`` where it names none, as urllib dials. Split uncached, as the resolver's own split is
    (vault BACKLOG #5287), so a refused sidecar URL adds no key to urllib's process-wide cache."""
    try:
        parts = UNCACHED_URLSPLIT(sidecar)
        port = http_dial_port(parts.scheme, parts.port)
    except ValueError:
        return None
    return loopback_host_port(parts.hostname, port) if parts.hostname else None


def _check_ech_sidecar_egress(
    label: str, settings: Mapping[str, Any], allowed_ech_sidecar: list[str]
) -> None:
    """Gate an ``ech_egress`` connection's loopback sidecar (ADR 0139) against
    ``[egress].allowed_ech_sidecar`` (BACKLOG #5528).

    The sidecar is where the connection's bytes go first: every request, body and credential
    headers included, and on a SMART or OAuth2 connection the token-endpoint POST, which
    ``http_auth`` re-addresses to the same sidecar. The resolver refuses a host off this machine,
    but nothing bounded the port, so without this gate a deploying site's connection could name any
    loopback listener and it would receive all of that.

    **Its own list, deny-by-default on its own terms**, for the reasons
    :func:`_check_forward_proxy_egress` gives for ``allowed_proxy``: the sidecar is an intermediary
    rather than a PHI destination, so folding it into ``allowed_http`` would let one list entry
    stand for two different hops, and an empty list that allowed any port under the
    ``[security].block_unlisted_outbound = false`` opt-out would leave the hop ungated there.

    **It judges the address that is dialled.** The sidecar is read by
    :func:`~messagefoundry.transports.rest.ech_sidecar_url_from_settings`, the resolver the
    connector dials from, so a value the build refuses is refused here first, in that resolver's
    words, which name no credential. That includes a URL credential, which urllib would dial as
    part of the host rather than the host this gate reads, a port that cannot be read, and port 0,
    which no entry can list. The dialled host and port are :func:`ech_sidecar_dialled`'s, and each
    entry is read by :func:`~messagefoundry.config.settings.pinned_host_port`, the parse the list is
    validated with at load, so an IP literal compares in one spelling and an entry it cannot read
    never matches: no entry stands for any port. An unset ``ech_egress`` is a no-op.

    The not-listed refusal prints the dialled host itself, not :func:`url_host_label`'s reading
    (BACKLOG #5528 items 7 and 21): that host passed the resolver's loopback test, so it is
    ``localhost`` or a loopback literal, never a credential's head, and a ``%40`` in the path no
    longer withholds it behind a credential note."""
    refusal: str | None = None
    try:
        sidecar = ech_sidecar_url_from_settings(settings)
    except ValueError as exc:
        sidecar, refusal = None, str(exc)
    # Raised after the handler ends, so the refusal carries no exception context.
    if refusal is not None:
        log.warning(
            "egress denied: %s ECH sidecar refused before [egress].allowed_ech_sidecar", label
        )
        raise WiringError(f"{label}: {refusal}")
    if sidecar is None:
        return
    if not allowed_ech_sidecar:
        log.warning(
            "egress denied: %s ECH sidecar set with an empty [egress].allowed_ech_sidecar", label
        )
        raise WiringError(
            f"{label}: ech_egress is set but [egress].allowed_ech_sidecar is empty — list the "
            "sidecar's host:port to permit it (the sidecar receives every request and its "
            "credentials, so this list is deny-by-default even under "
            "[security].block_unlisted_outbound = false)"
        )
    # Both sides in the entries' own form, so a host is compared in one spelling: a sidecar at
    # `0:0:0:0:0:0:0:1` matches a `[::1]` entry.
    dialled = ech_sidecar_dialled(sidecar)
    if dialled is None:
        # Not reached for a sidecar the resolver accepted; refused in its own words if it is, since
        # "not listed" would send the operator to add an entry no entry can be.
        log.warning("egress denied: %s ECH sidecar has no listable host:port", label)
        raise WiringError(
            f"{label}: ECH sidecar names no loopback host and port an "
            "[egress].allowed_ech_sidecar entry can list"
        )
    if dialled not in {pin for e in allowed_ech_sidecar if (pin := pinned_host_port(e))}:
        host, port = dialled
        log.warning(
            "egress denied: %s ECH sidecar host %r port %s not in [egress].allowed_ech_sidecar",
            label,
            host,
            port,
        )
        raise WiringError(
            f"{label}: ECH sidecar host {host!r} at port {port} is not in the "
            "[egress].allowed_ech_sidecar allowlist"
        )


def check_fhir_lookup_allowed(
    name: str,
    settings: Mapping[str, Any],
    egress: EgressSettings,
    *,
    warn_query_credentials: bool = True,
) -> None:
    """Fail-closed egress allowlist for a ``FhirLookup`` (it dials out to an HTTP(S) FHIR host for a live,
    read-only ``fhir_lookup``, ADR 0043). Reuses ``[egress].allowed_http`` — the **exact arm** the FHIR
    outbound + SMART token endpoint use (a read is an egress host) — checked at load/reload/start so the
    engine is never pointed at a non-allowlisted FHIR server. ``settings`` are the already-``env()``-resolved
    connection settings. Under ``[egress].deny_by_default`` an empty ``allowed_http`` refuses the read
    outright — an un-allowlisted FHIR read can never dial out (the SSRF-shaped fail-open is closed).

    The read arm dials through the same ADR 0126 forward proxy as the FHIR outbound, so it is gated by
    ``[egress].allowed_proxy`` here too — outside the ``allowed_http`` guard below, because that list
    being empty says nothing about whether the proxy is permitted (BACKLOG #1659, DELTA-04 lockstep).

    ``warn_query_credentials=False`` drops ONLY the :func:`warn_url_query_credentials` line, never a
    refusal. The runner's live builds pass it and log nothing, because the line is logged before
    them, at least: at a start the runner's ``_build_fhir_lookup_executor`` logs it once per lookup
    before it builds, and a reload's build follows its build check, which has logged it (vault
    BACKLOG #2910)."""
    # ASVS 14.2.1, before every refusal, so a lookup a refusal takes down is still recorded.
    if warn_query_credentials:
        warn_url_query_credentials(f"FhirLookup {name!r}", settings)
    _check_forward_proxy_egress(f"FhirLookup {name!r}", settings, egress.allowed_proxy)
    if egress.deny_by_default and not egress.allowed_http:
        raise WiringError(
            f"FhirLookup {name!r}: {BLOCK_UNLISTED_OUTBOUND_IN_FORCE} and "
            "[egress].allowed_http is empty — list the FHIR host to permit it"
        )
    if egress.allowed_http:
        url = str(settings.get("url", ""))
        refuse_url_credentials(url, f"FhirLookup {name!r} 'url'", error=WiringError)
        if not http_egress_allowed(
            url, egress.allowed_http
        ):  # same host[:port] matching as the FHIR outbound
            host = url_host_label(url)
            log.warning(
                "connect denied: FhirLookup %r host %r not in [egress].allowed_http", name, host
            )
            raise WiringError(
                f"FhirLookup {name!r}: host {host!r} is not in the [egress].allowed_http allowlist"
            )
        # Every credential-bearing token endpoint is a SECOND egress host on this read arm — gate
        # each with the same allowlist as the FHIR outbound, or a crafted smart_token_url (set via
        # with_smart_backend()) exfiltrates the signed client_assertion, and a crafted
        # oauth2_token_url exfiltrates client_id + client_secret, to an unlisted host (DELTA-04).
        _check_credential_token_url_egress(f"FhirLookup {name!r}", settings, egress.allowed_http)


#: The outbound connector types whose build refuses ANY query or fragment in the ``url`` (vault
#: BACKLOG #5358: DICOMweb appends its STOW-RS path to the base, so a query would carry it off).
#: A query credential on one of them is never a hop, so the readers of that loosening leave it
#: out: :func:`warn_url_query_credentials`, ``config.wiring.query_credential_hops`` and the
#: static-credential census. ``tests/test_dicomweb.py`` pins each against the build's refusal.
URL_QUERY_REFUSED_DESTINATIONS: frozenset[ConnectorType] = frozenset({ConnectorType.DICOMWEB})


def warn_url_query_credentials(
    label: str, settings: Mapping[str, Any], *, connector_type: ConnectorType | None = None
) -> None:
    """Log a WARNING when a connection's resolved ``url`` carries a credential-like query parameter
    (ASVS 14.2.1). ``label`` names the connection (``"outbound 'OB_X'"``); the line carries it and
    the parameter NAMES, never a value or the URL.

    This warns and does not refuse. On the hops docs/SECURITY-LOOSENING.md *No escape sends a
    credential to an unverified peer* covers, ``transports.rest.refuse_verify_off`` and
    ``transports.rest.refuse_cleartext_credentials`` refuse these names and ``code`` with no
    escape, and accept a false refusal because the peer is unverified (vault BACKLOG #3230, #3533).
    Elsewhere
    the warning is all there is, and the reason is the difference from the userinfo precedent.
    ``urlscreen.refuse_url_credentials`` REFUSES ``user:password@`` because that shape never
    authenticated anything: urllib reads it as part of the host, and the error text carried the
    password into ``queue.last_error``. A query credential does authenticate, and some partner APIs
    take it nowhere else (a shared-access ``sig``, an API ``key``), so a refusal would remove the hop
    with no header to move it to. The detection is also a heuristic over names, so on a verified
    peer a false refusal would remove a working hop with no override. What the warning records is
    the cost: the request line, query and all, lands in the partner's and every proxy's access log.
    The engine's own log lines already drop the query (``_peer_label``, ``rest._redact_url``).

    Called from :func:`check_egress_allowed`, the one function every outbound build path runs (at
    least check, start, operator start and test), from :func:`check_fhir_lookup_allowed`, its
    FhirLookup twin, and from :func:`warn_url_query_credentials_before_build`, the runner's one
    pre-build step for both kinds, which logs it at a start and an operator start before anything
    in that connection's own build can fail; those builds then skip it in
    :func:`check_egress_allowed`. All run on
    env-resolved settings, so this sees a URL that ``env()`` supplied. A reload skips it on the
    builds that follow its build check, which has already warned; :func:`check_egress_allowed` says
    how.
    docs/SECURITY-LOOSENING.md is the source of record for where it fires.
    ``config.wiring.query_credential_hops`` is the graph-side reader for ``check`` and the posture
    registry, and walks the same two tables."""
    url = settings.get("url")
    if not isinstance(url, str) or connector_type in URL_QUERY_REFUSED_DESTINATIONS:
        return
    names = credential_query_params(url)
    if names:
        # The label sits mid-sentence with no ":" or "=" after it (BACKLOG #4998). Written as
        # "FhirLookup 'LK_TOKEN': the ...", the log scrubber reads the quoted name, ending in a
        # credential word, as a label and its colon, and every configured sink would get
        # "'LK_TOKEN=<redacted> endpoint ...". caplog reads the record before the handler filters
        # run, so only a test through a filtered handler sees that.
        log.warning(
            "the endpoint url of %s carries a credential in its query string (parameter(s) "
            "%s). It rides the request line, so the partner's and any proxy's access log will hold "
            "it. Move it to a header if the partner accepts one (bearer_token, basic auth, or a "
            "headers table supplied whole by env()); see docs/SECURITY-LOOSENING.md (ASVS 14.2.1).",
            label,
            ", ".join(names),
        )


def warn_url_query_credentials_before_build(
    label: str,
    declared: Mapping[str, Any],
    env_values: Mapping[str, Any],
    *,
    connection: str,
    connector_type: ConnectorType | None = None,
) -> None:
    """The query-credential WARNING as one step BEFORE a build, for an outbound and a FhirLookup
    alike (BACKLOG #4997). ``declared`` is the connection's settings as configured, ``env()``
    references and all; ``connection`` is the name ``resolve_env_settings`` reports a failure
    under.

    It resolves the ``url`` ALONE, so a URL is still read when another setting fails to resolve,
    and nothing a build checks can stop the line. A ``url`` that does not resolve has nothing to
    read, and logs an INFO line naming the connection instead. Resolution itself does no I/O.
    A ``connector_type`` in :data:`URL_QUERY_REFUSED_DESTINATIONS` logs nothing: its build refuses
    any url query."""
    if connector_type in URL_QUERY_REFUSED_DESTINATIONS:
        return
    try:
        resolved = resolve_env_settings(
            {"url": declared.get("url")}, env_values, connection=connection
        )
    except WiringError:  # names the key, never a value
        # No ":" or "=" after the label, for the reason on warn_url_query_credentials.
        log.info(
            "the url of %s did not resolve, so the URL query-credential check could not read it",
            label,
        )
        return
    warn_url_query_credentials(label, resolved)


def check_egress_allowed(
    dest: Destination, egress: EgressSettings, *, warn_query_credentials: bool = True
) -> None:
    """Fail-closed: refuse (raise :class:`WiringError`) an outbound destination not on the ``[egress]``
    allowlist (WP-11c — ASVS 13.2.4/13.2.5/14.2.3), so a fat-fingered or hostile destination can't
    exfiltrate PHI. ``build_destination`` runs it on every build (vault BACKLOG #2605). Under the
    default ``deny_by_default`` an empty list refuses; only the audited opt-out makes an empty list
    unrestricted, and at least ``allowed_proxy``, ``allowed_ech_sidecar`` and
    ``allowed_recipient_domains`` stay deny-by-default on their own terms either way. Checked
    against the resolved (``env()``-substituted) destination at config load/reload/start.
    The webhook and SMTP alert sinks do not pass through here: they keep their own ``[alerts]`` host
    allowlists. They carry no message-body field, but an alert can carry free-text detail, so they
    are not PHI-free (docs/PHI.md rows 10 and 11; BACKLOG #8194 item 3).

    Under ``[egress].deny_by_default`` a destination whose transport has no allowlist is refused
    outright (fail-closed); with the list set, the per-list matching below is unchanged.

    ``warn_query_credentials=False`` drops ONLY the :func:`warn_url_query_credentials` line, never a
    refusal. The runner's lane builds pass it, because the line is logged before them, at least:
    a start, an operator start and a schedule window's opening log it in
    :func:`warn_url_query_credentials_before_build` just before the build (BACKLOG #4997), and a
    reload's builds follow its build check, which has logged it (vault BACKLOG #2910).

    A destination whose ``host`` is written in brackets is refused before any allowlist is read,
    under any allowlist (:func:`refuse_bracketed_host`)."""
    # ASVS 14.2.1: a recorded loosening, never a silent one. Before every refusal, so a lane a
    # refusal takes down is still recorded.
    if warn_query_credentials:
        warn_url_query_credentials(
            f"outbound {dest.name!r}", dest.settings, connector_type=dest.type
        )
    refuse_bracketed_host(dest.settings, f"outbound {dest.name!r}")
    # ADR 0126 forward proxy: an http-family destination may dial through an operator-chosen proxy that
    # receives a Proxy-Authorization credential. Gated by its OWN [egress].allowed_proxy list, BEFORE
    # and independently of the per-transport destination chain below — an empty allowed_http says
    # nothing about whether the proxy is permitted (BACKLOG #1659).
    if dest.type in _HTTP_FAMILY_DEST_TYPES:
        _check_forward_proxy_egress(f"outbound {dest.name!r}", dest.settings, egress.allowed_proxy)
    # ADR 0139 ECH sidecar: the loopback hop every request of an ech_egress connection takes, gated
    # by its OWN deny-by-default [egress].allowed_ech_sidecar list for the same reason (BACKLOG
    # #5528). Keyed off the set build_destination admits ech_egress on, so a connector added to it
    # is gated here too.
    if dest.type in _ECH_ROUTING_DESTINATIONS:
        _check_ech_sidecar_egress(
            f"outbound {dest.name!r}", dest.settings, egress.allowed_ech_sidecar
        )
    if egress.deny_by_default and not _allowlist_for(dest.type, egress):
        # Names the switch the way the raise below does, not the internal field. NSSM captures stderr
        # to files, so this log line is a forensic surface an operator reads -- and "under
        # deny_by_default", sitting beside "[egress] allowlist" in one sentence, reads as a settable
        # [egress] key. It is not: ADR 0118 relocated it, and writing it there is refused at next
        # start with "unrecognized config key(s)" (BACKLOG #1361). The spelling guard in
        # tests/test_relocated_key_messages.py cannot see this line -- it reads print, add_argument
        # and *Error constructors only -- so the fix is here rather than left for a red.
        log.warning(
            "egress denied: outbound %r %s has no [egress] allowlist while %s",
            dest.name,
            dest.type.value,
            BLOCK_UNLISTED_OUTBOUND_IN_FORCE,
        )
        raise WiringError(
            f"outbound {dest.name!r}: {BLOCK_UNLISTED_OUTBOUND_IN_FORCE} and no allowlist permits a "
            f"{dest.type.value} destination — add it to the matching [egress].allowed_* list"
        )
    if dest.type is ConnectorType.MLLP and egress.allowed_mllp:
        host = str(dest.settings.get("host", "127.0.0.1"))
        port = dest.settings.get("port")
        if not host_port_allowed(host, port, egress.allowed_mllp):
            log.warning(
                "egress denied: outbound %r MLLP %s:%s not in [egress].allowed_mllp",
                dest.name,
                host,
                port,
            )
            raise WiringError(
                f"outbound {dest.name!r}: MLLP destination {host}:{port} is not in the "
                "[egress].allowed_mllp allowlist"
            )
    elif dest.type is ConnectorType.TCP and egress.allowed_tcp:
        host = str(dest.settings.get("host", "127.0.0.1"))
        port = dest.settings.get("port")
        if not host_port_allowed(host, port, egress.allowed_tcp):  # same host[:port] matching
            log.warning(
                "egress denied: outbound %r TCP %s:%s not in [egress].allowed_tcp",
                dest.name,
                host,
                port,
            )
            raise WiringError(
                f"outbound {dest.name!r}: TCP destination {host}:{port} is not in the "
                "[egress].allowed_tcp allowlist"
            )
    elif dest.type is ConnectorType.X12 and egress.allowed_tcp:
        # X12 is raw TCP, so it shares the [egress].allowed_tcp allowlist (same host[:port] matching).
        host = str(dest.settings.get("host", "127.0.0.1"))
        port = dest.settings.get("port")
        if not host_port_allowed(host, port, egress.allowed_tcp):
            log.warning(
                "egress denied: outbound %r X12 %s:%s not in [egress].allowed_tcp",
                dest.name,
                host,
                port,
            )
            raise WiringError(
                f"outbound {dest.name!r}: X12 destination {host}:{port} is not in the "
                "[egress].allowed_tcp allowlist"
            )
    elif dest.type is ConnectorType.DIMSE and egress.allowed_tcp:
        # DIMSE (the Phase-2 C-STORE SCU destination) dials a raw socket, so it shares the
        # [egress].allowed_tcp allowlist (same host[:port] matching as X12). Gated now so a future SCU
        # destination is never fail-open (ADR 0025 §6.4).
        host = str(dest.settings.get("host", "127.0.0.1"))
        port = dest.settings.get("port")
        if not host_port_allowed(host, port, egress.allowed_tcp):
            log.warning(
                "egress denied: outbound %r DIMSE %s:%s not in [egress].allowed_tcp",
                dest.name,
                host,
                port,
            )
            raise WiringError(
                f"outbound {dest.name!r}: DIMSE destination {host}:{port} is not in the "
                "[egress].allowed_tcp allowlist"
            )
    elif dest.type is ConnectorType.FILE and egress.allowed_file_dirs:
        directory = dest.settings.get("directory")
        if directory is None or not _dir_egress_allowed(str(directory), egress.allowed_file_dirs):
            log.warning(
                "egress denied: outbound %r File dir %r not under [egress].allowed_file_dirs",
                dest.name,
                directory,
            )
            raise WiringError(
                f"outbound {dest.name!r}: File directory {directory!r} is not under any "
                "[egress].allowed_file_dirs entry"
            )
    elif dest.type in _HTTP_FAMILY_DEST_TYPES and egress.allowed_http:
        # DICOMWEB (STOW-RS) folds into the HTTP host-check branch: it stores its endpoint under "url"
        # (the same key Rest()/FHIR() use), so the host gate reads it unchanged (ADR 0025 §6.4).
        url = str(dest.settings.get("url", ""))
        refuse_url_credentials(url, f"outbound {dest.name!r} 'url'", error=WiringError)
        if not http_egress_allowed(url, egress.allowed_http):
            host = url_host_label(url)
            log.warning(
                "egress denied: outbound %r %s host %r not in [egress].allowed_http",
                dest.name,
                dest.type.value,
                host,
            )
            raise WiringError(
                f"outbound {dest.name!r}: {dest.type.value} host {host!r} is not in the "
                "[egress].allowed_http allowlist"
            )
        # Credential-bearing token endpoints are SECOND egress hosts — the connector POSTs the signed
        # client_assertion (ADR 0024) or client_id + client_secret (ADR 0126) there — so gate each
        # with the same allowlist. Shared helper, so the FhirLookup read arm in
        # check_fhir_lookup_allowed stays in lockstep (DELTA-04).
        _check_credential_token_url_egress(
            f"outbound {dest.name!r}", dest.settings, egress.allowed_http
        )
    elif dest.type is ConnectorType.DATABASE and egress.allowed_db:
        refusal = _database_refusal(dest.settings, egress.allowed_db)
        if refusal is not None:
            log.warning("egress denied: outbound %r DATABASE %s", dest.name, refusal)
            raise WiringError(f"outbound {dest.name!r}: DATABASE {refusal}")
    elif dest.type is ConnectorType.REMOTEFILE and egress.allowed_remote:
        host = str(dest.settings.get("host", ""))
        port = dest.settings.get("port")
        if not host_port_allowed(host, port, egress.allowed_remote):  # same host[:port] matching
            log.warning(
                "egress denied: outbound %r REMOTEFILE host %r not in [egress].allowed_remote",
                dest.name,
                host,
            )
            raise WiringError(
                f"outbound {dest.name!r}: REMOTEFILE host {host!r} is not in the "
                "[egress].allowed_remote allowlist"
            )
    elif dest.type is ConnectorType.EMAIL and egress.allowed_smtp:
        # SMTP destination (ADR 0029): the SMTP host is gated with the same host[:port] matching as
        # MLLP/TCP/DB, so a fat-fingered or hostile mail relay can't exfiltrate PHI.
        host = str(dest.settings.get("host", ""))
        port = dest.settings.get("port", 587)
        if not host_port_allowed(host, port, egress.allowed_smtp):  # same host[:port] matching
            log.warning(
                "egress denied: outbound %r EMAIL host %r not in [egress].allowed_smtp",
                dest.name,
                host,
            )
            raise WiringError(
                f"outbound {dest.name!r}: EMAIL host {host!r} is not in the "
                "[egress].allowed_smtp allowlist"
            )
    elif dest.type is ConnectorType.DIRECT and egress.allowed_direct:
        # Direct S/MIME-over-SMTP (ADR 0085): the HISP relay host is gated with the same host[:port]
        # matching as EMAIL/MLLP, but against its own [egress].allowed_direct list so a Direct relay is
        # permitted independently of generic SMTP egress.
        host = str(dest.settings.get("host", ""))
        port = dest.settings.get("port", 587)
        if not host_port_allowed(host, port, egress.allowed_direct):  # same host[:port] matching
            log.warning(
                "egress denied: outbound %r DIRECT host %r not in [egress].allowed_direct",
                dest.name,
                host,
            )
            raise WiringError(
                f"outbound {dest.name!r}: DIRECT host {host!r} is not in the "
                "[egress].allowed_direct allowlist"
            )
    if dest.type is ConnectorType.EMAIL:
        # The host arm above gates only the relay hop, which forwards to any address. This arm bounds
        # where the mail ends up (vault BACKLOG #2616) and where its bounces go (vault BACKLOG #2912),
        # and it is deny-by-default on its own terms.
        permitted = frozenset(egress.allowed_recipient_domains)
        _check_email_recipient_domains(dest, permitted)
        _check_email_sender_domain(dest, permitted)


def _check_email_sender_domain(dest: Destination, permitted: frozenset[str]) -> None:
    """Refuse an EMAIL destination whose sender's domain is outside
    ``[egress].allowed_recipient_domains`` (vault BACKLOG #2912, ADR 0029).

    The sender is ``MAIL FROM``, so bounces and replies go to its mailbox, and either can carry the
    message body. The connection's author chooses that mailbox and can cause a bounce on purpose,
    so an ungated sender would route the body around the recipient check. Allowing a domain as a
    sender is as strong as allowing it as a recipient, so the one list gates both, through the same
    rule. The sender is a connection setting, so this runs at load; a per-message sender would need
    the check at send time."""
    sender = dest.settings.get("sender")
    if not isinstance(sender, str) or not sender:
        # Fail closed: a gate that checked nothing has not passed.
        log.warning("egress denied: outbound %r EMAIL names no sender address", dest.name)
        raise WiringError(f"outbound {dest.name!r}: EMAIL destination names no sender address")
    _require_listed_domain(
        dest.name,
        "sender",
        sender,
        permitted,
        ", which gates the sender because bounces and replies go to it and can carry the message body",
    )


def _check_email_recipient_domains(dest: Destination, permitted: frozenset[str]) -> None:
    """Refuse an EMAIL destination with any recipient outside ``[egress].allowed_recipient_domains``.
    An empty list refuses every EMAIL destination. The rule is :func:`_require_listed_domain`'s.
    ``EgressSettings`` has already normalised the entries."""
    try:
        addresses = envelope_recipients(dest.settings.get("recipients"))
    except ValueError as exc:
        # The transport's own construction message, so the operator fixes the connection rather
        # than the allowlist.
        # Empty, or an entry holds a control character (vault BACKLOG #2870); the error says which.
        log.warning("egress denied: outbound %r EMAIL recipients are refused: %s", dest.name, exc)
        raise WiringError(f"outbound {dest.name!r}: {exc}") from exc
    if not addresses:
        # Fail closed without leaning on the parser: a gate that checked nothing has not passed.
        log.warning("egress denied: outbound %r EMAIL names no recipient address", dest.name)
        raise WiringError(f"outbound {dest.name!r}: EMAIL destination names no recipient address")
    for address in addresses:
        _require_listed_domain(dest.name, "recipient", address, permitted)


def _require_listed_domain(
    name: str, role: str, address: str, permitted: frozenset[str], why_gated: str = ""
) -> None:
    """Refuse ``address``, the EMAIL ``role`` (recipient or sender), unless it passes the address
    rule and its domain is in ``permitted``. Matching is exact and case-insensitive on the domain
    after the last ``@``; a subdomain needs its own entry, and an empty set permits nothing. The log
    line and the error name the destination and the domain, never the full address."""
    problem = envelope_address_problem(address)
    if problem is not None:
        log.warning("egress denied: outbound %r EMAIL %s %s", name, role, problem)
        raise WiringError(
            f"outbound {name!r}: an EMAIL {role} {problem}, so the "
            "[egress].allowed_recipient_domains check cannot pass it"
        )
    domain = address.rpartition("@")[2].lower()
    if domain not in permitted:
        log.warning(
            "egress denied: outbound %r EMAIL %s domain %r not in "
            "[egress].allowed_recipient_domains",
            name,
            role,
            domain,
        )
        raise WiringError(
            f"outbound {name!r}: EMAIL {role} domain {domain!r} is not in the "
            f"[egress].allowed_recipient_domains allowlist{why_gated} "
            f"(an empty list permits no {role})"
        )


def syslog_forward_refusal(host: str, port: int, egress: EgressSettings) -> str | None:
    """Why ``[egress].allowed_syslog`` refuses the off-box log forwarder's collector, or ``None``
    when the forwarder may dial it (BACKLOG #2356).

    The forwarder is configured in ``[logging]``, not in the graph, so no connector build reaches
    it. ``serve`` and ``supervise`` call this at start, before the forwarder opens a socket. The
    rule is the raw-TCP destination's (:func:`check_egress_allowed`): an empty list refuses while
    ``deny_by_default`` is on and is unrestricted under the audited opt-out, and a set list
    refuses a collector that is not on it. Like every check here it reads the configured host
    string and resolves nothing. This is the predicate; the caller prints the refusal."""
    if not egress.allowed_syslog:
        if not egress.deny_by_default:
            return None
        return (
            f"{BLOCK_UNLISTED_OUTBOUND_IN_FORCE} and [egress].allowed_syslog is empty, so the "
            f"syslog collector [logging].forward_host {host!r} port {port} is refused"
        )
    if host_port_allowed(host, port, egress.allowed_syslog):
        return None
    return (
        f"the syslog collector [logging].forward_host {host!r} port {port} is not in the "
        "[egress].allowed_syslog allowlist"
    )


def host_port_allowed(host: str, port: object, allowed: list[str]) -> bool:
    """True if an entry in ``allowed`` names ``host`` and either names no port or names ``port``.

    Ports compare as numbers (:func:`~messagefoundry.hostlist.port_number`), so a port that arrives
    as text, such as an uncast ``env()`` value, matches the entry for the port its connector dials:
    ``06661`` matches ``host:6661``. A ``port`` that is not a port, ``None`` included, matches only
    an entry that names no port, never one spelled ``None``."""
    number = port_number(port)
    return any(
        not allow_port or (number is not None and port_or_zero(allow_port) == number)
        for allow_port in _allowed_ports_for(host, allowed)
    )


def _allowed_ports_for(host: str, allowed: list[str]) -> list[str]:
    """The port text of each entry in ``allowed`` whose host is ``host``, ``""`` for an entry that
    names no port. Hosts compare in :func:`~messagefoundry.hostlist.canonical_host`'s form and
    entries are read by :func:`~messagefoundry.hostlist.parse_allow_entry`. The one parse
    :func:`host_port_allowed`, the DATABASE check and
    ``transports.ai_broker.endpoint_host_allowed`` share."""
    canonical = canonical_host(host)
    if canonical is None:
        return []
    parsed = (parse_allow_entry(entry) for entry in allowed)
    return [entry[1] for entry in parsed if entry is not None and entry[0] == canonical]


def _database_refusal(
    settings: Mapping[str, Any], allowed: list[str], *, dialect: str | None = None
) -> str | None:
    """Why ``[egress].allowed_db`` refuses the hop a DATABASE connection's ``settings`` name, or
    ``None`` when it admits it. The outbound connection, the inbound poll and both lookups share
    this rule (vault BACKLOG #2704).

    ``dialect`` is the one the caller builds its connection string with, and defaults to the
    ``dialect`` setting. The host and port are read by
    :func:`~messagefoundry.transports.db_endpoint.database_dial_endpoint`, which says what each
    dialect's connection string sends. A host no entry names is refused as unlisted, before its
    port is read, and so is a host holding a ``:``, an IPv6 literal included. Once the host is
    listed, a port the reading cannot settle is refused, whatever the entries for that host say,
    and so is a driver or ``server`` the SQL Server preset refuses
    (BACKLOG #4873); both arrive as the reading's ``conflict``. An entry that pins a port admits
    only that port, compared as a number on both sides. A connection whose port the engine cannot
    read matches an entry that names no port, and never one that pins one."""
    if dialect is None:
        dialect = str(settings.get("dialect", "sqlserver"))
    endpoint = database_dial_endpoint(settings, dialect=dialect)
    host, port = endpoint.host, endpoint.port
    # Unverified driver reads fail closed; docs/CONNECTIONS.md says why (BACKLOG #5915).
    if ":" in host:
        # Refused as unlisted, saying why, since an entry naming the address looks like it lists it.
        # The server text is not quoted: a ':' is where a pasted "user:password@host" lands.
        where = "the PORT keyword in odbc_params" if dialect == "generic" else "the port setting"
        return (
            "the server setting is not in the [egress].allowed_db allowlist: a server holding a "
            f"':' is never listed, so give a port in {where}, not in server, and name an IPv6 "
            "server by host name"
        )
    pins = _allowed_ports_for(host, allowed)
    if not pins:
        return f"server {host!r} is not in the [egress].allowed_db allowlist"
    if endpoint.conflict is not None:
        return endpoint.conflict
    # As host_port_allowed matches, except that an unknown port matches only an entry naming none,
    # and a pin is read as a number, as the connection's port is: `db:05432` names port 5432.
    if any(not pin or (port is not None and port_or_zero(pin) == port) for pin in pins):
        return None
    if port is None:
        # The remedy first: a stored failure keeps about its first 200 characters.
        return (
            f"server {host!r}: {endpoint.remedy}. [egress].allowed_db pins a port, and this "
            "connection names no port the engine can read"
        )
    return (
        f"server {host!r} at port {port}, the port this connection names, is not in the "
        "[egress].allowed_db allowlist"
    )


def _dir_egress_allowed(directory: str, allowed: list[str]) -> bool:
    try:
        target = Path(directory).resolve()
    except (OSError, ValueError, RuntimeError):
        return False
    for entry in allowed:
        try:
            base = Path(entry).resolve()
        except (OSError, ValueError, RuntimeError):
            continue
        if target == base or base in target.parents:
            return True
    return False


def http_egress_allowed(url: str, allowed: list[str]) -> bool:
    """True if ``url``'s host (and port, when an allow entry pins one) is on the allowlist — the same
    entry matching as MLLP. An ``http`` or ``https`` URL that names no port is matched at the port
    urllib dials for it, 80 or 443 (:func:`http_dial_port`), so ``host:443`` admits
    ``https://host/``; a URL in any other scheme that names no port matches only an entry naming
    none.

    A port ``urlsplit`` cannot read is NOT allowed, and this never raises (BACKLOG #1793). The
    ``ValueError`` from ``.port`` quotes the port text, and a password holding an unencoded ``/``,
    ``?`` or ``#`` ends the authority early, so its head IS that text. ``redact()`` does not match it.
    A URL ``urlsplit`` cannot parse is not allowed either, since that ``ValueError`` quotes the
    whole netloc (#2686)."""
    try:
        parts = urllib.parse.urlsplit(url)
        port = parts.port
    except ValueError:
        return False
    if port is None:
        # urlsplit lowercases the scheme, so the table is read as http_dial_port reads it.
        port = HTTP_DEFAULT_PORTS.get(parts.scheme)
    return host_port_allowed(parts.hostname or "", port, allowed)
