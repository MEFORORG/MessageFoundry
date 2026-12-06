<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors -->

# ECH egress sidecar (ASVS 12.1.5, ADR 0139)

Hide the **outbound SNI** on a connection's TLS handshakes so a network observer on the external hop
cannot see *which* partner/EHR the engine is talking to. This is **metadata** protection (which partner,
how often) — the payload is already encrypted by TLS, so **no PHI content is exposed either way**.

> **Demand-gated / inert until a partner supports it.** Encrypted Client Hello (ECH) requires the
> **destination** to publish an `ECHConfig` in DNS. A 2026-07-20 DoH probe found **no** MessageFoundry
> partner endpoint (Epic, Oracle Health/Cerner, athenahealth, Google Cloud Healthcare, SMART) publishes
> one — ECH deployment is effectively Cloudflare-only. Standing this up today hides nothing; wire it when
> a real destination begins publishing an `ECHConfig` (the register re-score trigger). See
> [ADR 0139](../../docs/adr/0139-ech-egress-sidecar-sni-hiding-for-asvs-12-1-5-demand-gated.md).

## What the engine ships (Increment 1) — and what it does NOT

Python's stdlib `ssl` (OpenSSL 3.5.x, what CPython 3.14 links) has **no ECH API** — ECH is an OpenSSL 4.0
feature (a `ctypes` probe of the bundled `libssl` finds zero ECH symbols). So the engine cannot originate
an ECH handshake itself. What it **does** provide, per outbound connection, is the **routing + fail-closed
plumbing**: `ech_egress=true` sends the connection's egress through a designated **loopback sidecar**
instead of dialing the destination directly, and if the sidecar is unreachable the hop **errors** — it
never silently falls back to a direct, SNI-leaking connection.

**The engine does NOT originate ECH, and a plain forward proxy will not add it.** ECH lives in the
*ClientHello*; a generic HTTP proxy **tunnels** an `https://` destination (CONNECT), so the engine's own
non-ECH TLS is what reaches the partner — the SNI still leaks. To actually hide the SNI the sidecar must
**terminate the loopback hop and re-originate a fresh ECH-bearing TLS connection** to the destination.
Building/packaging that terminating sidecar is the **deferred leg** of ADR 0139 (no Go toolchain ships in
the wheel; and it is inert until a partner publishes an `ECHConfig`).

```
 engine connector ──(loopback, cleartext)──▶ ECH sidecar ──(NEW TLS + ECH, over DoH)──▶ partner endpoint
   ech_egress=true                          TERMINATES here          SNI hidden here
   ech_sidecar=127.0.0.1:1080               re-originates
```

## The sidecar contract (what a real sidecar must do)

A conforming sidecar is a **loopback TLS-terminating re-originator**, not a tunnel:

1. Accept the engine's egress on a loopback listener (same-host, so the hop has no wire exposure, the
   ADR 0092 same-host posture; an `http://` listener still leaves it cleartext on the host, a listed
   loosening, see below). The engine dials that listener direct. It uses no web
   proxy on this hop, whatever the environment or the operating system names as one.
2. For each destination, open a **new** TLS connection with **ECH enabled**, fetching the `ECHConfig` from
   the destination's DNS **HTTPS record over DoH/DoT** (so the hostname is not leaked in cleartext DNS
   either — solving both halves).
3. Be **fail-closed**: if ECH cannot be negotiated (destination publishes no `ECHConfig`), fail rather than
   silently completing a non-ECH handshake.
4. **Do not re-frame what it carries** (BACKLOG #1125). The sidecar reads and re-sends every request
   and reply, so it is a second HTTP parser on the hop. Keep each engine request's `Content-Length`,
   and never re-send its body chunked. Refuse ambiguous framing rather than clean it up: both
   `Content-Length` and `Transfer-Encoding`, a duplicate or conflicting `Content-Length`, a folded
   header line (obs-fold), or a bare LF or bare CR in a head. After a reply it could not read to its
   framed end, drop that connection to the partner. The shapes and the reasons are in
   [DEPLOYMENT.md](../../docs/DEPLOYMENT.md#a-proxy-in-front-of-the-api-must-refuse-the-request-shapes-the-engine-refuses),
   and the outbound form of the rule is in
   [CONFIGURATION.md](../../docs/CONFIGURATION.md#a-forward-proxy-must-not-re-frame-what-it-carries).
5. **Verify the destination's certificate** on every connection it opens: the chain to a root it
   trusts, the host the engine names in `Host`, and the validity period. Refuse the request when a
   check fails. The engine makes no TLS connection to the destination on this path, so it checks
   nothing there: a REST connection refuses `verify_tls = false` and `tls_allow_expired` beside
   `ech_egress` for that reason, and its `tls_ca_file` and the `[tls]` CRL settings are not applied
   to the destination. This check is the only one the destination's certificate gets (vault
   BACKLOG #2707). This contract does not ask the sidecar to check revocation, and the engine
   checks none on this path, so a `tls_revocation_attested` on an ECH connection must rest on a
   revocation check the sidecar or the partner's PKI is known to make, not on this contract.

Candidate implementations (operator-supplied, downloaded beside the engine like OpenBao for the store
sidecar): **sing-box** (Go `crypto/tls` client ECH since 1.23) configured as a TLS-terminating proxy, or a
purpose-built ~500-line Go re-originator. A generic CONNECT-tunneling proxy is **not** conforming.

**A reference implementation exists in history, not in the tree.** A 312-line stdlib-only Go
re-originator satisfying points 1 to 3 above was written here and, on 2026-08-10, retired from the
repository (BACKLOG #1011): nothing built, tested, linted or version-pinned it, and it shipped in no
sdist or wheel. Recover it with `git show 62fd628d:tools/ech-sidecar/main.go` (its own README, at
`62fd628d:tools/ech-sidecar/README.md`, carries the recorded manual proof against
`crypto.cloudflare.com` — a one-off observation, never re-run by any automated check). Treat it as a
worked example of the contract, not as supported software. It predates points 4 and 5, and nobody
has checked it against either.

## Wire it in MessageFoundry

Per outbound connection (opt-in; off by default → byte-identical):

**DO NOT reach for `connections.toml` — this is NOT expressible there today, and the recipe that used
to sit here could not load.** Two independent reasons, both verified by execution:

1. The loader accepts only `[[inbound]]` / `[[outbound]]` arrays of tables, so a
   `[connections.<NAME>.settings]` table fails with *"unknown top-level key(s) connections"*
   ([`config/connections_file.py:168-173`](../../messagefoundry/config/connections_file.py)).
2. Even with the right shape, **no factory accepts these keys** — `Rest()` raises
   `TypeError: Rest() got an unexpected keyword argument 'ech_egress'` (same for `FHIR()` / `Soap()`),
   and the factory *is* the schema (`config/connections_file.py:288-291`).

ADR 0139 **is** reachable code-first — two ways, both executed end-to-end against the shipped
factories — and it is only `connections.toml` that cannot express it:

```python
# config/OB_PARTNER_FHIR.py — both forms executed against the shipped code

# (a) the shipped factory, then assign the settings. `Rest()` already RETURNS a
#     ConnectionSpec, so this form simply never has to import one.
from messagefoundry import Rest, outbound

_s = Rest(url="https://partner.example/fhir")
_s.settings["ech_egress"] = True                      # route this connection's egress via the sidecar
_s.settings["ech_sidecar"] = "http://127.0.0.1:1080"  # the sidecar's loopback listener
outbound("OB_PARTNER_FHIR", _s)

# (b) a hand-built spec, when you want the settings in one literal
from messagefoundry.config.wiring import ConnectionSpec, ConnectorType

outbound(
    "OB_PARTNER_FHIR",
    ConnectionSpec(
        ConnectorType.REST,
        {
            "url": "https://partner.example/fhir",
            "ech_egress": True,
            "ech_sidecar": "http://127.0.0.1:1080",
        },
    ),
)
```

**WARNING: that is a raw-settings escape hatch, not a supported surface.** These keys get no factory
validation, cannot be authored as data, and are invisible to the connection editor. Giving them a
factory parameter (and therefore a `connections.toml` form) is tracked as **BACKLOG #NNN**.

`ech_sidecar` must be a loopback address, read by the rule the cleartext check uses (see the
cleartext note under `[egress]` in [CONFIGURATION.md](../../docs/CONFIGURATION.md)). So write
`127.0.0.1` in full: a short form such as `127.1` is refused. It is **mutually exclusive** with the `proxy_url` settings key
(the sidecar *is* that connection's egress proxy) — refused in `RestDestination.__init__`
([`transports/rest.py`](../../messagefoundry/transports/rest.py); named by symbol rather than by line,
because a line number goes stale silently and a wrong one reads as a working reference forever).
HTTP Digest is refused beside it there too, and so are the settings point 5 of the contract names.
It composes with the connection's allowlist/signing posture.

**Both of the connection's outbound hops take the sidecar.** The delivery request and — when the
connection uses OAuth2 client-credentials or SMART Backend Services — the **token-endpoint POST** are
each re-addressed to it, so the authorization server's hostname is not left in a cleartext outer
ClientHello while the payload hop is routed (BACKLOG #1176).

**List the sidecar's `host:port` in `[egress].allowed_ech_sidecar`** (BACKLOG #5528), for the
example above `allowed_ech_sidecar = ["127.0.0.1:1080"]`, or the connection is refused at config
load. The upstream `url` still goes in `allowed_http`. The key's row under `[egress]` in
[CONFIGURATION.md](../../docs/CONFIGURATION.md) states its rules.

**An `http://` sidecar leaves the hop to it cleartext on this host.** The engine logs a WARNING for
each such connection and lists it as a loosening. What crosses that hop, and how it is reported, is
stated once in
[SECURITY-LOOSENING.md](../../docs/SECURITY-LOOSENING.md#ech_sidecar-at-an-http-url--the-hop-to-the-ech-sidecar-is-cleartext).

**Every other connector REFUSES the key rather than ignoring it.** `ech_egress` is honoured only by the
REST destination; on any other outbound, and on any inbound, construction fails loudly
(`transports/base.py`, `build_destination` / `build_source`). Read that refusal as what it is: it
conceals no SNI, it just stops a silent no-op from looking like a working control.

## Verify before trusting a partner

```
# Confirm the sidecar re-originates ECH against the Cloudflare control (an endpoint that publishes ech=):
#   (destination whose DNS HTTPS record carries an ech= SvcParam)
dig +short -t HTTPS crypto.cloudflare.com          # -> shows an ech= param
# Re-probe YOUR real partner endpoints before enabling ech_egress on them — enable only where ech= appears:
dig +short -t HTTPS <partner-host>                 # no ech= param today for the EHR endpoints probed
```
