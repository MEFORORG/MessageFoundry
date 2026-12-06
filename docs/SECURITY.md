# Users & Security (Authentication + RBAC)

MessageFoundry authenticates every operator and authorizes every action with **role-based access
control (RBAC)**. It supports **local users** and **Active Directory** (sign-in by Windows SSO or
OIDC; the directory-password sign-in is retired), maps **AD security groups to roles**, and attributes every action to a unique user in the audit
trail. The design meets or exceeds Mirth Connect and Corepoint on the points that matter for a
healthcare interface engine — notably: RBAC is built in (not a paid add-on), password policy ships
with secure defaults, and AD-group→role mapping is automatic.

> Carries PHI. This doc covers **identity, access control, and the audit of operator actions**.
> The protection of the *data* itself — at-rest storage/encryption, transport, logging/redaction,
> retention, and de-identification — lives in [PHI.md](PHI.md). MEFOR is deployed **inside the
> organization's private network, never internet-facing**; the trust boundary + the management/data/
> inbound three-plane posture are in [PHI.md §1](PHI.md) and [DEPLOYMENT.md](DEPLOYMENT.md).

---

## Trust boundaries and PHI data flow

These two diagrams answer one question: where does PHI enter, rest and leave, and which control
sits on each boundary. Each outer box is a trust zone, and each arrow names what crosses the
boundary. The table under the diagrams gives the protocol and the control for each hop. The
diagrams show the default posture, `[security].enforcement = "enforce"`, on the MLLP path, which
is the HL7 v2 default. They are a summary. The sections below and [PHI.md](PHI.md) are the source
of record.

The first diagram follows a message.

```mermaid
flowchart TB
  classDef ext fill:#eceff1,stroke:#546e7a,color:#1c2429;
  classDef engine fill:#e8f5e9,stroke:#2e7d32,color:#10240f;
  classDef store fill:#fff3e0,stroke:#ef6c00,color:#3a1d00;

  subgraph M_SENDERS["Sending partner systems, private network"]
    SRC["Sending system"]:::ext
  end

  subgraph M_ENGINE["Engine process"]
    INB["Inbound Connection"]:::engine
    WORK["Router and Handler workers"]:::engine
    OUTB["Outbound Connection"]:::engine
  end

  subgraph M_STORE["Message store"]
    QUEUE["Messages and staged queue<br/>PHI columns sealed with AES-256-GCM"]:::store
  end

  subgraph M_RECEIVERS["Receiving partner systems and lookup sources, private network"]
    DST["Receiving system"]:::ext
    LKP["Lookup source"]:::ext
  end

  SRC -->|"MLLP, TLS when the<br/>Connection sets it"| INB
  INB -->|"commit, then ACK"| QUEUE
  QUEUE -->|"staged rows"| WORK
  WORK -->|"outbound rows,<br/>staged in the store"| OUTB
  WORK -->|"database or FHIR lookup"| LKP
  OUTB -->|"MLLP, TLS when the<br/>Connection sets it"| DST
```

The second diagram follows an operator, the audit trail and the log.

```mermaid
flowchart TB
  classDef ext fill:#eceff1,stroke:#546e7a,color:#1c2429;
  classDef client fill:#e3f2fd,stroke:#1565c0,color:#0d2b45;
  classDef engine fill:#e8f5e9,stroke:#2e7d32,color:#10240f;
  classDef api fill:#ede7f6,stroke:#5e35b1,color:#22103f;
  classDef store fill:#fff3e0,stroke:#ef6c00,color:#3a1d00;

  subgraph O_CLIENTS["Operator clients, on the engine host by default"]
    BROWSER["Operator's browser"]:::client
    TOOLS["API clients<br/>(VS Code extension, test harness)"]:::client
  end

  subgraph O_ENGINE["Engine process"]
    GATE["API and web console at /ui<br/>sign-in, session check,<br/>permission check, deny by default"]:::api
    PIPE["Connections and workers<br/>(first diagram)"]:::engine
    LOGF["Log handlers<br/>with redaction filters"]:::engine
  end

  subgraph O_STORE["Message store"]
    MSGS["Messages<br/>PHI columns sealed with AES-256-GCM"]:::store
    AUDIT["Audit trail<br/>hash-chained rows"]:::store
  end

  subgraph O_SERVICES["Services the default posture requires"]
    SIEM["Log collector<br/>on another host"]:::ext
    MAIL["Mail relay"]:::ext
  end

  BROWSER -->|"HTTPS, session cookie"| GATE
  TOOLS -->|"HTTPS, bearer token"| GATE
  GATE -->|"PHI reads, by permission"| MSGS
  GATE -->|"audit rows"| AUDIT
  GATE -->|"log records"| LOGF
  PIPE -->|"log records"| LOGF
  LOGF -->|"syslog over TLS"| SIEM
  GATE -->|"SMTP with STARTTLS"| MAIL
```

| Hop or resting place | Protocol | Control |
|---|---|---|
| Sending system to inbound Connection | MLLP | TLS when the Connection sets `tls=true`. By default the engine refuses a listener that would take messages off the loopback address without TLS. |
| Engine to message store | A local SQLite file, or a SQL Server or PostgreSQL connection | The listener commits the raw message before it sends the ACK. A server database connection uses TLS and verifies the server certificate by default. Each later stage hands off through the store. |
| At rest in the message store | Not a hop | A store key seals the PHI columns with AES-256-GCM, and each sealed value is bound to its own table, column and row. By default `serve` refuses to start without a store key. [PHI.md section 2](PHI.md#2-where-phi-lives--data-at-rest-inventory) lists each at-rest location. |
| Outbound Connection to receiving system | MLLP | TLS when the Connection sets `tls=true`. By default the engine refuses an outbound MLLP hop that would leave the host in cleartext. The destination must be on an egress allow-list. |
| Handler to lookup source | A database connection for `db_lookup`, HTTPS for `fhir_lookup` | The server must be on `[egress].allowed_db` or `[egress].allowed_http`. By default the engine refuses a `fhir_lookup` over cleartext HTTP to another host. |
| Browser or API client to the API | HTTPS, TLS 1.3 by default; TLS 1.2 only where `[api].tls_min_version = "1.2"` | The API binds 127.0.0.1 by default. The engine serves TLS with the operator's certificate, or with a self-signed pair it creates on first run. The console session cookie is HttpOnly, SameSite=Strict and Secure. An API client sends a bearer session token. |
| API to audit trail | Rows in the message store | Each row's hash covers the row before it, so an edited or reordered row fails verification. Sign-ins and permission refusals write rows, and opening a message writes a row that names the acting user. See [Audit](#audit-1). |
| Engine log to log collector | Syslog over TLS | The engine verifies the collector's certificate. Records from the API, the Connections and the workers pass the same handlers. A filter on each handler redacts HL7-shaped text and scrubs credentials before a record is written or forwarded. |
| Engine to mail relay | SMTP with STARTTLS | The engine verifies the server certificate by default. The default posture requires the relay for account-security notices. It also carries at least operator alert email. Neither holds message bodies. |

Four more facts:

- Egress is closed by default. Under the default posture `serve` refuses to start until the
  operator says where the engine may send. That means at least one `[egress]` destination list
  the startup gate counts, or `[security].block_unlisted_outbound = true`.
  [CONFIGURATION.md `[egress]`](CONFIGURATION.md#egress) says which lists count. That setting is on
  unless it is written false, for every entry point and not only `serve` (vault BACKLOG #2605). A
  transport whose list is empty refuses every destination of its type.
- Full message bodies belong in the message store, not in the general log. Treat the log files and
  the off-box copy as sensitive all the same.
  [PHI.md section 7](PHI.md#7-logging--phi-redaction) covers redaction and the logging rules.
- Under the default posture `serve` requires a log collector on another host, reached over
  verified TLS. It also requires a mail relay for account-security notices.
- Two topologies change the API row. One is a bind opened beyond the engine host. The other is a
  declared reverse proxy that terminates TLS in front of the engine.
  [Enforcement model](#enforcement-model) states the rules for both.

---

## Enforcement model

Authentication is **required** for the running service. The engine `serve` command always attaches an
auth layer, and no setting turns it off (vault BACKLOG #2719). Of the **152** engine route objects, **131 demand a
specific permission** and 21 do not — 3 are deliberately unauthenticated (`GET /auth/providers`, an
unbounded capability advertisement that carries no account state and charges **no** limiter;
`POST /auth/login` and `POST /auth/negotiate`, bounded by the per-IP **and** global login sliding
window instead), 2 answer a tokenless
client through `optional_identity` (`GET /health`, `GET /ai/policy`), and 16 are authenticated
self-service routes that require no permission. One route (`GET /service/identity`) accepts **no bearer
token at all** — it authenticates by verified mTLS client certificate only. Every route is enumerated,
with its gate, in [Route → permission map](#route--permission-map-engine-api) below; nothing is left
implicit.

Both app factories are **fail-closed**. With no `AuthService` attached, `create_app(engine)`
and `create_managed_app(...)` deny every protected route. Only `allow_no_auth=True`, the escape
hatch for embedders and tests, opens the bearer-token gates, which is the open mode. Neither
factory reaches
that mode by omission, both refuse the opt-in beside an auth service or auth settings, and `serve`
never passes it. `serve` always requires sign-in, on every bind, loopback included (vault BACKLOG
#2719), and no setting turns an attached service off (vault BACKLOG #2825). It used to allow a loopback
bind with no declared terminator to run with sign-in off. That mode was removed: every request in it
ran as one shared system identity, so the audit trail named no person, and it could not repair an
account, because with no auth service the account and audit routes answer 503. A config that still
sets `[security].require_sign_in` is refused at load. Even with auth enabled, a
non-loopback bind needs an **operator certificate**, `[api].tls_cert_file` (WP-13a), whether or
not a proxy terminates TLS in front of it (WP-15). The one dev escape below covers only a bind with
no declared proxy. With no certificate and no declared proxy, `serve`
refuses: the only certificate left is the engine's self-signed placeholder (ADR 0172), which no trust
store vouches for. `serve --allow-insecure-bind`, or its config twin `[security].require_encryption_for_remote = false`, accepts it only under `[security].enforcement = warn` (ADR 0092). With a declared proxy and no certificate,
[Plaintext proxy hop](#plaintext-proxy-hop) applies. With a certificate,
[API revocation gate](#api-revocation-gate) applies. So there is no way to be accidentally served with silent,
unauthenticated full access — or to silently void the loopback assumption by changing
`[security].local_access_only` / `listen_address` (SYS-1).

**Sign-in is checked before the request body is read (vault BACKLOG #2739).** FastAPI reads and
decodes a declared request body before it runs a route's dependencies, and the `require*()` gate
is a dependency. Left alone, a gated JSON route that declares a body would answer a caller with no
session from the body parser. The answer would be **422** for JSON that does not parse, or **400**
for bytes that cannot be read. The engine's route class, `AuthenticatedBeforeBodyRoute`
(`messagefoundry/api/security.py`), stops that. On a gated route that declares a body, it runs
the gate's authentication step before FastAPI reads the body. The guards that sit ahead of the
gate run first, in the order FastAPI would run them. So a caller with no identity gets the gate's
own refusal whatever the body holds. The response does not say whether the body parsed, or whether
the route takes a body.

- `create_app` sets the class on the app's router. Each route registered on the app gets the
  check with nothing to remember, and no list of routes is kept.
- Some route shapes are not covered. The class docstring is the one list. It names at least a
  route added through `include_router`, a gate nested inside another dependency, and an unmarked
  dependency ahead of a gate. The engine adds no route through `include_router`, and every gated
  engine HTTP route keeps its gate at the top level. The third shape is present. Every route carries
  `refuse_undeclared_route`, described below, which never refuses a route that has a gate. Some
  routes carry others, such as `no_store_reply` in `messagefoundry/api/security.py`, which the
  same route class adds to every route returning a `CredentialReply` (BACKLOG #2372). An
  embedder who adds routes in one of those ways must check them.
- The gate itself does not change. After the body is read it runs in full, as before: sign-in
  again, then the password and factor checks, the permission check and its audit rows, pacing and
  step-up. So a signed-in caller that the gate then refuses still gets the parser's answer first
  for a body that does not parse.
- Nothing is handed from the early check to the gate. A session that ends while the body is
  arriving is refused by the gate. The price is one more identity lookup for a signed-in
  request to a route with a body. That lookup reads at least the session, its user and the user's
  roles. It never moves the session's idle clock, and for a session it accepts it writes nothing.
  It can revoke a session it refuses, as the gate's own lookup would. At least two cases do: a
  session past its idle or absolute limit, and one whose temporary password lapsed. That second
  case can also write an `auth.temp_password_expired` audit row. `AuthService.identity_for_token`
  is the full list. A caller this lookup refuses gets 401 before the body is read.
- A route with no gate that is declared public is not touched. `POST /auth/login` has to parse a
  body from a caller with no session. A route with no gate and no declaration, built by the
  app's route class and registered on the app, is refused before its body is read, as described
  below. A gated route that declares no body is not touched either, because FastAPI already
  runs its gate first. That includes the web console's `/ui` routes, which read their forms
  inside the handler.

`tests/test_auth_before_body.py` tests the mechanism. `tests/test_preauth_malformed_body.py` pins
what an unauthenticated caller gets on every operation that takes a body.

**A route that does not declare how it is authorized is refused (vault BACKLOG #2604).**
`create_app` adds one app-level dependency, `refuse_undeclared_route`
(`messagefoundry/api/security.py`). It applies to every FastAPI route registered on the app, web
console routes included, and runs first among each route's dependencies. On a gated route that takes a
body, the early sign-in check above still answers before it. A route passes in one of two ways:

- It has a top-level gate dependency. Every `require*()` factory, and each of the web console's
  `require_ui*()` factories, marks its gate with `mark_route_gate`. The check reads that mark,
  never a function's name.
- Its endpoint carries a declaration with a reason. `public_route` marks a route that no gate
  dependency guards by design, such as sign-in. Some web console routes of this kind still read a
  pending session inside the handler, such as `/ui/mfa`. `authorizes_in_body` marks a WebSocket
  that authorizes the caller inside its own body, and `/ws/stats` is the engine route that uses it.
  On an HTTP route with no gate, that mark does not count, so the route is refused. The mark is
  not trusted on its own (vault BACKLOG #2955): `authorize_ws` records on the handshake whether it admitted the caller,
  and the web console's `authorize_ui_ws` does so only on a browser handshake (one with an Origin),
  the latest answer standing. `WebSocketAcceptGate` reads that record before it lets an accept
  through. When the latest recorded answer is a refusal, it refuses accept on every socket, whatever its route declares. With no
  recorded answer, a socket passes only where its route declares its authorization another way: a
  gate dependency or a `public_route` mark. On a socket it refuses, it refuses a denial response
  the body sends the same way, whatever its status, so none of its status, headers or body goes
  out. The refusal is a close before accept, which the client gets as a bodyless HTTP
  403. The web console's cookie gate records nothing for a handshake that sends no Origin, which
  it leaves to the header path, so an earlier answer stands there. The accept gate writes an ERROR
  line, `refused accept on WebSocket route`, for each refusal except a refusal status sent after a
  gate's recorded refusal, at most once a minute for each route the handshake names.
  Refusals on handshakes that name no route share one count and one line. That count is in
  memory only; `GET /security/posture` does not report it.

Any other route answers **403** `this route declares no authorization`, and a WebSocket is refused
before it is accepted. Such a route is a defect in the code that registered it. The engine counts
every refusal in memory and writes an ERROR line at most once a minute for each route. Each line
names the route by its path template, never the request, and says how many refusals came since the
previous line. The name is meant to be the key `GET /security/posture` reports the route under,
include prefix included (vault BACKLOG #2956); `_logged_key` in `messagefoundry/api/security.py`
says where the two can still differ. Refusals after a burst's last line stay in that count. They reach the log only with
a later refusal of the same route, a minute or more after the last line. `GET /security/posture`
reports the count as `undeclared_route_refusals`, under `monitoring:read`, keyed by path template
(vault BACKLOG #2954). It is the count of the process that answered; under engine shards each
process has its own. `undeclared_route_refusal_counts` in `messagefoundry/api/security.py` says
what each key means, including `<unknown>`, and what the walk misses. The count is not persisted,
and a restart loses it. On a body-taking route built by the app's route class and registered on
the app, the refusal comes before the body is read. An undeclared route on an included router,
even one built with that class, can answer first with the body parser's **422** or **400**: the
class docstring says when. The check asks only that a route declared a gate. It does not check
that the gate is correct.

- A route whose gate is nested inside another dependency, or added only by `include_router`, is
  refused. That is the safe side.
- At least two kinds of route sit outside the check, because they carry no dependencies. One is a
  route inside a mounted application; `/ui/static` is the only mount. The other is a plain
  Starlette route; the interactive docs and the schema that `expose_docs` turns on are the only ones.

The route walk in `scripts/security/route_gates.py` reads the same mark. `tests/test_route_deny_default.py`
checks that every shipped route declares itself and still answers an anonymous caller as before.

**A trusted proxy must be declared, or the engine must hold your certificate (BACKLOG #2055).** The
pairing runs both ways. A non-empty `[api].trusted_proxies` without `tls_terminated_upstream` is
refused at load, unless you set `[api].tls_cert_file`. uvicorn takes the request scheme from a
trusted peer's `X-Forwarded-Proto`. On the generated placeholder, a proxy that forwarded `http`
would have made the web console issue its session cookie without `Secure` (ASVS 3.3.1 and 3.3.3).
Either key sets `exposure_protected`, which forces `Secure` whatever the proxy forwards. A proxy
that re-encrypts to the engine keeps working with your own `tls_cert_file`.

### Plaintext proxy hop

With `[api].tls_terminated_upstream = true` and no `[api].tls_cert_file`, the engine mints no certificate
([ADR 0172](adr/0172-the-engine-always-serves-tls-minting-a-self-signed-certificate-on-first-run.md)
decision 3) and serves the hop from the proxy to the engine in **plaintext**. It does nothing to
protect that hop. `serve` accepts it only on a loopback bind, which is for a proxy on the same
machine (owner ruling R1 of 2026-10-27 on BACKLOG #1179; BACKLOG #4636). Loopback is exactly `127.0.0.1`, `::1` or
`localhost`, the hosts `ApiSettings.is_loopback` reads, so another `127.0.0.0/8` address and an
empty host are not loopback.

- **On a loopback bind**, `serve` refuses to start (exit 2), in every enforcement mode, until
  `[api].plaintext_upstream_hop_acknowledged = true` records that the site has taken the hop on.
  The setting secures nothing. It is a listed loosening, and
  [SECURITY-LOOSENING.md](SECURITY-LOOSENING.md) says how a start reports it. Setting it without
  `tls_terminated_upstream` is refused at load.
- **On any other bind host**, `serve` refuses to start (exit 2), in every enforcement mode,
  acknowledged or not, and names the host.

Two ways out keep the proxy in front. Bind the engine to loopback, with `[security].listen_address` or
`serve --host`, and set the acknowledgement. Or set `[api].tls_cert_file`: the engine then serves the
hop over TLS and needs no acknowledgement, and the proxy must speak https to it and trust that
certificate, or every request through it fails. Off loopback that bind is in-process TLS, so the
[API revocation gate](#api-revocation-gate) applies to it.

The refusal reads the engine's bind host only. It cannot see a forwarder on the same machine (a port
proxy, `socat`, an SSH tunnel) that relays a remote proxy's plaintext to the loopback listener, so
ruling that out stays the site's job. With the proxy on that machine, `trusted_proxies` names the
address the engine sees it connect from, usually `127.0.0.1`.

`messagefoundry check` runs both refusals as a required check, `upstream-hop-ack`, against the
`messagefoundry.toml` it finds, so the commit/CI gate catches them before `serve` does, for the bind
host that file names. A bind host given only as `serve --host` is not in that file, so the
check judges the file's host. The shipped service installer always passes `--host`, so on that path
the check and `serve` can disagree on the bind host. With
no file and no `--service-config`, it reads the environment instead. That needs
`check --env` or `MEFOR_AI_ENVIRONMENT` to name the instance, and the line says which.
`check --env` names the environment as `serve --env` does, above the file and the variable.
A `--service-config` naming a missing file fails the check, as it stops `serve`.
At least these cases keep the skip. One is `--project-root` with no `--service-config`, no file
under the root or the config directory, and a `messagefoundry.toml` in a working directory that is
not the root. The line names that file. Another is no file, no `check --env` and no
`MEFOR_AI_ENVIRONMENT`. So a
terminator set through `MEFOR_API_*` variables alone, on a site that names its environment only
with `serve --env`, reaches the check only when `check` is given the same `--env`.

**What else a proxy in front owes.** `serve` checks these after the refusals above, whether the hop
is plaintext or TLS, and `--allow-insecure-bind` covers none of them.

- **A declared terminator** owes `[api].proxy_intra_service_auth` and `[api].proxy_tls_min_version`,
  with or without `[api].tls_cert_file`. If either is missing, `serve` refuses to start (exit 2) under
  `[security].enforcement = enforce` on a bind host that is not loopback, and warns otherwise.
- **A proxy in `[api].trusted_proxies` with no declared terminator** re-encrypts to your
  `[api].tls_cert_file`. It owes `[api].proxy_tls_min_version` on the same terms, and not
  `proxy_intra_service_auth`.
- **Any proxy in `[api].trusted_proxies`**, in either shape, owes `[security].web_console_public_address`
  under `enforce`, on a loopback bind too: without it, `serve` refuses to start. The ASVS 12.1.1 probe
  dials that address at start under `enforce`, and `serve` refuses at least when it cannot reach it, when it
  accepts TLS 1.0 or 1.1, or when it does not negotiate TLS 1.3.
- **The web console behind a declared terminator** needs `[security].web_console_public_address` in
  every enforcement mode: `serve` refuses to start without it. Behind a declared
  terminator the console is served only when `[security].serve_web_console = true` is set.

### The proxy-to-engine TLS floor

Where the engine serves the proxy-to-engine hop over TLS, `[api].tls_min_version` sets that hop's
floor, and its default is `1.3` (BACKLOG #8725). `[api].proxy_tls_min_version` is a different
setting: it declares the browser-facing floor of the proxy, which the engine does not terminate.
A proxy that reaches the engine through a TLS stack without TLS 1.3 fails every handshake under
the default. At least one such stack is the Windows TLS stack (SChannel) on Windows Server 2019 and
Windows 10, which IIS with ARR uses there; Windows Server 2019 is a supported platform
([SYSTEM-REQUIREMENTS.md](SYSTEM-REQUIREMENTS.md#operating-systems)). For such a proxy, either run
it where its TLS stack offers 1.3, or set `[api].tls_min_version = "1.2"`, which `serve` reports as
a [named loosening](SECURITY-LOOSENING.md#apitls_min_version--12--the-api-also-accepts-tls-12).
A TLS 1.2 floor alone does not give forward secrecy; [PHI.md section 4](PHI.md#4-data-in-transit),
*Key-exchange parameters*, says what does.

### API revocation gate

This section covers the `[api]` listener. Nothing in the engine checks whether the certificate it serves is revoked: stdlib `ssl` fetches no OCSP or CRL,
and the engine, offline by default, attempts no fetch
([ADR 0078](adr/0078-certificate-revocation-posture.md), ASVS 12.1.4). It checks a client
certificate against a CRL only when `[api].tls_client_crl_file` is set. So `serve` refuses to start
(exit 2), in every enforcement mode, when `[api].tls_cert_file` is set and the bind host is not
loopback (the same three hosts as above), unless `MEFOR_TLS_REVOCATION_ATTESTED` is `1`, `true`,
`yes` or `on` in `serve`'s own environment. Setting it is your attestation that your PKI enforces
revocation for the certificates the engine serves and accepts. The engine checks nothing behind it.

- **What clears it:** the attestation, or a loopback bind. It does not refuse a bind with no
  `[api].tls_cert_file`; the exposed-bind rule in [Enforcement model](#enforcement-model) and
  [Plaintext proxy hop](#plaintext-proxy-hop) decide that bind.
- **What does not:** a declared upstream terminator (BACKLOG #4636). The declaration says a proxy
  terminates the browser's TLS. It does not say the proxy checks the revocation of the engine's
  certificate on the hop behind it, and the engine cannot observe whether it does. Nor does
  `[api].tls_client_crl_file`, which the gate does not read.
- `messagefoundry check` has no leg for this gate, so a green check does not mean `serve` passes it.

The same variable is read by outbound hops too, with a different effect;
[DEPLOYMENT.md](DEPLOYMENT.md#revocation-guard-behavior) says what it does there.

### Provisioning the first administrator (ASVS 6.3.2)

**The engine creates no account on its own.** A new store has no users, so nobody can manage the
engine until an operator creates the first Administrator at the host. A Windows sign-in (Kerberos),
where configured, is not refused for want of one. On a new store it creates its directory account with
no role, because only an administrator can map a directory group to a role. That session reaches its
own account and nothing a role grants. An OIDC sign-in on a new store is refused, because only an
administrator can link it to an account. Create the first Administrator with:

```
messagefoundry provision-admin --username <name> --email <address>
```

Run it before the first `serve`, or after a start that was refused. Point it at the store and the
service config the service uses; a provision into any other store succeeds and leaves the service's
store empty. There is no default account: `--username` is required and has no default value. That
is the "not present" arm of ASVS 6.3.2
([ADR 0183](adr/0183-provision-the-first-administrator-offline-no-default-account-at-first-run.md)
Amendment A, BACKLOG #1136). No start writes a password file. Engines before that change wrote a
one-time password to `bootstrap-admin.txt` beside the store; if a development checkout still holds
one, delete it.

Like `--username`, `--email` is required (BACKLOG #1138, ADR 0183 Amendment D), so no Administrator
this command creates starts without a notification address. It refuses at least a missing, blank,
malformed or over-long address, before the password prompt. It checks only the address's form, not
that mail reaches it.

**What a start does with no enabled Administrator.** At the shipped posture, once the earlier start
checks pass (at least the store key, the low-disk floor and the `[alerts]` checks), the ADR 0167
notice-deliverability gate refuses the start, and the refusal names `provision-admin` and the store
it opened. Under `[security].enforcement = "warn"`, or with the notice requirement waived in writing
(`[alerts].security_notifications_required = false`), the engine starts and routes HL7, logs one
WARNING naming `provision-admin`, and on a new store nobody can manage it until that runs. On a store
that once had an Administrator, the directory group map and the federated links it left still apply.
Switching security notices
off alone does not reach this point under `enforce`: the earlier notice-channel check refuses first.
There is no start that needs no account: `serve` always requires sign-in. A start
refused because no enabled Administrator has a notification address names `messagefoundry
admin-set-notify-email` instead, which fills a missing address from the host.

**Set the service's store key in the shell you run it from.** `provision-admin` opens the store and
writes its first audit row, so it needs `MEFOR_STORE_ENCRYPTION_KEY` (or `[store].encryption_key_file`)
in its own environment. The key in the service's NSSM environment is not visible to your shell. Use
that same key; do not generate a new one. With no key the command refuses, under the same condition
that makes `serve` refuse to start (BACKLOG #1905), because an audit chain that starts keyless stays
keyless, and a store that holds a key reports such a chain as broken. A store already in that state
is also reported as
[`audit_chain_unkeyed`](SECURITY-LOOSENING.md#audit_chain_unkeyed--the-store-has-a-key-but-its-audit-chain-is-keyless).

Four properties are load-bearing rather than incidental:

- **The gate is host access**, the same one `messagefoundry admin-unlock` ships on
  ([ADR 0171](adr/0171-offline-administrator-unlock-a-host-gated-cli-recovery-path-for-a-sole-administrator-lockout.md)):
  the service config, the store path and, on an encrypted store, the key material. Nothing is
  reachable over the network.
- **The password is read from a terminal.** There is deliberately no `--password` and no
  `--password-file`: either would put a standing Administrator credential in argv or on disk, so
  unattended provisioning is refused rather than given a hatch.
- **It refuses when an enabled local Administrator with a usable password already exists** — not
  merely when the table is empty, because a directory sign-in can fill the table without producing
  an administrator. A directory or federated Administrator does not block it, and neither does a
  local one with no password or an expired temporary one (vault BACKLOG #2711, [ADR
  0183](adr/0183-provision-the-first-administrator-offline-no-default-account-at-first-run.md)
  Amendment E).
- **The password is the operator's own from creation**, read at the terminal and screened by the
  active password policy, so the account is not flagged `must_change_password` and is an ordinary
  administrator from birth.

**The first Administrator enrols an authenticator app at the terminal** ([ADR
0197](adr/0197-cap-repeated-lock-cycles-on-one-account-without-making-malicious-lockout-cheaper.md)
Amendment A, N-A). After the password, the command generates a TOTP key in memory and shows it, as a
key and an `otpauth://` URI. You add it to the app and type the code the app shows. The codes use
SHA-256, so add the account by its URI, which names the algorithm; an app that takes only the key
must be set to SHA-256. The command
checks that code before it writes anything, so a wrong code writes nothing; after five wrong codes it
stops. It then writes the account, the password, the TOTP key and recovery codes, and the role last.
It prints the recovery codes once. The account starts with a way past a sign-in lock: the combined
sign-in, password and code in one request.

- The key and the codes go to the terminal only. They are never in `--json` output, argv, a file or
  a log. Save the codes, then clear the terminal's scrollback. The key is shown before anything is
  written, so a run that fails later shows it too. The IDE's Start flow clears and closes its
  terminal after every run, once you press Enter.
- `--no-totp` skips the enrolment. It is refused while `[security].require_mfa` is on, because the
  requirement always covers an Administrator.

Re-running with the same username completes a provision an earlier run left half-written. The same
repair takes over any enabled local account with that name that holds no roles, such as one an
administrator created with none. The command says it completed an existing roleless account. A
repair takes the notification address from `--email`. The account may be somebody else's, so its
earlier holder is told. A `first_administrator_takeover` notice goes to the notification address the
account held **before** the repair (BACKLOG #2019).

- The command builds the notifier from the same `[auth]`, `[alerts]` and `[secrets]` settings
  `serve` uses. It sends nothing when the account had no address, or when no channel can be built.
  The SMTP password comes from this shell, so set it here as you set the store key. Without it the
  relay refuses the send, and the command shows a WARNING.
- With `email_use_tls` or `email_tls_verify` false, no notice is sent unless
  `[security].allow_unverified_alert_smtp_tls` is true, and then the command warns. This is
  stricter than `serve`, which refuses that hop only on a PHI instance under `enforce`. With
  `email_username` set, either shape is refused when settings load, so no login crosses that hop
  (vault BACKLOG #3533). That refusal comes before the store is opened, so the command does not
  run at all. Turn on `email_use_tls` and `email_tls_verify`, or remove `email_username` and the
  password, and run it again.
- The `auth.first_administrator_provisioned` audit row gains `holder_notice`: `dispatched`,
  `no_prior_address`, `no_channel`, or null for a fresh create. It is written after the notice, so
  `dispatched` means the notifier took it. It does not mean the mail was delivered. The row also
  gains `notify_email_moved`. The `notified` field keeps its meaning: an address was given. Every
  run of this command now gives one, so every row it writes reads true (BACKLOG #1138). It says
  nothing about the notice to the earlier holder; `holder_notice` records that.
- **Of the account's two addresses, a repair sets only the notification address** (BACKLOG #2288,
  BACKLOG #1138). The profile `email` keeps what the account held, which may be the earlier
  holder's. Correct it on the web console's user page if it is not the new Administrator's. The old
  notification address gets the new Administrator's later notices only if you give it again as
  `--email`, which is allowed. When the address changes, the takeover notice names the new one, so
  the earlier holder learns where later notices go. The comparison is case-sensitive, so the same
  mailbox typed in a different case counts as a change. From BACKLOG #2288 until ADR 0183 Amendment
  D (2026-10-10), only a repair of an account that held an address needed `--email` (ADR 0183
  Amendment C). Since BACKLOG #3391 the service behind the command also refuses a run with no
  address, so that narrower refusal is gone.

The repair first ends every session on the account and removes its TOTP key, its recovery codes
and its passkeys, then enrols the new Administrator's own, and ends the sessions again once the role
is written (ADR 0197 Amendment A). The second pass catches a sign-in made with the earlier password
while the repair ran. Before that change
it did neither. A session the earlier holder kept then became an Administrator session when the role
was written, because every request re-reads the account's roles.

The repair also empties the account's known sign-in addresses, as an administrator's reset does
(vault BACKLOG #3849). It does so once the role is written, beside the second session revoke, so a
run whose grant writes no role leaves the record alone. That run has still replaced the password,
the TOTP and the notification address. When the store answers the grant out of contract, the
command reads the row again and leaves the record only when that read finds this account without
the role. A read that fails, or finds no verified row for it, clears the record. The earlier holder's addresses then read as new at the next sign-in, so a
sign-in from one of them faces the first-seen challenge rather than passing as known.

#### Keep a local Administrator

**Create a local Administrator before you need one.** If every Administrator signs in through
Active Directory or an identity provider, and that service goes down, no Administrator can reach
the web console. Then `provision-admin` at the host is the way back in. It runs whenever no enabled
local Administrator has a usable password. A directory or federated Administrator does not block
it (vault BACKLOG #2711). `admin-unlock` clears a local lockout only. Make the account before the
outage anyway: the command needs the engine stopped and someone at the host with the store's
credentials. While the directory is up, create it from the web console instead.

The command can now add an Administrator beside directory ones that still sign in. Its
`auth.first_administrator_provisioned` audit row lists, in `administrators_at_check`, every
enabled Administrator the run found. Every run that grants the role also raises the
`administrator_granted` alert, keyed `user:<username>`, with `via` set to `provision_admin` and
`granted_by` set to `cli:<OS user>` (vault BACKLOG #3849). It is raised after the recovery codes
are shown. The command builds the `[alerts]` notifier as `serve` does, and also tries to record
the alert as an open alert the web console lists once the engine runs; that record is best
effort. The store reopen, the notifier's close and the whole alert step each have a bound, set
beside `_raise_offline_administrator_granted` in `messagefoundry/__main__.py`; when the step runs
out, the command prints its result without it. A Ctrl-C during the step ends that wait, not the
command. The process can still wait at exit for a call already in a worker thread, such as a
send, the notifier build or a store driver's, until that call ends. The alert counts as paged
only when at least one transport confirms delivery in time: the relay accepts it for every
recipient, or the webhook answers 2xx. Otherwise it goes to the command's log output instead. At
least these land there: no `[alerts]` transport configured, one this shell cannot build, a send
the relay or webhook refuses, a rule that routes the alert to no transport, and a step that has
not answered in time. When both transports are configured and the notifier cannot be built, the
command tries the webhook alone, then the email alone.
The command then says so: as a WARNING naming the other
enabled Administrators when there are any, as a plain note on a first install, and under `--json`
as `administrator_granted_alerted` set to false.
**CORRECTED 2026-10-29:** this read "No alert goes to them, so read that row."

A local Administrator that is locked out, or must change its password, still blocks the command,
as long as its password would still be accepted at sign-in. A lockout does not take the password
away, and `admin-unlock` at the host clears it. At least these do not block it: a must-change
password past its deadline, an account with no password, a disabled account, a directory account,
and an account whose record fails its integrity seal.

- Keep at least one enabled local Administrator with a password, held by someone who can reach the
  host during an outage.
- At start, the engine checks for this. When every enabled Administrator needs an outside service,
  it logs a WARNING naming them and writes one `auth.no_local_administrator` audit row. It never
  refuses the start. The warning and `provision-admin` read the same check. Whenever the warning
  names accounts, those accounts do not block the command, under the same settings. The command
  can still refuse for its own reasons, such as the password policy.
- The `auth.federated_subject_bound`, `auth.federated_subject_rebound` and
  `auth.federated_subject_unbound` audit rows carry `totp_enrolled` and `webauthn_enrolled`. They
  say whether the account held each engine factor when the binding changed. A bind first removes
  any old binding, then writes the new one. The fields are read when the old binding is removed,
  so a bind or rebind row can miss a factor change made between the two steps. The
  `bind_federated_subject` docstring says when that can happen.
- Turning sign-in off is not a way back in. `serve` has no setting that turns it off, and a
  config that still carries the removed switch is refused at load (vault BACKLOG #2719). The
  old loopback mode could not repair an account anyway: with no auth service, creating
  an account, unbinding one and reading the audit log all answered 503.

#### A directory role change can remove the last Administrator, and it alerts

The engine refuses a console change that would leave no enabled Administrator. Disabling,
deleting or changing the roles of the last one answers 400. A change the directory drives is not
refused. When a directory sign-in's role sync, or the session reconciler, takes Administrator from
its last enabled holder, the change applies at once (owner ruling 2026-10-13, vault BACKLOG #3229).
So an Administrator taken out of the mapped group, or a compromised one, loses the role straight
away.

The engine then tells the operators in two ways:

- the `no_enabled_administrator` alert, keyed `user:<username>`, with `via` set to `ad-sync` or
  `ad-reconcile`;
- an `auth.no_enabled_administrator` audit row, with the demoted account as its actor.

Only a role change raises them. When the directory disables or deletes the account instead, the
reconciler ends its sessions but leaves its stored role, so the account still counts as an enabled
Administrator. No `no_enabled_administrator` alert fires. Since vault BACKLOG #2711, that account
does not block `provision-admin`; only an enabled local Administrator with a usable password does.
On PostgreSQL and SQL Server, a console removal that races a directory role change can leave no enabled
Administrator with no `no_enabled_administrator` alert and no `auth.no_enabled_administrator` audit
row. The directory's role write does not take the console guard's lock. At least one more path
raises no `no_enabled_administrator` alert: if the engine cannot read whether an enabled
Administrator remains, it logs the fault at ERROR and writes no `auth.no_enabled_administrator` audit
row. That fault does not stop the caller's role write or session revocation.

The cost is that a site whose Administrators all come from the directory can end up with none
(vault BACKLOG #2711). With no enabled local Administrator holding a usable password,
`provision-admin` runs again at the host, or the directory can grant the role back at the next
sign-in. A local Administrator, as above,
keeps a site out of this state.

### Admin password reset (WP-L3-12, ASVS 6.4.6)

An administrator (`users:manage`) recovers a locked-out or compromised **local** account with
`POST /users/{user_id}/reset-password`. The engine generates a **CSPRNG one-time password through the
active policy**, sets it with `must_change_password`, and **revokes the user's sessions**; the temp is
returned **once** in the response for the admin to convey out-of-band, and the affected user is also
emailed a reset notice (the same security-event channel as [Security-event notifications](#security-event-notifications-wp-l3-05-asvs-635--637)).
The administrator therefore never sets a *lasting* password the user keeps (ASVS 6.4.6) — the one-time
credential must be rotated on first login (where `[security].require_mfa` covers the account,
after the holder has TOTP; see below). AD users are refused (they authenticate against the
directory); resetting your own account is refused (use self-service change-password). The action is
audited (`auth.password_reset`).

**Account creation issues a generated credential the same way** (ADR 0197 Amendment A). `POST /users`
takes no password; a request that sends one is refused (422). The engine generates the new account's
credential, returns it once as `temp_password`, and flags it `must_change_password`. The web console's
create form has no password field and shows the credential once.

**If no credential can be generated, nothing changes.** A site context-word list
(`[auth].password_extra_context_words`) broad enough that no generated credential clears the policy
makes account creation and both resets answer 503. The web console answers 503 too. Each generates
the credential before it touches the account, so the account, its factors and its sessions are
untouched. On the two resets, the single-use step-up grant the route spent is given back.

Each refusal writes one `auth.credential_issue_refused` audit row (BACKLOG #2359). The acting
administrator is the actor. The detail's `op` names the operation: `create`, `password_reset` or
`mfa_reset`. The detail also names the target `username`, plus `user_id` on a reset and the
requested `roles` on a create. It is a separate action on purpose. A refusal issued nothing, so it
must never read as a `user.created` or `auth.password_reset` row.

The engine tries the generator once at start and logs an ERROR if it fails, and
`messagefoundry verify` reports the same as `auth.credential_generation`. Neither refuses to start.

**The factor reset issues one too.** `POST /users/{user_id}/reset-mfa` on a local account writes a
generated credential **first**, then clears the TOTP key, the recovery codes and every passkey and
revokes the sessions, then writes the same credential again. It returns the credential once, and
the holder gets a password-reset notice with its deadline. The first write means a crash between the
writes leaves a generated credential with factors, never a chosen password without them. The second
means a holder's password change that lands between the writes cannot leave a chosen password with no
factor either. A directory account
has no engine password and gets none.

**While a generated credential stands, wrong passwords arm no sign-in lock.** Each is still counted
and audited. The credential has 192 bits, so a lock on it bounds no guessing; it would only let
anyone who knows the username shut the holder out before they sign in once. The second-step lock
arms as before.

**A generated credential stops working at its deadline, and so does the session it opened** (BACKLOG
#2298, ASVS 6.4.1). The deadline is `[auth].initial_password_expiry_hours` (72 by default) after the
credential was set. Past it, a sign-in with the right password is refused like a wrong one and
audited `auth.temp_password_expired`. A session that sign-in opened before the deadline is ended
the first time it is presented after it, on every route: `identity_for_token` revokes it and audits
`auth.temp_password_expired` with `"at": "session"`. That row carries no client address, and no
password was presented for it. The refusal is the generic one for a session that ended: 401 on the JSON API,
and on the console a redirect to the sign-in page saying the session ended. It deliberately does
not name the reason. So a session opened a second before the deadline cannot go on to finish its
second factor or rotate. `POST /auth/mfa-verify`, the passkey leg and every re-key ask the same
question inside the request, with their own `at` values. So does a sign-out that ends such a
session, with `"at": "logout"`, and a sign-in that supersedes one, with `"at": "superseded"`, each
with its own request's client address (BACKLOG #3749; see the supersession and sign-out paragraphs
under ASVS 7.2.4). The remedy is an administrator reset.

**Where `[security].require_mfa` covers a local account, the holder enrols an authenticator app
before choosing a password.** Changing the password ends every session, so rotating first would pass through a chosen
password with no factor and no session, which anyone who knows the username can lock. So
`POST /me/password` refuses with the fixed detail `enrol an authenticator app first` (403), and
the console's password page redirects to the enrolment page, until TOTP is on, whether or not the account is flagged
`must_change_password`. The session may reach `POST /me/reauth` and the TOTP enrolment meanwhile. In
this release only TOTP opens that gate; a passkey is not yet a way past the lock, so a passkey cannot
be the first factor, and TOTP cannot be removed while the requirement covers the account. The
password write carries the TOTP check itself, so a factor reset racing it makes it refuse. With the
requirement off the order is as before: rotate, then enrol if you choose.

The reset can refuse, with a 503 whose detail names `password_extra_context_words`. It does so when
no generated password clears the policy after repeated tries. That means the site's context words
refuse nearly every random string, and so nearly every passphrase too. The account keeps its
password. To fix it:

1. Remove the site's short or common terms, or replace them with longer ones.
2. Make the change where the list is set. `MEFOR_AUTH_PASSWORD_EXTRA_CONTEXT_WORDS` overrides the
   TOML key when both are set.
3. Restart **every** engine process: each engine shard and each cluster node. Each builds its
   password policy once, at start, and a `/config/reload` does not re-read `[auth]`. A process left
   running keeps refusing.
4. Retry the create or the reset.

The ERROR log line and the 503 detail give the same advice, from one string in the code.
`tests/test_generated_credential_failure.py` pins it.

**Anti-automation (ASVS 2.4.2).** A per-actor human-timing *pacing floor* on sensitive authenticated
writes is **built** (BACKLOG #193). **Two** JSON-API gate families charge it, drawing **one bucket per
actor** (`allow_admin_write`, keyed on the acting user). On the JSON API its only caller is
`_enforce_admin_write_pacing` in `api/security.py`; the console charges it from `require_ui`, as the
paragraph after this list describes:

- **`require_step_up`** — the sensitive surface that also needs a fresh credential re-proof: purge,
  dead-letter and message replay/resend/edit-resend, `POST /config/reload`, **every** `users:manage`
  write — the `PATCH /users/{user_id}` exemption is gone, because BACKLOG #1148 made the action-bound
  `require_step_up_action` charge the same floor — the `/roles/custom` writes, the
  `/uploads` writes, `POST /search/presets`, and since vault BACKLOG #2581
  `POST /dr/activate|release`.
- **`require_paced`** — state-changing routes that warrant pacing but **not** a step-up re-proof:
  connection start/stop/restart/flag/test/test-credential, `POST /statistics/reset`, the four
  `/alerts/{id}/*` writes, approvals approve/reject,
  `POST /status/integrity-check`, and since BACKLOG #287 `PATCH /logging/level`,
  `DELETE /search/presets/{preset_id}` and `POST /alerts/test-email`, and since vault BACKLOG
  #3052 `POST /me/notify-email`, as its console twin is.

Both charge **non-GET requests only**, so the step-up **GET**s are exempt from *that* limiter by design
— they are reads, not writes — but they are not unpaced: the **four** that select PHI in bulk
(`/messages/search`, `/messages/export`, `/search/layered`, `/uploads/{file_id}/messages`) charge the
per-actor **PHI-read** budget. `/search/layered` charges it at its own route; the other three charge
it INSIDE the shared implementation that each GET and its needle-bearing POST both call (BACKLOG
#1184), so a route pair is paced identically without either half having to remember to charge. The
budget charged is
(`allow_phi_read`, ASVS 2.4.1) at admission, so bulk egress cannot outrun the same bucket that bounds
`/messages`. Over the write floor the request is refused with `429 Too Many Requests` + a
`Retry-After` naming the actor's own wait (see *The write floor's `Retry-After` is the actor's real
wait* below); over the PHI-read budget with `429` + a `Retry-After` naming the actor's own wait
(see *The PHI-read `Retry-After` is the caller's real wait* below). On
the JSON API both are
logged at WARNING with the actor and path; the console's refusals are not, as the next paragraph
says. The floor (`[auth].admin_write_rate_limit_per_actor` over
`admin_write_rate_limit_window_seconds`) defaults to **12 writes per 15 s**, and that default is
**provisional**. It is a human-timing floor taken from published research, not from a timed session on
this console (BACKLOG #287; owner ruling of 2026-09-23). The derivation and its sources are the
comment on the setting in `config/settings.py`. In short, the keystroke-level model prices a point and
a click at about 1.3 s, and the default allows one write every 1.25 s. The margin is thin and is a
judgment: a person who clicks a button already under the pointer can be faster. The worst-case
`403 → POST /me/reauth → retry` burst costs two writes and fits inside the budget.

**A minimum gap sits beside the count (BACKLOG #2301).** A count alone admits all twelve writes back
to back. `[auth].admin_write_min_interval_seconds` refuses a write that lands less than **0.15 s**
after the same actor's last admitted write, with the same `429` as the count. That default is
**provisional** too, from the same research. The fastest console write the model allows, with the
decision made and the hand in place, is one click (0.2 s) or Tab then Enter (0.16 s). The default
sits just under the faster. The gap runs from the last write the limiter admitted. A write the
limiter refused does not count, but one it admitted counts even if a later check refused it, such as
a `403` for a stale step-up. `0` turns the gap off, and a gap as long as the window is refused at
load. The derivation is the comment on the setting.

**A double click can meet the gap.** The console has no guard against a second submit. If an
operator double-clicks a write button, the first request is served and the second gets `429`, and
the browser shows the second answer. The action still happened once. Reload the page to see it.

**This refuses scripted bulk administration.** An `apiclient` or IDE loop that makes more than twelve
admin writes in 15 s, or two within 0.15 s, gets `429`. Such a loop has to pace itself. Otherwise the site raises the budget
or turns the floor off, and both are loosenings. The budget counts every non-GET request, so a POST
that only reads, such as `POST /messages/search`, spends it too, and one GET, `GET /me/step-up`
(ADR 0215 section 2), spends it as well.

**The `/ui` write path is paced, and charges the floor itself.** The console's write routes call the
JSON handler *functions* directly, so the JSON route's pacing `Depends` never runs — `require_ui`
therefore charges `allow_admin_write` in its own right rather than inheriting it, exactly as it
already re-applies the per-actor **PHI-read** budget via `require_ui(..., phi=True)`. Provenance is
asserted before the charge, so a cross-site write is refused without spending the victim's budget.
An MFA-pending session on an account that has a factor is refused before the charge too, on
`POST /ui/account/password` and the `require_ui_reauth_only_action` routes. They run that refusal
inside `require_ui` (`pending_refusal`, BACKLOG #1973). Without that, a caller holding only
the password could be refused in a loop and still throttle the real user's writes. **At least one
route is not covered:** `POST /ui/account/webauthn/verify`, on `require_ui_reauth_only`, still
charges the floor before `finish_webauthn_registration` refuses such a session (BACKLOG #3014).
It does not charge the per-actor ceremony budget for that session: the route asks the same rule
first, skips the draw, and logs a WARNING for each such request (BACKLOG #3690 item 6). The rule
fails closed, so a session revoked after the gate is skipped and logged the same way, and the
finish does not complete it. The finish refuses on the route's reading, not a later one of its own,
so the account losing its factor between the two (a delete on another session, or an
administrator's reset) cannot let an uncharged request finish. At least
`POST /ui/mfa`, `POST /ui/reauth` and `POST /ui/reauth/webauthn` still draw that budget for a
pending session.

**The write floor's `Retry-After` is the actor's real wait (BACKLOG #2144).** The header carries
the time until that actor's next write would be admitted, in whole seconds, rounded up, and never
below 1. When the count refused the write, that is the time until the actor's oldest counted write
leaves the window, so at most `admin_write_rate_limit_window_seconds`, rounded up. When the minimum gap refused
it, that is the rest of the gap, which rounds up to 1 at the default. The JSON API and the `/ui`
console send the same value for the same refusal. It is the wait in the engine process that
refused the write, and it holds only if the account makes no other write meanwhile; the limiter is
counted in-process. The limiter has no cross-actor dimension, so the
value depends only on that account's own admitted writes, never on another account's. A second
session on the same account does read them, as it already could from which writes are refused.
That includes a password-only session on a route that charges the floor before its factor check;
the paragraph above names at least one. Before this, the JSON API sent a literal `1` and `/ui`
a literal `10`, and a client that honoured either could have retried too early.

**The PHI-read `Retry-After` is the caller's real wait; the sign-in one is the whole window, and
the ceremony one stays `30` (BACKLOG #3293).** The PHI-read `429` sends the wait of the limiter
that refused, rounded the same way as the write floor's above: up to whole seconds, never below 1,
in the engine process that refused. It is a reading, not a reservation. A caller that waits it out
can still be refused if something else spends the room first: another read on the same account, or
any account filling an all-accounts budget. It is the account's own wait, the same on the JSON API
and under `require_ui(phi=True)`. While `phi_read_rate_limit_global` is on and spent, it sends the
whole `phi_read_rate_limit_window_seconds`, rounded up, because the true wait would be set by other
accounts' reads. **`POST /ui/mfa`, `POST /ui/reauth` and `POST /ui/reauth/webauthn` keep the
constant `Retry-After: 30` (a Lander decision under the owner's Driver delegation, 2026-10-20).**
`POST /ui/account/webauthn/verify` draws the same budget and sends the same constant (BACKLOG
#3690 item 5). A
caller that holds only the password can reach `POST /ui/mfa`, and the exact per-account wait would
give it exact pacing for second-factor guesses. The constant discloses none. It is not the
budget's clear-time: against the default 60 s window a client that honours it can be refused again.
**`POST /ui/login` sends the whole `login_rate_limit_window_seconds`, rounded up, never the
bucket's own wait (owner ruling 2026-10-20).** The passkey sign-in's begin leg,
`POST /ui/login/passkey`, sends the same value, for the same reason. It is unauthenticated, and clients that share an
address (users behind NAT or an untrusted proxy, or every client with no address, counted as
`"unknown"`) share one bucket, so an exact wait would tell one of them when another's oldest
attempt was made. The window discloses no per-bucket timing, though it does tell any caller the
configured window. It does not promise that the next attempt is admitted: another caller's charge
can refill the bucket or the global window meanwhile, and [WebAuthn
passkeys](#webauthn-passkeys-wp-14b-adr-0068), *The combined passkey sign-in*, states one more
case. Before this, the PHI-read `429` sent a literal `10` and
`POST /ui/login` a literal `30`, each against a default 60 s window, so a client that honoured
either could have retried too early even with no other charge. The routes that send no `Retry-After`
are unchanged; the [Route → limiter map](#route--limiter-map) names them.

**The console's refusal differs from the JSON floor's.** `require_ui` writes no WARNING line naming
the actor, for the write floor or for the PHI-read budget it charges under `phi=True`; the JSON
gates log both. The write floor's `Retry-After` does not differ: the paragraph above covers it.

The floor reaches every non-GET `/ui` route gated by `require_ui`; **nine are not so gated** (seven
with federation off). Seven (five with federation off) charge their own auth-surface budget
instead: `POST /ui/login` (a paid passkey sign-in POST is counted as [WebAuthn
passkeys](#webauthn-passkeys-wp-14b-adr-0068), *The combined passkey sign-in*, states),
`POST /ui/login/passkey` (where passkeys are available; elsewhere it
answers 404 first) and `POST /ui/oidc/start` the sign-in window, and `POST /ui/mfa`, `POST /ui/reauth`,
`POST /ui/reauth/webauthn` and `POST /ui/reauth/oidc` the per-actor ceremony budget. The remaining two, `POST /ui/logout` and
`POST /ui/csp-report`, charge nothing (BACKLOG #287).

Pacing complements — does not replace — the RBAC gate, the step-up re-verification, the sign-in
sliding window and the per-actor credential-ceremony limiter (`auth/ratelimit.py`), the per-account
lockout, the argon2 concurrency cap, the 1 MiB body cap, the per-actor PHI-read throttle, and the
pre-auth `[security].allowed_client_networks` gate — the full set is inventoried under
[Brute-force & abuse protection](#brute-force--abuse-protection). In-process only (per API process,
so N engine shards multiply every budget by N): an off-loopback deployment must additionally front the
API with a proxy/WAF limiter. Disable with `[auth].admin_write_rate_limit_enabled = false`.

**A second 2.4.2 control is a time floor, not a rate.** A held dual-control request cannot be approved
until it is `[approvals].min_dwell_seconds` old (default 2 s). It is described, with where its default
comes from, under [Dual-control approval for high-value
actions](#dual-control-approval-for-high-value-actions-wp-l3-04-asvs-235).

**Two second steps have a time floor too, and both ship on (BACKLOG #2301).** Each refuses a second
step that follows the first faster than a person can:

| Pair | Floor | Default | Refused with |
|---|---|---|---|
| Sign-in, then a TOTP or recovery code, or a passkey, on the MFA-pending session, including an enrolment that would satisfy it: `POST /me/mfa/confirm` or a passkey registration (BACKLOG #2389) | `[auth].mfa_verify_min_elapsed_seconds`, from the session's mint | 1 s | the leg's ordinary failure, at least: `401 invalid code` on `POST /auth/mfa-verify`, `400 invalid code` on `POST /me/mfa/confirm`, the console's gate page with `400` and "That code wasn't accepted" on `POST /ui/mfa`, the re-authentication page with `Invalid code.` on `POST /ui/reauth` with a code, the console's `Invalid code.` page on its TOTP confirm, and `400 passkey verification failed` on the console's passkey assertion (`POST /ui/reauth/webauthn`) and its passkey registration, except a pending session on an account that already holds a factor, which the factor-binding refusal answers first at any elapsed time, audited `auth.mfa_denied`, ending its ceremony (BACKLOG #3014); audited `auth.mfa_failed` or `auth.webauthn_failed` with `reason=too_early`, and `phase=enroll` on an enrolment. A code past the JSON model's length bound, measured with surrounding space stripped, is refused by the console before the floor is read, so the floor never answers it, at least on `POST /ui/mfa`, `POST /ui/reauth` and the TOTP confirm `POST /ui/account/mfa/verify`: it gets the same wrong-code answer and writes no row. On the TOTP confirm that check runs in the route's handler, and the factor-binding refusal above is the route's gate, which runs before the handler: a pending session on an account that already holds a factor is still refused there first, whatever the code's length, with an `auth.mfa_denied` row and a redirect to `/ui/reauth` (BACKLOG #5398, #5399) |
| A federated start, then its callback: the step-up always, the sign-in only when `auth_time` falls inside the flow. A callback whose verified `amr` names a value in `oidc_callback_floor_exempt_amr` is exempt (BACKLOG #2388) | `[auth].oidc_callback_min_elapsed_seconds`, from the flow's start on the flow cache's clock | 1 s | `federated sign-in failed`, audited `auth.login_failed`, or the generic step-up refusal, audited `auth.reauth`; both with `reason=too_early` |

Neither response's text says anything about timing. On most legs a wrong code gets the same answer
either side of the floor, so by the answer alone a caller that does not know whether its proof is
good cannot tell the refusal from a wrong code or a failed IdP proof. The exceptions are listed
below, and response time is a separate tell, also below. A caller that does know,
such as a script holding the TOTP secret or the authenticator, learns from its first refused proof
that the floor fired. The floors hide nothing from that caller; they only make it wait. The MFA
floor charges no lockout and spends no code or passkey challenge, so the person simply submits
again. That also means a resubmission can show the floor fired, on the verify legs and on both
enrolment legs: the same code or passkey response then succeeds, where a wrong one never would.
This is kept on purpose: spending the code or challenge would make the person start the ceremony
again after a refusal that was not their error (BACKLOG #3194 declined that change). At least these
answers also differ either side of the floor, whatever the proof:

- A pending directory session whose account the directory does not confirm. `verify_mfa` and
  `finish_webauthn_assertion` run the floor before the directory lookup, so any code, or any
  assertion that verifies, gets the leg's ordinary failure inside the floor and the directory
  refusal past it (see *The passkey leg asks the same question before it marks the factor*, below).
- A passkey registration whose credential is already enrolled, on another account, is
  refused inside the floor as a failed verification, and past it as `this passkey is already
  enrolled`. `label already in use` differs the same way, but the console lets a pending session
  begin only a first passkey, so only two finishes racing on one account can reach it. Both checks run after the
  attestation is verified, so a response that fails verification learns nothing about which
  credentials exist. Registration asks for no attestation, so a verified response proves only that
  the caller answered this session's challenge, and the order protects little. Removing the tell
  would mean verifying the response and checking for a duplicate against the peeked challenge, then
  running the floor, and only then consuming the challenge, so a floor refusal still leaves the
  ceremony in flight. That is a change to `finish_webauthn_registration` that BACKLOG #3194 left
  open.

Response time can tell the floor fired where the answer does not, at least on the federated
step-up. That leg is not padded, and while `oidc_callback_floor_exempt_amr` is empty a too-early
callback is refused before its code is redeemed, so it answers faster than a refusal after the
exchange.

The floor
applies only while the session still owes its factor. A step-up code on a satisfied session is not
floored, and neither is an enrolment on a session that owes no factor. Under the default
`[auth].require_action_step_up`, a TOTP enrolment confirm costs one more step. Its route spends the
single-use password step-up in front of it before the floor runs, as it does for a wrong code. So
the person proves the password again before resubmitting. The federated step-up is refused before
its code is redeemed, unless `oidc_callback_floor_exempt_amr` is set. Then the refusal waits for
the exchange, and a failed exchange is refused with its own reason rather than `too_early`.

**Why a sign-in callback is floored only sometimes.** An IdP that still holds a live single sign-on
session answers the engine's redirect with no human step at all. A floor there would refuse that
sign-in on every retry. So the sign-in is floored only when the verified `auth_time` is at or after
the flow's start rounded down to the whole second, which means the person signed in at the IdP
inside this flow or in the second it started. An IdP clock that
runs ahead can make an older sign-on look fresh. The refusal then clears once the skew has passed,
and it never lets a flow through early. An IdP clock that runs behind can do the reverse, and then
that sign-in is not floored. A sign-on made before the flow starts is the case the list under
*What these floors do not do*, below, records as a limitation.

**Where the defaults come from.** Both are **provisional**, taken from published human-timing
research under the owner's ruling of 2026-09-23, not from a timed session on this console. The
keystroke-level model (Card, Moran and Newell, 1980, the source above) prices a new prompt the person
has not seen at M = 1.35 s and one keystroke at K = 0.08 s. A second step is at least a new prompt and
one submit, M + K = 1.43 s, even when a password manager fills the code. The defaults sit about 30%
below that, at 1 s, because M is an average and some people are faster. The comment on
`mfa_verify_min_elapsed_seconds` in `config/settings.py` carries the derivation.

**What these floors do not do.** At least these gaps remain:

- A script that waits out a floor is not refused. Each floor sets a lower bound on one pair's
  timing. It does not detect automation.
- A combined sign-in, with the password and the code in one request, has no second step, so it has
  nothing to floor. A script holding both would go straight through. The owner accepted this as a
  residual on 2026-10-06, with no nonce and no refusal of the combined form ([ADR
  0197](adr/0197-cap-repeated-lock-cycles-on-one-account-without-making-malicious-lockout-cheaper.md)
  Amendment B, BACKLOG #2404).
- The floor on an enrolment is measured from sign-in, not from the enrolment's own start. A script
  holding the password can sign in, re-prove the password and start the enrolment inside the floor,
  then wait out only what is left of it. The floor does not time the step between start and
  confirm, where a person scans the code and types it. On the TOTP leg, timing that step
  would need the enrolment's begin time stored beside its staged secret, which is schema work, so
  BACKLOG #3194 declined it and this stays a gap. A passkey ceremony is held in memory and
  carries only its deadline, on the cache's monotonic clock, so timing that leg would mean
  deriving the start from the deadline or storing it with the ceremony. That needs no schema
  change, and BACKLOG #3194 left it open.
- An IdP that re-authenticates with no human step, such as integrated Windows sign-in, answers a
  step-up faster than the floor on every try. The step-up is then refused each time. At such a site,
  list the `amr` values that method sends in `oidc_callback_floor_exempt_amr` (BACKLOG #2388),
  rather than setting `oidc_callback_min_elapsed_seconds` to `0`. A callback whose signature-verified
  `amr` names a listed value skips the floor, and every other callback keeps it. The exemption proves
  a device or a stored credential answered, not that a person acted, so it is a named loosening
  ([SECURITY-LOOSENING.md](SECURITY-LOOSENING.md)). A value `oidc_mfa_amr_values` also accepts is
  refused at load while the claim gate is on. **This paragraph is the source of record for which
  audit rows carry the exemption's fields**; other documents link here. Each exempted pass records
  the matched values as `callback_floor_exempt_amr`, at the top level of its outcome rows: at least
  the `auth.login_success` or `auth.reauth` row when it is served, and its refusal row when it is
  refused (BACKLOG #3220, #3728). That includes a directory lock refusal: that row has its own
  action, `auth.directory_login_locked`, which the audit read routes show only to `users:manage`
  ([Audit](#audit-1) names them), so the marker shows a reader without it no lock there (BACKLOG
  #3726). The other rows the attempt writes, such as a role resync or a session rotation, do not
  carry it. With the list set, a too-early step-up's code is redeemed before the refusal, because
  only the exchange yields the `amr`. The outcome rows of such a step-up carry
  `callback_floor_deferred: true`: at least each refusal and the success row (BACKLOG #3728). It
  says the floor decision waited for the exchange, not that the exemption applied: a refusal the
  exchange itself causes comes before any `amr` is known and carries only this field, and so does
  a `too_early` refusal whose `amr` named no listed value. A review of exempted step-ups reads both
  fields. The sign-in leg has no such field, because there the floor always waits for the
  exchange's `auth_time`, whether or not the list is set. The exemption lifts
  only the floor. While `oidc_require_mfa_claim` is on, the token must still carry another `amr`
  in `oidc_mfa_amr_values` or an `acr` in `oidc_required_acr_values`, so an IdP that sends only
  the exempt value is refused as `mfa_claim_missing`.
- An OIDC sign-in that rides a live single sign-on session at the IdP would not be floored. OIDC is
  off by default. *Why a sign-in callback is floored only sometimes*, above, gives the rule. So a
  client could avoid the floor by authenticating at the IdP before the flow starts, by script or by
  hand. It cannot forge the verified `auth_time`, but it chooses when that sign-on happens. One
  sign-on could then serve unfloored sign-ins for as long as `[auth].oidc_max_age_seconds` accepts
  it, and a fresh sign-on starts that again. The engine has no human step to time between such a
  start and its callback, and it cannot check the IdP's own anti-automation. This is a decided
  limitation of the floors, recorded on 2026-10-09 under BACKLOG #1115. It still counts as a gap.
  The sign-in rate limit would still apply to that path, and it does not detect automation either.
  Switching it off, or setting its window to 0 or both its counts to 0, removes it.
  [Business-logic limits](#business-logic-limits-asvs-213) gives its size and settings. The [Route
  to limiter map](#route--limiter-map) lists the routes that charge it, and says when the "you are
  leaving this site" confirm is shown before the start. That confirm is no control on this path: a
  script can post the start without loading the page, and nothing times the confirm.
  Revisit the decision if OIDC ever ships on by default.
- The MFA floor compares two wall-clock readings, as the approval dwell does. A clock step backward
  refuses a good code until the clocks agree again. A step forward lets a code through early.
- The response hides the reason, but the audit row names it. The account holder's own security
  events feed shows the `too_early` row.

**Authorization-decision audit (ASVS 16.3.2).** **Every** authorization grant on the engine's own
gates is audited (`auth.permission_granted`), the twin of the existing `auth.permission_denied` (BACKLOG
#195a). PHI-view grants are the one standing exclusion, because the PHI-access audit path already
records those accesses (no double-audit). The web console's gates write no grant row, and that includes
`authorize_ui_ws`, which every same-origin browser `/ws/stats` handshake passes through. BACKLOG #1197
tracks that gap.

So on the console, an operator action's own audit row is its only record. **At least these operator
mutations commit that row in the same transaction as the change they record (vault BACKLOG #2624):**
message replay, dead-letter replay (inline and released), a purge (inline and released), resend,
edit-and-resubmit (direct and re-route), the uploaded-log inject, and alert acknowledge, resolve,
suspend and resume (vault BACKLOG #3217). A released purge that skips writes no
`connection_purge` row, and its `approval.approved` row records the skip; see
[Dual-control approval](#dual-control-approval-for-high-value-actions-wp-l3-04-asvs-235). That holds on all three store backends. A crash between the
change and its row, or a failed append, now keeps both or neither. Before, each row was a second write
after the commit, so a crash between the two would have kept a console action with no row in the
audit chain on a first deployment. A config reload is not in this set: its graph swaps before its row
is written, as [Dual-control approval](#dual-control-approval-for-high-value-actions-wp-l3-04-asvs-235)
describes.

That is the shipped default as of BACKLOG #1277 (2026-09-02). Until then the grant audit was **scoped**
to the sensitive / state-changing / config / user-mgmt permission set (`_GRANT_AUDIT_PERMISSIONS` in
`api/security.py`) on non-GET requests only, on the ground that console polling and the `/ws/stats` feed
would flood the hash-chained audit log. **The console never traverses `require()`** — it is
server-rendered in-process and gates on its own cookie-world check — and on `/ws/stats` the header
gate `authorize_ws` fires once per *handshake*. Setting `[security].audit_all_authorization_decisions = false` restores the scoped
behaviour and is reported as a loosening; the volume it trades away is one row per authenticated request
per `require()`-gated route, on the JSON API.

An admin route that refuses the caller's own account writes `auth.self_target_refused` on both
planes (vault BACKLOG #3260). The routes are at least reset-password, reset-mfa, the
federated-identity bind and unbind, disable, delete, the admin session revoke, the role write and
the channel-scope write. The last three joined under BACKLOG #1149 (ASVS 7.5.2): each revokes the
target's sessions on the login window, so aimed at yourself it would end every session you hold
with no fresh proof. The self-service `DELETE /me/sessions` ends your other sessions only behind a
single-use `session_terminate` grant, except under `[auth].require_action_step_up = false`
([CONFIGURATION.md](CONFIGURATION.md#auth--authentication--rbac)), and *Sign out* ends the current
one. CORRECTED 2026-11-26 (vault BACKLOG #8391): this named no
exception for that setting. The refusal is per
route and by target, so it does not reach a write that ends a whole group's sessions. At least four
such writes, the AD group-map and scope-map saves and the custom-role edit and delete, are not refused
(BACKLOG #3401): refusing them would lock an Administrator whose only account is a directory one out
of the maps. Instead, a save that would end the caller's own sessions takes a single-use proof bound
to `save_ends_own_sessions`, which only a re-proof made after sign-in mints, and an MFA-pending one
never (the owner's #1149 Reading B). Under `[auth].require_action_step_up = false` the session
window stands in for that proof ([CONFIGURATION.md](CONFIGURATION.md#auth--authentication--rbac);
CORRECTED 2026-11-26, vault BACKLOG #8391: this named no exception). Any other save keeps the session window. The set it tests is
read from the stored accounts and handed to the save, whose revoke ends that set, so the caller's
integrity check is read once for both (BACKLOG #5505). The revoke also reads the accounts again,
with no integrity check, and ends the caller's own sessions too, so the edit applies
to them at once (BACKLOG #1154).
On the console, such a save lands on the sign-in page. Those four write no
`auth.self_target_refused` row, because they refuse nothing.
The row names the actor, the route as `op`, the caller's
stored id and the caller's address. The guard refuses when the path's spelling or the stored id
matches the caller (vault BACKLOG #3259); `_refuse_if_self` in `api/auth_routes.py` says why the
stored id matters on the console. A self-service revoke of one session that ends nothing, the
`404` of `DELETE /me/sessions/{session_id}` and the console's "Nothing was revoked" notice, writes
one `auth.session_revoke_missed` row (vault BACKLOG #3260, limb 2). It names the actor, the
caller's address and the first 12 characters of the id, and nothing else: an unknown id and
another account's id get the same answer and the same row. The console takes the id as plain
text, so an id that is not lower-case hex is recorded as `malformed` rather than copied. The
write is soft: if the audit log refuses it, the answer still stands and the loss is logged at
ERROR, so the row is the record of a miss only while the audit log accepts writes. How a sign-out
answers for a session owed a revoke is stated once, under BACKLOG #8289 below.

**A session revoke that follows a committed change is retried, and a miss is audited (vault BACKLOG
#3023).** At least a password change or reset, an MFA reset, a disable, a role, channel-scope or
custom-role edit, a directory map save, a directory sign-in's role or scope resync and the
`provision-admin` repair end the account's sessions after their own change has committed. A
custom-role delete revokes before it deletes, so a refusal there leaves the role in place and
writes no such row. A store refusal of that revoke, such as a pool shortage at the acquire limit,
a statement timeout or a lost connection, is run again, up to three attempts. A re-run starts
only while less than 15 seconds have passed since the first attempt began, give or take its
half-second pause, and nothing bounds how long one attempt runs. At the default `acquire_timeout`
a SQL Server pool wait uses up that budget on its own, so it is recorded at once rather than run
into the request deadline. `provision-admin` has no request deadline, so on its repair branch at
least the revoke before it sets the password and the one after a grant the store reported as made
run on a longer budget of up to 30 attempts: a re-run starts only while less than five minutes
have passed since the first attempt, give or take its pause of up to 15 seconds, and nothing bounds
how long one attempt runs. One it gives up on before it sets the password refuses the run with no
password or role written, and its miss row, where the store accepts it, carries the change
`first_administrator_repair`. One it gives up on after a grant the store reported as made has a
miss row, where the store accepts it, with the change `first_administrator_granted`; the run tries
to page its `administrator_granted` alert, and the command exits non-zero with text naming
`messagefoundry admin-revoke-sessions`, since a re-run refuses an account that holds the role. A
run refused after it wrote to the account may leave that account's sessions live;
`messagefoundry admin-revoke-sessions`, run once the store answers, with the `--service-config` or
`--db` the command used, ends the sessions it finds, of any account (vault BACKLOG #3023). The
directory reconciler's revoke counts its attempts the same way, but
its first attempt carries its `auth.ad_session_revoked` row and its second, without the row,
always runs, since the first one's error may be the row's; so there a SQL Server pool wait is
recorded after the second wait. One it gives up on ends the pass, and its miss row counts the
pass's later revocations as `accounts_not_attempted`, and its `committed` says what the
revocation committed first: its role write, a role write that may have landed, or nothing. A
refusal that reads as a defect, at least a store whose tables, columns or grants are not what the
statement needs, and SQLite's `ProgrammingError`, is not re-run and is unrecorded, so it is raised
after the attempt that met it; the reconciler's attempt without the row runs as above. A SQL syntax
error is not always one: SQLite's, and SQL Server's generic 42000, are run again and recorded like a
fault, while PostgreSQL's, in SQLSTATE class 42, is raised at once. A revoke the service gives up on is logged at ERROR
and writes one `auth.sessions_revoke_failed` row naming the account, the change, the attempts and
the error class. A custom-role edit or an AD map save whose second read of the accounts, after
its gate's set is revoked, is refused writes one such row with no account, `"reread":
"refused"` and the error class instead; the request fails and the change stands. A role edit or map save stops at that account, and its row counts the accounts it
did not reach as `accounts_not_attempted`; on a request, the request still fails, the change
stands, and the sessions the revoke would have ended may stay live. The row's write is soft, as above: on a store that refuses it too, the ERROR line is the only trace. A
cancellation, such as the request deadline, skips both the retry and the row (vault BACKLOG #3802).

**Delegated identity & admin device posture (#193 sibling; ASVS 13.2.1 / 13.3.2 / 8.4.2 — the delegation
boundary).** Three controls whose enforcement is largely the deploying organization's to provide.
MessageFoundry states the boundary and adds one opt-in precondition check (#203):

- **Managed identity over static credentials.** The store can authenticate with a managed / delegated
  identity — SQL Server `[store].auth = integrated` (gMSA / Windows Integrated) or `entra` (Microsoft
  Entra ID) — instead of a static username + password. Set `[store].require_managed_identity = true` to
  make it a **checked precondition**: `serve` **refuses to start** if the store still uses a static SQL
  login, or a Postgres store (which has no managed-identity mode). Off by default. **The refuse/warn
  split is `[security].enforcement`, not the deployment tier** — `enforce` is the shipped default on
  `dev` and `staging` as much as on `prod`, so a staging box that turns this on and leaves `auth = "sql"`
  is refused, not warned; it downgrades to a warning only under `enforcement = warn`. See
  [`docs/CONFIGURATION.md`](CONFIGURATION.md), which is the source of record for that split.
  AD (`ad_bind_password`) and SMTP
  (`email_password`) have no managed-identity mode yet — supply those secrets via the environment
  (`MEFOR_*`) or a `[secrets]` reference under a least-privilege service account. Keep them out of the config file: the engine
  still accepts a value there, but logs a WARNING at load naming the key.
- **The precondition covers the STORE hop and nothing else** (ASVS 13.2.1, BACKLOG #1182).
  `managed_identity_precondition` is a `StoreSettings` method, so the `[store]` service settings are all
  it can read — the four graph-declared database hops (`Database`, `DatabasePoll`, `DatabaseLookup`,
  `DatabaseRef`) are outside its reach by construction, and each defaults to a static SQL login. Setting
  the flag therefore says nothing about them. `messagefoundry check`'s advisory `static-credentials`
  line names them, together with every other backend hop on a static credential or none. See
  [`docs/CONNECTIONS.md`](CONNECTIONS.md) §*Static credentials on every backend hop*.
- **The opt-in static-credential refusal covers the backend hops the engine dials** (ASVS 13.2.1,
  BACKLOG #1182). `[security].require_nonstatic_credentials` ships **off** (owner decision
  2026-09-23). Turned on, `serve` refuses to start while any hop that presents an unchanging
  credential or none lacks an entry in `[security].static_credential_accepted`, which takes a reason
  per hop. `supervise` checks the service-settings hops too, before it starts any engine shard
  (BACKLOG #2356); the connection graph's hops stay with each engine shard. Each honoured opt-out is logged at start by hop name, never by secret, and is named by
  `security_loosenings()`. The refuse/warn split is `[security].enforcement`. What it counts as a
  hop, and what it leaves out, is stated in `messagefoundry/config/static_credentials.py`.
  **Several hops have no compliant credential kind in the product today.** The table in
  [`docs/CONNECTIONS.md`](CONNECTIONS.md#static-credentials-on-every-backend-hop) is the one list
  of them, and each listed hop's `compliant_kind` flag is the source of record. With the refusal on,
  each of those can run only under an opt-out. A site that turned the refusal on would, on first
  deployment, record an opt-out for every such hop it uses. That list would then be the site's own
  record of its static credentials; it would not make those hops compliant. See
  [`docs/CONFIGURATION.md`](CONFIGURATION.md) for the two settings.
- **Least-privilege secret access** is the operator's precondition: secrets live in the environment, the
  engine's service account is granted only what it needs (the least-privilege account + ACLs are the
  Windows-service install's job), and at-rest custody is the DPAPI / KeyProvider chain. The precondition
  flag above surfaces the *store* slice of this at start time; the rest is asserted, not engine-checked.
  `protect-key --grant-account` admits a name that resolves to a computer account, because a group
  managed service account may resolve as one, so **a plain computer account (`DOMAIN\HOST$`) is
  admitted too**. Which kinds of name it admits and refuses is stated once, in
  [PHI.md, "Key files"](PHI.md).
- **Admin device posture** (managed / compliant admin endpoints) stays **100 % deployment-delegated**:
  enforce it at the reverse proxy (mTLS client certificates) plus MDM in front of an off-loopback `/ui`,
  not inside the engine — the engine has no device-attestation channel and does not attempt one.

### Each backend hop's least privilege; the engine probes the store, Vault and LDAP

`messagefoundry check-privileges` probes three hops and prints two (BACKLOG #305, ASVS 13.2.2). Each
probe looks for grants beyond the documented set. None confirms the documented grants are present,
except that a Vault token missing a capability the engine calls is noted.

- **The store principal.** The engine reads its roles and permissions at every start, and the
  command runs the same read on demand.
- **Each Vault token.** The engine reads it at every start, and the command runs the same read on
  demand ([ADR 0216](adr/0216-the-gravest-vault-token-grants-refuse-start-under-enforce-with-an-audited-opt-out.md)). The probe reads the token's own policies, TTL and renewability
  (`auth/token/lookup-self`), then its capabilities (`sys/capabilities-self`) on each path the engine
  calls and on administrative paths it never calls. The token, its id and its accessor are
  never printed. It reads only the token in `MEFOR_STORE_VAULT_TOKEN` or `MEFOR_SECRETS_VAULT_TOKEN`,
  and sends it only to the Vault in `MEFOR_STORE_VAULT_ADDR` or `MEFOR_SECRETS_VAULT_ADDR`.
- **The AD bind account.** The command binds as the service account and asks the directory who it
  is (the RFC 4532 "Who am I?" operation). It then reads that account's own `tokenGroups`, which AD
  computes over every nested and primary group, and flags an administrative group. Who am I proves
  identity, not rights: delegated directory ACLs are not read, so the hop always says **rights not
  read**.

SMTP and the IdP stay **not probed**: an SMTP relay reports nothing about an account's rights, and
the engine has no read of the client registration at the IdP. They print the identity the engine
presents and the grant it needs.

The table names at least these hops. The engine dials others it does not list here, such as the AI
broker, the syslog forwarder and the alert webhook; `messagefoundry check` names at least the
backend hops that present a static credential or none (the *Delegated identity* paragraph above).

| Hop | Identity the engine presents | Least privilege it needs | Checked by the engine |
|---|---|---|---|
| Store, SQL Server | the `[store]` login: the service account under `auth = "integrated"`, else `[store].username` | `db_datareader` + `db_datawriter`, plus `db_ddladmin` only under `schema_management = "auto"`; under `key_provider = "host"`, the login that runs `provision-admin` needs more, at least what [DEPLOY-SERVER-DB.md §1.1](DEPLOY-SERVER-DB.md#11-integrated-gmsa-authentication--sql-server-worked-example-99) names; `UPDATE` and `DELETE` denied on `audit_log`; no server role | **Yes**, at every start and by `check-privileges`; an over-grant refuses start under `enforce` |
| Store, PostgreSQL | `[store].username` | a `LOGIN` role with no attributes: `CONNECT`, `USAGE` on the store schema and row grants, only `INSERT` and `SELECT` on `audit_log`; it owns that schema only under `auto` | **Yes**, at every start and by `check-privileges`; an over-grant refuses start under `enforce` |
| Store, SQLite | the service account | only that account may read and write the `.db` file and its `-wal`/`-shm` sidecars | No: reported **not applicable**; the filesystem ACL governs it |
| Vault, store key provider | the token in `MEFOR_STORE_VAULT_TOKEN` | `read` on `transit/keys/<KEK>` and `update` on `transit/decrypt/<KEK>`; plus `read` on `auth/token/lookup-self` and `update` on `sys/capabilities-self` for the privilege probe `serve` and `check-privileges` run | **Yes**, at every start and by `check-privileges` (hop `vault.store`); a refusing-class grant (listed below) refuses start under `enforce`, a warning-class one warns |
| Vault, Transit cipher | the token in `MEFOR_STORE_VAULT_TOKEN` | `read` on the data and audit keys under `transit/keys/`; `update` on `transit/encrypt/` and `transit/decrypt/` for the data key and `transit/hmac/` and `transit/verify/` for the audit key (the verify grant is for the row seals of ADR 0217); plus `read` on `auth/token/lookup-self` and `update` on `sys/capabilities-self` for the privilege probe `serve` and `check-privileges` run | **Yes**, at every start and by `check-privileges` (hop `vault.store`); a refusing-class grant (listed below) refuses start under `enforce`, a warning-class one warns |
| Vault, connector secrets | the token in `MEFOR_SECRETS_VAULT_TOKEN` | `read` on the KV v2 data path of each `*_secret` reference, and nothing else; plus `read` on `auth/token/lookup-self` and `update` on `sys/capabilities-self` for the privilege probe `serve` and `check-privileges` run | **Yes**, at every start and by `check-privileges` (hop `vault.secrets`); a refusing-class grant (listed below) refuses start under `enforce`, a warning-class one warns |
| LDAP (AD) | `[auth].ad_bind_dn` | read and search on the user and group search bases; no write and no administrative group | **Partly**, by `check-privileges`: identity and administrative groups; delegated ACLs not read; never gates a start |
| SMTP (alerts) | `[alerts].email_username`, or no AUTH account | send as `[alerts].email_from` only | No: printed, not probed |
| IdP (OIDC) | `[auth].oidc_client_id` at `[auth].oidc_issuer` | a confidential client allowed the configured `oidc_scopes` only; no directory or admin API permission | No: printed, not probed |
| Outbound connections | each connection's own credential (`Database`, `Rest`, `FHIR`, `Ftp`, `Email` and the rest) | what that feed's partner grants for that feed alone; for a `DatabaseLookup` or `DatabaseRef` login, `SELECT` on what it reads and nothing else | **Partly**, for a `DatabaseLookup` or `DatabaseRef` login only: a role probe when its pool first opens reads its fixed server and database roles and warns on a database-wide write role; it never refuses, and it reads role membership only, not a permission granted at any scope (BACKLOG #2617, [`CONNECTIONS.md`](CONNECTIONS.md) §*The engine probes a lookup or reference login for write roles*). Every other outbound login: no. `check-privileges` does not read the connection graph, and `messagefoundry check` lists their static credentials. The read-only statement test that `db_lookup` and `DatabaseRef` statements pass reads the statement's text, not the login's privilege, so it is not this check ([`CONNECTIONS.md`](CONNECTIONS.md) §*Give `db_lookup` a read-only login*) |

The Vault rows name at least the calls the code makes today. A policy that grants them and nothing
more is the least grant for that consumer. The Transit cipher skips the separate audit-key read when
one key does both jobs. The two paths the probe reads are in Vault's `default` policy. A token
made with `-no-default-policy` needs them granted, or its hop reads as not observed, at every
`serve` start as well as in `check-privileges`. Neither path lets a token change anything.

A Vault token is **over-granted** when any of these holds:

- it carries the `root` policy;
- a path the engine calls grants more than that call needs;
- an administrative path it is asked about grants anything but `deny`;
- the store and the connector-secret hops hold the same token. Then each hop is judged against the
  union of both grants, so each holds the other's paths beyond its own least grant.

The administrative paths it is asked about are at least these:

- two policy writes under a placeholder name, `sys/policies/acl/` and the older `sys/policy/`;
- the same two writes for each policy the token carries, which catches a policy that may rewrite
  itself;
- two identity-group paths that can attach a policy, `identity/group` and `identity/group/name/`,
  and three identity-entity paths that can too, `identity/entity`, `identity/entity/name/` and
  `identity/entity-alias`;
- a secrets mount (`sys/mounts/`), an auth method (`sys/auth/`), `auth/token/create`, a token role
  (`auth/token/roles/`) and a plugin registration (`sys/plugins/catalog/`);
- an audit device (`sys/audit/`), `sys/seal`, raw storage (`sys/raw/`), and the root-token
  generation and rekey endpoints (`sys/generate-root/attempt`, `sys/rekey/init`). Vault serves
  those two without a token (`disable_unauthed_rekey_endpoints` closes only the rekey one to
  unauthenticated callers), so a token clean there does not mean nobody can start one;
- for each Transit key the engine uses, its `config` (which can make the key exportable), `rotate`,
  `trim`, `import`, `import_version`, `export` (every version, and one version), BYOK export,
  `backup`, and `restore` with and without the key's name;
- when the connector-secret token talks to the same Vault address as the store (read as written,
  so two spellings of one server read as two), every path the store hop calls, and its keys' paths
  above. The store key's own path is judged by the Transit-key rule in the next paragraph. On any
  other path the store hop calls, which uses the key (such as `update` on
  `transit/decrypt/<KEK>`), every grant but `read` and `list` is in the refusing class, and those
  two warn. A token shared by both hops is judged as the shared-token rule above says instead.
  When either hop's reading names no token, whether the two share one is unknown. At least these
  leave it unnamed: an unset token, a client that could not be built, and a probe that raised or
  could not start its thread; most other probe failures keep it. Then a refusing-class grant on a
  path the store hop calls, other than the key's own, only warns, and the hop says why and is
  marked partial: shared, it would only warn. Under `enforce` the start is still refused when the
  store hop's own failure is not one the excused list below names (a network failure, a timeout
  or a 403).

On a Transit key's own path a `create`, `update`, `patch`, `delete`, `sudo` or `root` grant creates,
rewrites or deletes the key, and is in the refusing class. Any other grant there that the engine
does not need, such as `list`, only warns.

Grants on other paths the engine does not call are not read, so a clean token still needs its policy
read by hand.

The AD bind account is **over-granted** when it is in an administrative group the check knows.
These are at least:

- **By fixed SID**, read from `tokenGroups`: Domain Admins, Domain Controllers, Read-only Domain
  Controllers, Cloneable Domain Controllers, Schema Admins, Enterprise Admins, Enterprise Read-only
  Domain Controllers, Group Policy Creator Owners, Key Admins and Enterprise Key Admins in its
  domain; Administrators, Account Operators, Server Operators, Print Operators and Backup Operators
  in BUILTIN; and Enterprise Domain Controllers. A SID does not change with the language, so a
  localised group name does not hide one.
- **By name only**: DnsAdmins. It has no fixed SID; the DNS role gives it an ordinary one when it is
  installed. So it is found only in the direct `memberOf`, and a nested DnsAdmins membership is not
  seen. When `tokenGroups` was read, a direct `memberOf` name counts only for DnsAdmins: an
  ordinary group that is merely named Administrators is not the BUILTIN one.

A clean LDAP hop means none of these groups, not no powerful group: a group outside the list, such
as one an Exchange install creates with rights on the domain, is not flagged.

The `primaryGroupID` counts on every read, because a RID cannot be faked by a group name. When
`tokenGroups` cannot be read, the probe falls back to the direct `memberOf` for every group, which
misses a nested group, and reports the hop as not observed unless it finds one. A policy name that
is not plain printable ASCII is reported too, because it cannot be told apart from `root` by
reading it. A bind that succeeds but whose Who am I names no identity is also not observed, never
clean. When the base read of `[auth].ad_bind_dn` returns no entry, the hop names the directory's
result code: `invalidDNSyntax` means the bind identity is a UPN or `DOMAIN\user` rather than a
distinguished name, and the group read needs a DN.

These probes add read-only calls the engine does not otherwise make: the token self-lookup, the
capabilities read, Who am I and one read of the bind account's own entry. Each goes through the
client the engine builds for that hop, with its TLS, trust anchor and cleartext refusal. A Vault
probe is also held to that hop's revocation rule, with the hop's own
`vault_revocation_attested` pair and this command's posture (vault BACKLOG #2983). So it reaches
an off-box `https://` Vault only where `serve` would, and otherwise reports the hop as not
observed, with the refusal. Run the
command with the service's environment, so the Vault tokens and the AD bind password are the
engine's own:

- **A Vault hop whose `MEFOR_*_VAULT_TOKEN` or `MEFOR_*_VAULT_ADDR` is unset is not observed.**
  The engine refuses that hop too, with the same text, and neither ever reads `VAULT_TOKEN`,
  `~/.vault-token` or `VAULT_ADDR` in its place (BACKLOG #2851). In an operator's shell those
  are the operator's own token and Vault: judging that token as the engine's would report on the
  wrong token, and sending the engine's token to that address would hand it to a different Vault.
  A Vault-held AD bind password is read under the same rule.
- **Each run binds to AD as the service account.** A wrong or stale bind password is a failed bind,
  and each one counts toward the domain's account lockout threshold. Repeated runs with the wrong
  password can lock the account the running engine uses. Check the password before you run the
  command again.

`check-privileges` exits 0 when every probe that ran was clean, 3 on an over-grant, 4 when a probe
could not read its principal, and 1 when the settings do not load. Clean means no grant beyond the
documented set. A hop marked not probed never changes the exit code. Its last line, `serve:`, says
what `serve` would do with the store and Vault observations. **The store finding and a Vault grant
in the refusing class gate a start** (the two paragraphs below); a Vault finding that only warns and
an LDAP over-grant are named after the verdict, and the `serve:` line says they do not refuse a
start. The runbook step that runs it for the gMSA is [`DEPLOY-SERVER-DB.md`](DEPLOY-SERVER-DB.md)
§1.1 step 6.

**What `serve` does with the store finding ([ADR 0199](adr/0199-an-over-granted-store-login-refuses-start-under-enforce-with-an-audited-opt-out.md), owner ruling 2026-09-27).** Under
the shipped `[security].enforcement = enforce`, an over-granted store login **refuses to start**. The
audited opt-out is `[security].allow_over_granted_store_principal = true`: it logs an `AUDIT:` line,
marks the `store_privilege_preflight` audit row `over_grant_accepted`, and is named on
`GET /security/posture`. A probe that could not read the login only warns.
`[store].require_least_privilege = true` refuses on that too, and outranks the opt-out. Under
`enforcement = warn` every arm only warns. The key is the dial alone: since ADR 0186 every instance
is a PHI instance. SQLite has no login, so nothing here applies to it.

**What `serve` does with a Vault finding ([ADR 0216](adr/0216-the-gravest-vault-token-grants-refuse-start-under-enforce-with-an-audited-opt-out.md), owner ruling 2026-10-04).** At every
start, after the store preflight and before any listener binds, `serve` probes each Vault token it
uses with the probe `check-privileges` runs. It builds its client with the provider's own
constructor and reads the token from the same variable or secrets-directory file the provider reads,
at that moment. The over-grants above fall in two classes:

- **The refusing class:** the `root` policy, any grant on an administrative path the probe asks
  about (the list above, which includes a write of the token's own policies and each Transit key's
  control, export, backup and restore paths; on a path the store hop calls, only the grants that
  list names), a grant that creates, rewrites or deletes a Transit key, and any grant but `read` or
  `list` on a path that uses the store hop's key. That last grant only warns when either hop's
  reading names no token, as the list above says. Under the shipped
  `enforcement = enforce` such a token **refuses to start**.
  The audited opt-out is `[security].allow_over_granted_vault_token = true`: it logs an `AUDIT:`
  line, marks the `vault_privilege_preflight` audit row `over_grant_accepted`, and is named on
  `GET /security/posture`.
- **The warning class:** everything else the probe calls over-granted, at least one token serving
  both hops, an extra capability on a path the engine calls, and a policy name the probe cannot tell
  apart from `root` by reading it. These log a warning, write the audit row and raise the alert
  below; they never refuse.

A probe that could not read the token because of a network failure, a timeout or a 403 also only
warns. Any other failure leaves the token unjudged for a reason the ruling does not excuse: at
least a code defect such as a `TypeError` after an hvac change, an engine refusal such as an unset
token variable, another Vault error status, and an answer that names no capabilities for a path.
Under `enforce` such a failure **refuses to start**, the audit row names it under `unexcused`, and
the opt-out does not lift it.

The probes run side by side, and `serve` waits for each one to finish; the preflight never turns a
probe into a timeout by itself. A limit on the whole wait was considered and declined (ADR 0216,
Amendment B). Only the Vault client's own per-request timeouts end a request, as they do for the
store open, and they do not end everything: at least a reply that trickles in, or a hung read of
the token file holds the start, before any listener binds, for as long as it lasts. A name lookup
the resolver gives up on is a network failure, which only warns. If a start is cancelled while a probe runs, the start does not wait for it, but
the probe's thread runs on and may go on calling Vault with the token until the probe ends. A
token whose `auth/token/lookup-self` is denied (a 403, so only a warning) cannot name its own
policies, so whether it can rewrite them is not asked; its hop says so. What the preflight read of
each token is on `GET /security/posture`, under `vault_privilege`; a channel-scoped reader is shown each hop's state and counts, not its text. There, as in the audit
row, the refusing reasons and the detail are cut to a length cap, and `refusing_count` keeps the
true count, but nothing marks a reason or detail that was cut. A probe that cannot start its
thread reads as not observed: it warns under `warn` and, being no network failure, timeout or 403,
refuses under `enforce`.

Under `enforcement = warn` nothing refuses. The probe's limits stay: it asks about exact paths only,
so a wildcard grant such as `secret/data/*` would read clean, and a token made with `-no-default-policy` reads
as not observed at every start unless its policy grants the two paths the probe reads. Neither
limit was measured against a live Vault.

**Every Vault finding also raises an alert, and a clean read can resolve it** (vault BACKLOG #2903
slice B). A hop that is over-granted, in either class, or that could not be read raises
`vault_privilege_warning` under the subject `vault:store` or `vault:secrets`, before any refusal,
so a refused start still pages, and an accepted opt-out quiets nothing. The payload is the finding,
the count of refusing-class grants and the hop's judgment, which names policy names, paths and
capabilities, never a token, an accessor or a digest of either. A later start that reads that
hop's token clean raises `vault_privilege_clean`, which pages nobody and can resolve the open
instance, as `store_privilege_clean` does for the store. The subject names the hop and nothing
about the token, because a fix is usually a new token: so engine processes that share one store
share each hop's alert, and a clean start by one can resolve a warning another raised on a
different token.

**A warning still open after a clean start.** A clean start can leave another process's warning
open ([ADR 0044, the vault BACKLOG #4916 amendment](adr/0044-operator-alert-state.md#amendment-2026-11-09----an-auto-resolve-is-fenced-to-the-raises-it-speaks-for-backlog-4916)).
Treat an open warning as live until you have found and fixed its cause. The cause may be, at
least, the token, reachability, the probe paths, or the engine's own Vault client setup (a missing
extra, address or token variable, or a refused TLS or cleartext address). Neither the log line nor
the audit row names the process that raised or cleared it, and under the engine-shard supervisor
every engine shard shares one log, so check each process's configuration and restart it after
the fix: only a serve start's preflight raises this warning or resolves it automatically
(`messagefoundry check-privileges` runs the same probe on demand but changes no alert). A start whose process has no `[alerts]`
transport, such as a webhook or email, gets the logging sink, which resolves nothing. It also
raises nothing durable, so that process's warning never appears in the alert list; an empty
list does not prove every process is clean. A resolve can also fail to land, at least: it logs an
ERROR such as `alert-instance resolve gave up` or `alert-instance resolve was cancelled before it
landed`, or it can be dropped with no line at all. A resolve the fence kept open logs, at least,
an INFO line containing `closed nothing: a live instance remains`, or a WARNING containing
`closed nothing and the re-read failed` when the re-read fails. If the cause is fixed and the
warning is still open, resolve it by hand from the alert list. Resolving it by hand needs, at
least, an identity with no channel scope (by default an administrator) and `monitoring:diagnose`;
a channel-scoped identity never sees this subject.

The log line and the audit row of every start stay the record.

### Data-layer hops refuse cleartext on their defaults (ASVS 12.3.1 census)

CORRECTED 2026-10-01: this heading read *"... on their defaults, except the Vault hops"*. Engine
PR 1880 (vault BACKLOG #2317) gave the three Vault hops a scheme gate, so the exception is gone. The
three Vault rows below say what changed.

This census was read at engine commit `bca583f2a7` on 2026-09-30, under vault BACKLOG #2354. Three
rows then changed in the same work, and each says so: the CLI row, the `DatabaseRef` row and, later,
the AD row. CORRECTED: this read "Two rows" before the AD clamp landed. At
`bca583f2a7` both opened their hop with no posture, so `MEFOR_ALLOW_INSECURE_TLS` was unclamped
there, and `messagefoundry check` never built a `DatabaseRef` DSN. The table names at least the sites that open a database,
directory, secrets-store or log-collector connection.
A hop missing from it is not thereby gated. A 2026-08-22 re-scoping counted 14 such sites in 11
modules but never recorded the list, so this table does not try to match that count.

"Under `enforce`" is the shipped `[security].enforcement`. "Shipped default" asks whether the hop
crosses in the clear with every setting at its default once the feature is turned on. A cleartext
crossing that needs an operator relaxation is a recorded delta, not the default (owner ruling R5 of
2026-09-24).

| Hop | Module and symbol | Transport | Gate | Under `enforce` | Cleartext on the shipped default |
|---|---|---|---|---|---|
| Store, SQL Server | `store/sqlserver.py` `connection_string`, which every pool, probe and sync connect calls | ODBC Driver 18, `Encrypt=yes`, verification on; `Encrypt=strict` with the `[store].ssl_root_cert` pin | weakened-TLS refusal, which reads no escape and no posture | refuses `encrypt=false` or `trust_server_certificate=true` at every posture; `MEFOR_ALLOW_INSECURE_TLS` is not read (owner ruling 2026-11-14, vault BACKLOG #3533 item 2). CORRECTED 2026-11-14: this row read that the refusal ran through `weakened_tls_escape_permitted` and that the escape was inert because `serve` passes the posture; at `warn` that escape let the hop cross until this ruling | No |
| Store, PostgreSQL | `store/postgres.py` `_build_ssl`, `_per_connection_ssl_connect` | asyncpg with an engine-built verifying `SSLContext` | the same weakened-TLS refusal, plus `RevocationHopGuard` | refuses as above; also refuses an off-loopback hop with no revocation check unless `[store].ssl_crl_file` loads | No |
| Store, opened by a CLI command | `__main__.py` `_admin_unlock`, `_admin_set_notify_email`, `_admin_reset_totp`, `_store_transit_bound`, `_audit_verify`, `_audit_anchor`, `_rotate_key`, `_backup`, which pass the instance's posture at `enforce` and none at `warn` (BACKLOG #2532), and `_admin_revoke_sessions` (BACKLOG #2614), which came later and does the same, so the cells to its right count it with the BACKLOG #2532 commands; at least `support/bundle.py`, `verify/checks.py` and `verify/smoke.py`, which pass none | the two store drivers above | the same refusals as `serve` at `enforce`. The weakened-TLS check reads no posture and refuses at every posture (vault BACKLOG #3533 item 2). With no posture the PostgreSQL revocation guard does not run; at `warn` the BACKLOG #2532 commands run that guard themselves, at least once per open (`admin-reset-totp` opens twice, and a third time to record a notice whose send failed (BACKLOG #5634), and logs it once per open), and before the open, so the WARNING is logged even when that open then refuses for its key, cipher or driver | at `enforce` the BACKLOG #2532 commands refuse as the two store rows above. At `warn` they refuse a weakened store whatever is set, as `serve` now does too (CORRECTED 2026-11-14: this read *"where `serve` would cross"*, true until vault BACKLOG #3533 item 2), and log `serve`'s WARNING for an unrevoked off-loopback PostgreSQL hop. A command that passes none refuses a weakened store whatever the dial says, and on a first deployment would cross an off-loopback PostgreSQL hop with no revocation check. CORRECTED: at `bca583f2a7` this row read *"the escape is **not** clamped"*; that was true then. The shared predicate later refused the escape when no posture was known, and since vault BACKLOG #3533 item 2 (2026-11-14) the store no longer reads the escape at all. CORRECTED: until BACKLOG #2532 this row read that every command here passed no posture | No |
| Cluster coordination | `pipeline/cluster.py` `DbCoordinator`, `pipeline/cluster_sqlserver.py` `SqlServerCoordinator` | the store's own pool; opens no connection of its own | inherits the store rows above | as the store | No |
| `DATABASE` connector, SQL Server preset | `transports/database.py` `_build_dsn`, from `DatabaseDestination` and `DatabaseSource` | ODBC | weakened-TLS refusal through `_weakened_tls_permitted`, and `_assert_send_hop` at the byte crossing | refuses; a per-connection `tls_hop_attested` allows, audited | No |
| `DATABASE` connector, generic dialect | `transports/database.py` `generic_cleartext_hop_guard` | ODBC, TLS set by the operator's driver keywords | `InsecureHopGuard`, the shared `insecure_hop_disposition` gradient (engine PR 761) | refuses an off-loopback hop whose `odbc_params` set no TLS mode (a key or certificate keyword alone does not count) or a no-TLS value; `cleartext_accepted` warns | No; the default (no TLS mode) is refused |
| `db_lookup` | `transports/database.py` `DatabaseLookupExecutor` | ODBC, SQL Server preset, `ApplicationIntent=ReadOnly` | `_build_dsn` | refuses | No |
| `DatabaseRef` reference sync | `pipeline/reference_sync.py` `database_source_dsn`, from `_load_database_source` and from `build_check` | ODBC, SQL Server preset, `ApplicationIntent=ReadOnly` (BACKLOG #2617) | `_build_dsn` | refuses at `messagefoundry check`, dry-run, reload and every sync. `serve` start does not stop: its first sync fails and the set stays unloaded. CORRECTED: at `bca583f2a7` a sync read no posture and the escape was unclamped | No |
| Vault KV secrets | `config/secretprovider_vault.py` `_build_client` | hvac over the scheme the address names | a scheme gate, `transports/strict_requests.py` `_refuse_a_cleartext_vault_hop`, through the shared `insecure_hop_disposition`; run by `mount_strict_reply_adapter` at build and again before each send | refuses an `http://` address unless it is loopback and reached with no proxy. The hop holds no posture and has no escape, so it refuses the same way under `warn`. CORRECTED: at `bca583f2a7` this row read *"none on the scheme"* and *"an `http://` address is used as given"*; engine PR 1880 (vault BACKLOG #2317) added the gate | Off by default; once on, only a loopback `http://` address with no proxy crosses unencrypted |
| Vault store key provider | `store/keyprovider_vault.py` `_build_client` | as above | as above | as above | as above |
| Vault Transit cipher | `store/crypto_transit.py`, which builds its client through `store/keyprovider_vault.py` `_build_client` | as above | as above | as above | as above |
| AD (LDAP) binds | `auth/ldap.py` `LdapAuthenticator` | LDAPS through `NarrowedTls`; an `ldap://` address is refused | verify-off refusal with no escape (vault BACKLOG #3230; until then through `weakened_tls_escape_permitted`); a plain `ldap://` address is refused with no escape at settings load (`AuthSettings`) and again at authenticator build (vault BACKLOG #3533) | refuses both. CORRECTED 2026-10-27: this cell read *"A plain `ldap://` bind refuses under `enforce`, where the opt-in is inert. Under `warn` it is honoured with a WARNING line and a `security_loosenings()` entry"*. Vault BACKLOG #3533 removed `[auth].ad_allow_insecure_ldap`, the opt-in that did that | No; neither verify-off nor `ldap://` has a way across |
| Off-box log and audit forwarder (the audit tee in `store/audit_tee.py` writes through it) | `logging_setup.py` `_build_syslog_handler`; decided by `config/settings.py` `forward_hop_disposition` in `serve` | UDP, TCP or TLS syslog | the shared `insecure_hop_disposition` gradient | refuses a non-loopback UDP, TCP or verify-off collector unless `forward_hop_attested` | Off by default; the `udp` default is refused off loopback |

**How the negatives were checked.** Each "no gate" or "not clamped" cell came from a search paired
with a control that finds a gated site. Line counts, same files: `insecure_hop_disposition` is in 0
lines of each Vault module and in 3 of `config/settings.py`. CORRECTED 2026-10-01, re-measured at
`698a51bafa`: that zero still holds and no longer means no gate. The Vault provider modules reach
the gate through `mount_strict_reply_adapter` (2 lines in each), and `transports/strict_requests.py`
holds `insecure_hop_disposition` in 3 lines, the same count as the `config/settings.py` control. At `c31f0c37f9`, `ad_allow_insecure_ldap`
was in 0 lines under `messagefoundry/auth/` and in 4 of `config/settings.py`; the clamp that closed
that row added lines to both. At `bca583f2a7`, `active_hop_posture`
was in 0 lines of `pipeline/reference_sync.py` and in 15 of `pipeline/wiring_runner.py`. The cluster modules hold 0
lines matching the extended pattern `create_pool|connect\(`, where `store/sqlserver.py` holds 10.

**The shared cause is closed (vault BACKLOG #2354).** `weakened_tls_escape_permitted` and
`_weakened_tls_permitted` now fail closed when no posture is known. CORRECTED: this paragraph read
that both *"fall back to the unclamped escape when no posture is set"*, so each new caller outside
the construction gate had to remember to pass one. Now a caller that forgets is refused, and one that
needs the escape on a `warn` instance passes that posture. CHANGED 2026-11-14 (owner ruling, vault
BACKLOG #3533 item 2): the store no longer asks either predicate, and refuses a weakened hop at
every posture. A SQL Server `DATABASE` hop still asks `_weakened_tls_permitted`, but it now reads
no posture and no escape: it returns only the connection's `tls_hop_attested`. So no caller's
posture opens either hop, and the paragraph's first sentence no longer describes
`_weakened_tls_permitted`.

**A plain `ldap://` bind is refused at every posture (vault BACKLOG #3533).** The
`ad_allow_insecure_ldap` opt-in is removed, and a config that still sets it is refused by name.
CORRECTED 2026-10-27: this paragraph read *"`ad_allow_insecure_ldap` is clamped (vault BACKLOG
#2354). Under `enforce` it is inert, as `MEFOR_ALLOW_INSECURE_TLS` is."* Before that, the list below
named it as still open, waiting on engine PR 1877.

**Still open after this census.** At least these:

- CORRECTED 2026-10-01: this list named the three Vault hops' missing scheme gate, vault BACKLOG
  #2317. Engine PR 1880 closed it; see the Vault rows above.
- CHANGED 2026-11-14 (owner ruling, vault BACKLOG #3533 item 2): this item read that the CLI
  commands in the third row refuse a weakened store at `enforcement = warn` while at least
  `provision-admin`, `store provision-schema` and `check-privileges` keep the escape there, and
  that whether the CLI should honour it was the open owner question in BACKLOG #1886. Every
  command, `serve` included, now refuses a weakened store at every posture, so no command keeps
  the escape on the store hop and that question no longer arises for it.
- At least `support-bundle` and `verify` would cross an off-loopback PostgreSQL store hop with no
  revocation check on a first deployment, at `enforcement = enforce` too, because they pass no
  posture, no CLI process stamps one, and `RevocationHopGuard` does nothing with neither. `serve`,
  the commands BACKLOG #2532 covers and `admin-revoke-sessions` refuse that hop at
  `enforce`. #2532 left this open: the fix is a guard that fails closed with no posture, in the
  store files, rather than another call site.
- The generic `DATABASE` dialect cannot tell an encrypted-but-unverified driver value from a verified
  one. The comment above `_ODBC_NO_TLS_VALUES` records that residual.

Backups and the support bundle write to a path. If that path is a network share, the operating
system makes the connection, and the engine opens no socket of its own for it.

---

## Roles & permissions

### Authorization design (ASVS 8.1.1)

Every request is authorized by the same chain. Each link can refuse on its own; a request reaches a
route handler only when all of them pass.

1. **Pre-routing client-network deny** — `ClientNetworkMiddleware` (registered last, so Starlette makes
   it the *outermost* user middleware) refuses a request whose client address falls outside
   `[security].allowed_client_networks` with **403** (`X-MessageFoundry-Denied: client-network`) or a
   pre-accept WebSocket close `1008`, before routing, dependencies, the body cap and auth. `GET /health`
   is the sole exempt path. Empty list (the default) = no restriction. See
   [Contextual and environmental security inputs](#contextual-and-environmental-security-inputs-asvs-813--814).
2. **Authentication plane selection** — one of three. An opaque **bearer session token** in the
   `Authorization` header serves the JSON API and native WebSocket clients. A verified **mTLS client
   certificate** serves only `GET /service/identity`. The web console's `SameSite=Strict` **session
   cookie** serves the `/ui` routes and a same-origin browser's `/ws/stats` handshake. The JSON API's
   `require*()` gates never read the cookie. `/ws/stats` accepts two planes, cookie first and
   header token second; the WebSocket note under the gate table below has the order.
3. **The `require*()` deny-by-default ladder.** Its first two rungs, the 503 and the 401, answer
   before the request body is read; [Enforcement model](#enforcement-model) says how. The ladder
   runs in this order: **503** `authentication is not configured`
   when no `AuthService` is attached and `allow_no_auth` was not set (the fail-closed embedding
   guard, SYS-1) → **401** when the bearer token resolves to no identity → **403** `password change
   required` when the identity is flagged `must_change_password` and the path is not must-change
   exempt (`_MUST_CHANGE_EXEMPT_PATHS`; at least `/auth/logout`, `/auth/me`, `/auth/mfa-verify` and
   `/me/password`). While `[security].require_mfa` covers the local account and it has no TOTP, the
   `_ENROL_FIRST_ROUTES` pass too, so it can enrol TOTP before it rotates (ADR 0197 Amendment A).
   The refusal also carries `X-Password-Change-Next`, naming the step the session takes next:
   `verify-factor` while it owes a factor it has enrolled, else `enrol-factor` while its account
   must enrol first, otherwise `change-password` (ADR 0215 section 2). The detail's ending is
   derived from the same step: `; verify your second factor first`, `; enrol an authenticator app
   first`, or nothing. So an account that must enrol first but already holds a factor it owes,
   such as a passkey that is not discoverable, is sent to the factor first, because the enrolment
   routes refuse a session that owes a factor its account holds until it proves that factor
   (BACKLOG #1951). The JSON plane has no route that verifies a passkey (`POST /auth/mfa-verify`
   takes a TOTP or recovery code), so a session whose owed factor is a passkey proves it in the web
   console. The header is absent once the
   temporary credential has lapsed, when the detail names an administrator reset instead. The
   header only names where to go; each of those routes keeps its own checks → **403** +
   `X-MFA-Required`
   plus an `auth.mfa_denied` audit row when the session's second factor is pending and the route is not
   MFA-exempt (on `/me/password`, only when an account other than a directory account holds a
   factor, BACKLOG #1954; see the "MFA state" row below) → **403** `notification address required`
   + `X-Notify-Email-Required` when the account has no `notify_email`, a security-notice channel is
   wired, and the route is not in `_NOTIFY_EMAIL_EXEMPT_ROUTES` (the way out, `POST /me/notify-email`,
   plus the escapes of the two gates above; BACKLOG #1139) → **403** `missing permission: <value>`
   plus an `auth.permission_denied` audit row for the first unheld permission. On success it writes one
   `auth.permission_granted` row — **every satisfied route, GETs included**, since
   `[security].audit_all_authorization_decisions` defaults **on** (BACKLOG #1277). PHI-view grants are
   the standing exclusion: the PHI-access path records those. Turning the switch off narrows it to the
   sensitive permission set on non-GET requests only. ADR 0118 relocated the knob, and the old
   `[diagnostics].audit_all_authz` TOML spelling is **refused at load**.
4. **A second axis: per-channel scope** — `users.channel_scope` narrows operational routes to a set of
   connections, and it **denies by default**: a new non-administrator is granted no channel until
   somebody grants one (BACKLOG #1152; the full rule is *Per-channel scoping (DLQ-SCOPE)* below).
   Out-of-scope *message* access returns **404** (existence-hiding) on every by-id JSON route; the bulk
   export skips such a row instead (*Single-route data rules* below). Connection control and inbound
   injection return **403**. Denials are audited `auth.channel_denied`.

The table below has **eight** rows. `require` is the ladder itself; six wrappers extend it
(`require_monitoring_read`, `require_paced`, `require_phi_read`, `require_step_up`, `require_step_up_action`, and the shared
`require_reauth_only`/`require_reauth_only_action` row); `require_service_cert` deliberately
**bypasses** it — a separate, cert-only identity plane where none of `require`'s session concerns
apply. What each **adds** over plain `require()`:

| Gate wrapper | Routes | What it adds over `require()` |
|---|---|---|
| `require` | 67 | nothing — the ladder itself |
| `require_monitoring_read` | 6 | the per-actor monitoring-read pace (`allow_monitoring_read`), 429 + a `Retry-After` naming the actor's wait (the whole window while the global count is spent); see *Monitoring-read pacing* |
| `require_paced` | 17 | the **new-client-IP** refusal (403 + `X-Step-Up-Required: 1`, vault BACKLOG #2620), then per-actor anti-automation pacing on **non-GET** requests (`allow_admin_write`), 429 + a `Retry-After` naming the actor's wait |
| `require_phi_read` | 8 | the ADR 0092 PHI-read hop refusal (`enforce_phi_read_hop`) **before** any identity work, then the **new-client-IP** refusal (403 + `X-Step-Up-Required: 1`, vault BACKLOG #2620), then the per-actor PHI-read budget, 429 + a `Retry-After` naming the actor's wait (the whole window while the global count is spent) |
| `require_step_up` | 23 | the same non-GET pacing, then the **MFA gate** (403 + `X-MFA-Required: 1`), the **new-client-IP** signal, and the credential-recency window (403 + `X-Step-Up-Required: 1`) |
| `require_step_up_action` | 20 | the same non-GET pacing (BACKLOG #1148), the **MFA gate**, then a **single-use, action-bound** step-up grant, minted on this plane only by `POST /me/reauth` (403 + `X-Step-Up-Action: <action>`; the password leg of `POST /ui/reauth` and the IdP leg mint it for a cookie session). Under `[auth].require_action_step_up = false` it takes the session window instead ([CONFIGURATION.md](CONFIGURATION.md#auth--authentication--rbac) says what that admits; CORRECTED 2026-11-26, vault BACKLOG #8391: this named no exception). Promoting a route here no longer drops the pacing floor. Since vault BACKLOG #2625 it also gates the injection and bulk-export set (see [Step-up re-verification](#step-up-re-verification-on-sensitive-operations-wp-l3-16-asvs-753)) |
| `require_reauth_only_action` | 4 | password step-up **without** the MFA gate — deadlock avoidance on the MFA-enrollment lanes. Session terminate (ASVS 7.5.2) rides it too, though no pending session passes there (BACKLOG #1149), and its grant is action-bound so a login-seeded window does not unlock it, except under `[auth].require_action_step_up = false`, which takes the session window on all four routes ([CONFIGURATION.md](CONFIGURATION.md#auth--authentication--rbac)). The enrolment lanes still refuse a pending session on an account that already has a factor (the `POST /me/mfa/enroll` row below). CORRECTED 2026-11-26 (vault BACKLOG #8391): this cell named neither. `require_reauth_only` still exists and still backs the `/ui` twin, but BACKLOG #1149 moved the last JSON route off it, so it no longer appears in this walk |
| `require_service_cert` | 1 | cert-only authentication (a bearer token gets 401), and a **PHI fence** that raises at *app construction* if asked to gate `messages:view_summary` / `messages:view_raw` |

`optional_identity` (2 routes) never raises, so a tokenless client is answered.

Each 403 + `X-Step-Up-Required: 1` above also carries `X-Step-Up-Reason` (ADR 0215 section 2),
one of three values. `new-address` when the session was last verified from another host.
`verify-factor` for the factor-binding refusal that `require_step_up_action`, its in-route spend
and the second read of `require_reauth_only_action` raise as a step-up refusal: the session has not
proven a second factor its account holds, or the gate could not read the session or its account and
refused closed. Those gates refuse a session that has not proven its factor earlier, with
`X-MFA-Required` and no reason header, so `verify-factor` is reached at least when the account gains
a factor between the gate's reads, or the session or its account cannot be read. Otherwise
`reverify`, at least for a lapsed window and a missing or spent action proof. A step-up from the caller's host clears a new-address refusal, a
lapsed window and a missing proof. No step-up clears a factor-binding refusal: `POST /me/reauth`
mints nothing it accepts, so a client that answered it with a re-authentication would be refused
again (BACKLOG #1951). Proving the account's existing factor, at `POST /auth/mfa-verify` or its
console twins, clears its first cause; the second needs a new sign-in. Its detail is still the
step-up detail, which names `POST /me/reauth` (or the IdP step-up, on an `oidc` session), so a
client tells the causes apart by this header. On `require_step_up_action`, where both a new
address and a factor-binding refusal hold, the header names the new address; `require_reauth_only_action`
asks the factor first and answers it with `X-MFA-Required`. The header names a cause and decides
nothing.

The one WebSocket route, `/ws/stats`, runs up to two gates in turn, all **before** `accept()`:

1. **`authorize_ui_ws`, when the web console is mounted.** It takes only a browser handshake whose
   `Origin` matches ours. With `[security].web_console_public_address` set, scheme, host and port must
   all match, ignoring case. Unset, it compares host and port with the `Host` header and ignores the
   scheme, except on a loopback bind with `[api].trusted_proxies` set, where no `Origin` matches and
   this step yields no identity (BACKLOG #2217). It then reads the session cookie and checks the must-change lockout, the second factor, the
   notification address and the permission.
2. **`authorize_ws`, when step 1 yields no identity or the console is not mounted.** It checks any
   `Origin` against `[api].ws_allowed_origins`, whose default `[]` refuses every browser. Then it
   reads the bearer token from the `Authorization` header only, and runs the same four checks. With
   authentication off (the `allow_no_auth` embedding case), it skips the token and admits any
   handshake whose `Origin` it accepted.

A native client sends no `Origin`, so it always takes step 2. A browser whose `Origin` matches takes
step 1. If its cookie yields no identity, it falls to step 2. Under the default `[]`, step 2 refuses
its `Origin`, as it refuses a cross-origin browser's. Listing that `Origin` does not help while
authentication is on, because a browser cannot set the `Authorization` header on a WebSocket.

The two gates audit differently. Under the default audit setting, `authorize_ws` writes one
`auth.permission_granted` row per authorized handshake, before the route's connection-cap check.
`authorize_ui_ws` writes no grant row. Its denial rows carry the client address, as those of
`authorize_ws` do, read through the same `client_ip()` (ADR 0150, BACKLOG #1644).

### Permission catalogue (29)

The catalogue is `Permission` in [`auth/permissions.py`](../messagefoundry/auth/permissions.py); the
enum value **is** the wire/storage string. "Routes" counts engine route objects gated on that permission
under `create_app()`, leaving out the one gate-only `GET /auth/check/<permission>` route each
permission also has (ADR 0215 section 2; listed under [Gate-only check routes](#gate-only-check-routes-adr-0215)).
The counts sum to 106, not to the 102 other permission-gated routes, because BOTH `/messages/export`
routes, `/messages/{id}/outbound` and `POST /uploads/{id}/resend` require two.

| Constant | Permission | PHI | Routes | Gates |
|---|---|---|:--:|---|
| `MONITORING_READ` | `monitoring:read` | | 19 | the whole read/dashboard surface + `GET /service/identity` (mTLS) + `WS /ws/stats` |
| `MONITORING_DIAGNOSE` | `monitoring:diagnose` | | 9 | `POST /statistics/reset`, the `/alerts` active+write routes, `GET`/`PATCH /logging/level`, `POST /status/integrity-check` |
| `MESSAGES_READ` | `messages:read` | | 9 | `/messages`, `/dead-letters`, `/messages/search` (GET **and** the needle-bearing POST), `/messages/{id}/responses`, `/search/*` |
| `MESSAGES_VIEW_SUMMARY` | `messages:view_summary` | **PHI** | 1 | `GET /messages/{id}/outbound`, beside `messages:view_raw` (ASVS 14.2.6, vault BACKLOG #1187); otherwise enforced **per property** by the field authorizer over 6 response models (see [Field-level authorization](#field-level-property-authorization-wp-9)), and it is the second switch for the captured-reply `body` |
| `MESSAGES_VIEW_RAW` | `messages:view_raw` | **PHI** | 6 | the whole message body: `GET /messages/{id}/raw` (BACKLOG #2345), `/attachments/{id}`, `/outbound` (with `messages:view_summary`), `/messages/export`; the single-message open `GET /messages/{id}`, which carries no body; also, with `messages:view_summary`, the per-property switch for the captured-reply `body` |
| `MESSAGES_REPLAY` | `messages:replay` | | 2 | `POST /dead-letters/replay`, `POST /messages/{id}/replay` |
| `MESSAGES_RESEND` | `messages:resend` | | 1 | `POST /messages/{id}/resend` — resend a stored body to an **alternate** outbound (ADR 0090) |
| `MESSAGES_EDIT` | `messages:edit` | **PHI** | 2 | `POST /messages/{id}/edit-resend`, and `POST /uploads/{id}/resend` beside `files:browse`, because an upload resend injects a message as a reroute does (vault BACKLOG #2625). The edited body **is** PHI, so it **implies** `messages:view_raw` **for the built-in roles** — every built-in role granting it also grants view_raw. **Minting** does not enforce that implication and deliberately still does not: `messages:edit` is not in `CUSTOM_ROLE_FORBIDDEN_PERMISSIONS`, so a custom role holding it alone stays mintable. The **console editor** enforces it at the gate instead (BACKLOG #324) — `GET /ui/messages/{id}/edit` and `POST /ui/messages/{id}/edit-resend` require `messages:view_raw` **as well**, and fail closed on either, because the editor displays the body it edits |
| `MESSAGES_EXPORT` | `messages:export` | **PHI** | 2 | `GET`/`POST /messages/export` — the **largest PHI egress surface**; a capability distinct from `view_raw` (bulk ≠ opening one message), and the route requires **both** plus step-up |
| `MESSAGES_PURGE` | `messages:purge` | | 1 | `POST /connections/{name}/purge` |
| `CONNECTIONS_CONTROL` | `connections:control` | | 3 | `POST /connections/{name}/start`, `/stop`, `/restart` |
| `CONNECTIONS_TEST` | `connections:test` | | 2 | `POST /connections/{name}/test`, `/test-credential` |
| `DR_OPERATE` | `dr:operate` | | 2 | `POST /dr/activate`, `/dr/release` (ADR 0048). Never assignable to a custom role |
| `CLUSTER_CONTROL` | `cluster:control` | | 1 | `POST /cluster/stepdown` (ADR 0056) — a planned active-passive failover: the leader releases its lease and a standby promotes. A dedicated capability, not a reuse of `monitoring:read` (a read) or `connections:control` (one connection). Never assignable to a custom role |
| `CONFIG_DEPLOY` | `config:deploy` | | 2 | `POST /config/reload` **and** `POST /connections/{name}/flag` |
| `CONFIG_VALIDATE` | `config:validate` | | 0 | no endpoint yet (see the note below) |
| `CODE_EDIT` | `code:edit` | | 0 | no endpoint yet |
| `AI_ASSIST` | `ai:assist` | | 1 | `POST /ai/chat`; also *reported* (not enforced) as `assist_permitted` on the unauthenticated `GET /ai/policy` |
| `SERVICE_CONFIGURE` | `service:configure` | | 1 | `POST /alerts/test-email` — a live outbound SMTP dial through the configured `[alerts]` mail transport (BACKLOG #118); service/settings administration, not the diagnostic ack/resolve tier |
| `USERS_READ` | `users:read` | | 4 | `GET /roles`, `/roles/custom`, `/users`, `/users/{id}/permissions` |
| `USERS_MANAGE` | `users:manage` | | 23 | every user/role/AD-map write, `DELETE /sessions` (BACKLOG #2614), the enrolment-code issue and revoke (ADR 0207), **and** the four reads `GET /users/{id}/channel-scope`, `GET /users/{id}/federated-identity` (BACKLOG #2331), `/ad-group-map`, `/ad-group-scope-map`. Never assignable to a custom role |
| `AUDIT_READ` | `audit:read` | | 1 | `GET /audit` |
| `AUDIT_EXPORT` | `audit:export` | | 1 | `GET /audit/export` — the filtered audit-report CSV (BACKLOG #170); distinct from `audit:read` |
| `LOGS_VIEW` | `logs:view` | **PHI** | 1 | `GET /logs/tail` — the best-effort-redacted application-log tail (residual single-token PHI is possible), so it rides `require_phi_read` and writes a `logs_view` audit row |
| `FILES_UPLOAD` | `files:upload` | **PHI** | 1 | `POST /uploads` — writes real HL7 PHI at rest |
| `FILES_BROWSE` | `files:browse` | **PHI** | 4 | `GET /uploads` (metadata), `GET /uploads/{id}/messages` (bulk decrypt+split), `POST /uploads/{id}/resend` (with `messages:edit` since vault BACKLOG #2625; a browse-only role reads and cannot inject) |
| `FILES_DELETE` | `files:delete` | | 1 | `DELETE /uploads/{id}` — destructive, audited cleanup |
| `FILES_ACCESS_ANY` | `files:access_any` | **PHI** | 0 | no route — an **object-level** override (ASVS 8.2.2), enforced in the uploaded-files handler bodies rather than at a gate (the console calls those handlers directly over the seam, so a gate would not cover it). Uploaded files are **owner-only**: without this, `files:browse`/`files:delete` reach only what the caller uploaded; with it, every uploader's. It is not a capability of its own — the holder still needs `files:browse` / `files:delete` for the route. Never assignable to a custom role |
| `APPROVALS_APPROVE` | `approvals:approve` | | 6 | `GET /approvals`, `POST /approvals/{id}/approve`, `/reject`, `/resolve` (dual control, ASVS 2.3.5). The console's Approvals page, `/ui/approvals`, reaches all four (BACKLOG #1982, #2460). Also `GET /approvals/executing` and `POST /approvals/{id}/interrupt`, which no console page reaches (BACKLOG #1562). Never assignable to a custom role |

`config:validate` and `code:edit` have **no API endpoint yet**; they are defined so
the Deployment/Coding roles are complete and those endpoints can be gated the moment they land, without
a roles migration. They are still in `_GRANT_AUDIT_PERMISSIONS`, so a future route inherits grant
auditing for free.

### Built-in roles

Six fixed built-in roles (`Role` + `BUILTIN_ROLE_PERMISSIONS`). Holding multiple roles grants the
**union**; `Identity.has()` is a flat frozenset membership test, so there is no wildcard and no
inheritance — where a permission came from is invisible downstream.

| Role | Count | Permissions |
|---|:--:|---|
| **Administrator** | 29 | **every permission** — literally `frozenset(Permission)`, so a newly added permission is granted to it automatically |
| **Operator** | 16 | `monitoring:read`, `monitoring:diagnose`, `messages:read`, `messages:view_summary`, `messages:view_raw`, `messages:replay`, `messages:resend`, `messages:edit`, `messages:export`, `messages:purge`, `connections:control`, `connections:test`, `logs:view`, `files:upload`, `files:browse`, `files:delete` |
| **Deployment** | 4 | `monitoring:read`, `config:deploy`, `config:validate`, `connections:test` |
| **Coding** | 4 | `monitoring:read`, `code:edit`, `config:validate`, `ai:assist` |
| **Viewer** | 2 | `monitoring:read`, `messages:read` |
| **Auditor** | 3 | `monitoring:read`, `audit:read`, `audit:export` |

An Operator therefore reaches **five PHI-marked capabilities beyond viewing one message** — counted
straight off the catalogue's PHI column, minus the two that *are* viewing one message
(`messages:view_summary`, `messages:view_raw`): edit-and-resubmit (`messages:edit`, whose console
editor renders the full raw body at `GET /ui/messages/{id}/edit` — a route that requires
`messages:view_raw` alongside it, so the grant does not reach the body on its own), bulk raw export
(`messages:export`), the redacted log tail (`logs:view`), and the two PHI-touching uploaded-file
capabilities (`files:upload`, `files:browse`). `files:delete` is **not** in that count: it destroys
PHI, it does not emit it, and the catalogue leaves its PHI column empty. A Viewer holds no PHI-field
permission at all, so every gated property comes back `null` for them.

### Custom roles (ADR 0045)

The custom-role builder **is built** and is an *additive overlay* on the six built-ins, not a
replacement:

- A custom role is a named **subset of the existing 29-permission catalogue** — it can never define a
  new permission kind.
- Its id must carry the `custom:` prefix (`CUSTOM_ROLE_ID_PREFIX`), so it can never collide with a
  built-in role value or be mis-routed to the built-in resolver.
- It may **never** grant `users:manage`, `approvals:approve`, `dr:operate`, `cluster:control` or
  `files:access_any`
  (`CUSTOM_ROLE_FORBIDDEN_PERMISSIONS`) — the escalation primitives stay admin-only.
- It may not hold `messages:view_raw` **without** `messages:view_summary` (`CustomRoleError` on
  create and edit; a stored row of that shape decodes with `view_raw` dropped).
  *Added 2026-10-01, ASVS 14.2.6, vault BACKLOG #1187.* This is a minting rule, unlike the
  `messages:edit` implies `messages:view_raw` convention the catalogue describes, and the two
  differ for a reason. A role holding `edit` without `view_raw` is narrower than intended, and it
  fails closed: the console editor refuses it, and nothing is disclosed. A role holding `view_raw`
  without `view_summary` is not a coherent role: it may read the whole message body while being
  denied the patient summary drawn from that body, and owner ruling R18 makes a one-message read
  the reveal act only for a `view_summary` holder. Refusing it at minting closes every body route
  at once (`/raw`, attachments, `/ui/messages/{id}/body`, a one-id `/messages/export`), and the
  route gates on `/outbound` and the `/responses` body stay as a second line. No deployment exists,
  so no stored role is broken by the change.
  *Decided 2026-10-12, vault BACKLOG #2727, by the maintainers and not by an owner ruling:* the
  rule is judged **per role**, and it stays that way. A `view_raw` role meant to pair with another
  role's `view_summary` is refused, even for a user who would hold both roles. That cost is
  accepted. A role is the unit an administrator grants, so such a role could later be assigned
  alone. The premise is that every identity is built from whole roles: the built-in ones, plus
  each custom role's decoded set. `Identity.build` has at least three callers, two in
  `AuthService` and the embedder's system identity in `api/security.py`, and each passes whole
  roles. While that holds and no role has the shape, no merged identity has it either.
  `Identity.build` refuses, with `ValueError`, a built set holding `view_raw` without
  `view_summary`, which whole roles cannot produce, and `tests/test_identity_whole_roles.py` pins
  its callers to whole roles (vault BACKLOG #3474). The check reads the one consequence of the
  premise that this rule needs; it cannot tell a narrowed set that happens to stay coherent from a
  whole one. A rule on the merged identity
  would need a check wherever a role reaches a user, at least each role assignment and each
  directory group mapping. `raw_body_without_summary` in
  [`auth/permissions.py`](../messagefoundry/auth/permissions.py) is the one predicate, and
  `tests/test_custom_roles.py` pins the per-role answer.
- An empty set or an unknown permission string is rejected on write (`CustomRoleError`); a
  malformed/hand-edited persisted `roles.permissions` row decodes **defensively to the empty set**, and
  a forbidden value that somehow reached storage is dropped.
- A caller's effective permission set is the flat union of built-in-role permissions and custom-role
  `extra_permissions`, computed once per request in `Identity.build`.

Managed at `GET /roles/custom` (`users:read`) and `POST` / `PUT` / `DELETE /roles/custom[/{role_id}]`
(`users:manage` + step-up).

> **AI coding assistance is RBAC-gated and centrally policy-governed.** `ai:assist` (held by
> **Coding** and **Administrator**) controls whether an identity may use the IDE AI assistant; the
> assistant is additionally bounded by an environment-clamped, central **policy** (`mode` from
> OFF→PHI-safe, `data_scope`, `environment`) read via `GET /ai/policy` — see [AI.md](AI.md). That
> endpoint is intentionally **unauthenticated** (the install policy is non-sensitive operational
> config that a central *off* must be able to enforce on a tokenless client); the identity-dependent
> bit rides in its `assist_permitted` field, and policy reads are **not** audited in the MVP.
> Per-*use* egress auditing arrives with the future engine broker.

### Route → permission map (engine API)

**Counting basis.** `create_app()` with no arguments builds **152 route objects** — 75 declared in
[`api/app.py`](../messagefoundry/api/app.py) (74 HTTP + 1 WebSocket) and 77 declared in
[`api/auth_routes.py`](../messagefoundry/api/auth_routes.py). No other module in `api/` declares routes
and there is no `include_router` anywhere. `create_app(expose_docs=True)` yields 156 (`/openapi.json`,
`/docs`, `/docs/oauth2-redirect`, `/redoc`; off by default) and `create_app(serve_ui=True)` yields 283
(152 + the 130 console routes + the `/ui/static` mount). Of the 152: **131 are permission-gated**, 21 are
not. Every one is listed below — none is collapsed away.

#### Functions requiring no authorization

These are the routes the requirement equally demands be defined. Each endpoint carries a
`public_route` declaration with its reason; without one the engine would refuse it, as
[Enforcement model](#enforcement-model) says.

| Method | Path | Why | Compensating control |
|---|---|---|---|
| `GET` | `/auth/providers` | which sign-in pathways this install offers, needed to render the login page | login sliding window is **not** charged here |
| `POST` | `/auth/login` | the sign-in ceremony itself | per-IP **and** global login sliding window |
| `POST` | `/auth/negotiate` | Kerberos/SPNEGO sign-in | per-IP **and** global login sliding window |
| `GET` | `/health` | liveness must be answerable tokenless; the **only** path exempt from the pre-routing client-network gate | build version disclosed only to an authenticated caller (`optional_identity`) |
| `GET` | `/ai/policy` | a central `off` must be enforceable on a tokenless client | `assist_permitted` is `None` for an unauthenticated caller (`optional_identity`) |

#### Authentication & self-service — authenticated, no permission required

All 16 use `require()` / `require_reauth_only*` / `require_step_up_action` with an **empty** permission
tuple: they act only on the caller's own account.

| Method | Path | Gate | Extra constraints |
|---|---|---|---|
| `POST` | `/auth/logout` | `require` | exempt from the `must_change_password` confinement |
| `GET` | `/auth/me` | `require` | exempt from the `must_change_password` confinement |
| `GET` | `/auth/check` | `require` | gate-only: answers 200 once the ladder admits the session, and reads nothing else (ADR 0215 section 2). **Not** exempt from the `must_change_password` confinement, the factor gate or the notification-address gate. Its bare `require()` gate does not ask the new-client-IP question and writes no grant row |
| `GET` | `/me/step-up` | `require` | whether the session's step-up window is live and, with `?action=`, whether that action's step-up check would accept the caller's proof now (no factor-binding refusal, and a live grant for that action, or a live window where `[auth].require_action_step_up` is off), read **without spending it** (ADR 0215 section 2). Before it reads, it takes the two checks `require_step_up` and `require_step_up_action` take on a write before their proof, in the opposite order: the **new-client-IP** refusal first (403 + `X-Step-Up-Required: 1` + `X-Step-Up-Reason: new-address`), then the per-**actor** admin-write pacing those gates charge, charged on this GET too (429 + `Retry-After`). `require_paced` uses this order, and `require_phi_read` asks the new-address question before its own PHI-read pacing, a separate budget. `require_step_up` and `require_step_up_action` pace first, and `require_reauth_only_action` does not pace. Each answer writes an `auth.step_up_status_read` audit row naming the `action` asked and the two answers; its actor is the caller and it is an `auth.` row, so it is in the caller's own `GET /me/security-events` feed. The read spends one of the actor's admin writes, and an action that follows it inside `admin_write_min_interval_seconds` is refused 429. The new-address question is asked before the pacing is charged, so a read refused from another host spends none of the holder's budget. A hint for a page, never an authorization, and it can be wrong both ways. The action's own gate can refuse where this reads `true`, at least when the window or proof lapses in between. And a `proof_in_route` route that rejoins an open hold, or a group-wide save that ends none of the caller's sessions, admits on a live window alone where this reads `false`. It does not check the `action` against the ids gates name: `POST /me/reauth` mints a proof for any `purpose`, and this reads such a proof as live. `action` is capped at 64 characters (422) and is not echoed back |
| `POST` | `/me/password` | `require` | Per-**actor** credential-ceremony limiter. Refused (400) for an AD identity. Exempt from the `must_change_password` confinement. MFA-exempt only for an account with **no** factor: a pending session on an account that has one gets 403 + `X-MFA-Required` (BACKLOG #1954). A local account `[security].require_mfa` covers gets 403 `enrol an authenticator app first` when it holds no factor with a way past (ADR 0197 Amendment A). That is asked before its current password is read. The session gate reads the account first, and a refusal of the record there is the gate's answer, not this route's. Past the gate, a record Vault transit cannot verify when the enrolment check or the current-password check reads it, or a record that fails its integrity seal when the current-password check first reads it, gets 423 and sets nothing. A refusal at a read before the password is verified checks no password; one at the check's read comes after the verify; where that password was wrong it has been charged to the session's re-proof budget, and that attempt writes no `auth.password_change_failed` row and is not counted on the account. A refused record goes to the seal-failure report, whose audit row and alert are limited per account per report interval. Where the current-password check's first read refuses the record, one `auth.password_change_failed` row with `reason=seal_refused` is also written per attempt. A Vault transit Outage at those reads gets 503 with `Retry-After`, paged (BACKLOG #8262). An account deleted, or whose record starts to fail its seal, after that first read gets one of at least these answers: the wrong-password 403 `current password is incorrect`, audited `auth.password_change_failed` with `reason=account_unavailable`, or `reason=bad_password` where the password was checked and found wrong first, or 401 `session ended; sign in again`, audited `reason=session_gone`, where a deletion has already removed the session when the check reads it. Once the current password is checked, the change answers at least these refusals (BACKLOG #5902). An unusable bundled breach corpus gets 503 `password screening is unavailable; ask an administrator to repair it`. An account the change finds gone, when it reads the record before the write or re-reads it after a write that matched no row, gets 401 `session ended; sign in again`, with no `auth.password_changed` row. One deleted after that re-read can get the 409 below instead. A record that fails its integrity seal, or that Vault transit cannot verify, gets 423 and sets nothing. A Vault transit Outage on that record gets 503 and sets nothing. A write that lost to a concurrent change of the account sets nothing. It gets the enrolment 403 where a covered account no longer holds a factor with a way past, and 409 otherwise. Once the write commits, a deletion, or a store refusal of its `auth.password_changed` row, still reports the change. A session revoke that fails past its retries still fails the request, although the change has already committed, so the new password is in effect. That request writes no `auth.password_changed` row and sends no password-changed notice; its `auth.sessions_revoke_failed` row, with `change` `password_changed`, records the change where the store takes that row |
| `POST` | `/me/notify-email` | `require_paced` | fills a **missing** notification address only (409 when one is set, 400 when blank); the way out of the address confinement, and **not** MFA-exempt, so a session owing its factor gets 403 + `X-MFA-Required` (BACKLOG #1139). Paced, and refused from a host the session has not verified from, like its console twin `POST /ui/account/notify-address` (vault BACKLOG #3052) |
| `POST` | `/me/reauth` | `require` | per-**actor** credential-ceremony limiter; mints the action-bound grant when `purpose=` is given; refuses an `oidc` session with 403 naming `/ui/reauth`, before any verify and charging nothing to the lockout (that session steps up at the IdP) |
| `POST` | `/auth/mfa-verify` | `require` | draws the **sign-in** window (per-IP + global); feeds the per-account lockout; exempt from the confinement, so a must-change account that has a factor can prove it before it rotates (BACKLOG #1954) |
| `GET` | `/me/mfa` | `require` | |
| `POST` | `/me/mfa/enroll` | `require_reauth_only_action` (action `mfa_enroll`) | password-only step-up bound to the action, or the session window under `[auth].require_action_step_up = false` ([CONFIGURATION.md](CONFIGURATION.md#auth--authentication--rbac)) — the MFA gate is skipped so a required-but-unenrolled user cannot deadlock. That skip serves an account with no factor only: a pending session on an account that already has one is refused, `403` + `X-MFA-Required`, and proves that factor first (`AuthService._PENDING_REFUSED_ACTIONS`, BACKLOG #1951), whatever `[auth].require_action_step_up` says. A must-change session can meet the must-change confinement first, which refuses with its own `403`. CORRECTED 2026-11-26 (vault BACKLOG #8391): this row did not name that refusal |
| `POST` | `/me/mfa/confirm` | `require_reauth_only_action` (action `mfa_confirm`) | per-actor ceremony limiter; password-only step-up, or the session window under the opt-out, with the same refusal of a pending session on an account that already has a factor, both as the row above. CORRECTED 2026-11-26 (vault BACKLOG #8391): this row did not name that refusal or the opt-out |
| `DELETE` | `/me/mfa` | `require_step_up_action` (action `mfa_disable`) | step-up bound to the disable action (current factor + a fresh password; under `[auth].require_action_step_up = false` a live session window stands in for the fresh password, see [CONFIGURATION.md](CONFIGURATION.md#auth--authentication--rbac). CORRECTED 2026-11-26, vault BACKLOG #8391: this named no exception). **Refuses (400) whenever `[security].require_mfa` covers your local account and TOTP is on, unless a passkey recorded as discoverable remains**, because TOTP is then your only factor with a way past the sign-in lock; an administrator's factor reset is the recovery (`AuthService.disable_mfa`, ADR 0197 Amendment A). A directory account is refused only when TOTP is its last second factor and the requirement's scope covers it (BACKLOG #1022), and a local account the requirement does not cover is not refused. The passkey removal path refuses that last-factor case (ADR 0068 decision 5) and, from wave 2, the removal of a covered local account's last discoverable passkey while no TOTP remains, so the two routes no longer refuse on the same condition |
| `GET` | `/me/sessions` | `require` | |
| `GET` | `/me/security-events` | `require` | data rule: *Single-route data rules* below (BACKLOG #1151) |
| `DELETE` | `/me/sessions/{session_id}` | `require_reauth_only_action` (action `session_terminate`) | re-proof step-up with no second-factor gate, bound to the action (ASVS 7.5.2): a login-seeded window does not unlock a terminate, except under `[auth].require_action_step_up = false`, where a live session window does, after the gate's other refusals ([CONFIGURATION.md](CONFIGURATION.md#auth--authentication--rbac) says which, and in what order). CORRECTED 2026-11-26 (vault BACKLOG #8391): this cell named no exception. The re-proof is at least the password or directory re-bind; the JSON plane has no federated leg of its own. A pending session is refused: one on an account with a factor proves it first (BACKLOG #1951), and under `[security].require_mfa` one with no factor, including a directory session that proved no factor whatever `require_mfa_scope` says, is MFA-pending and is told to enrol first (BACKLOG #1149). The refusal is `403` + `X-MFA-Required`, except for a must-change session, which the must-change confinement refuses first with its own `403`. See [Session inventory](#session-inventory--targeted-revocation-wp-10) |
| `DELETE` | `/me/sessions` | `require_reauth_only_action` (action `session_terminate`) | as the row above: re-proof step-up bound to the action (ASVS 7.5.2). A pending session is refused as on the row above (BACKLOG #1951, #1149) |

#### Gate-only check routes (ADR 0215)

One `GET /auth/check/<permission>` per permission, registered in a loop over `Permission`, each
gated `require(<that permission>)` (ADR 0215 section 2). Each answers 200 once the ladder admits
the caller and reads nothing else, except the check routes for the permissions in
`SCOPED_READER_REFUSALS`. At the time of writing those are `/auth/check/audit:read`,
`/auth/check/audit:export` and `/auth/check/logs:view`, which refuse a channel-scoped caller 403, as
`GET /audit`, `GET /audit/export` and `GET /logs/tail` refuse every such caller, and write the
rows those routes write for it: the gate's grant row where the gate writes one, then the same
`auth.channel_denied` row (`SCOPED_READER_REFUSALS` in `messagefoundry/api/message_scope.py`,
BACKLOG #4346). They match those routes on channel scope only: `/auth/check/logs:view` does not
run the PHI-read gate `GET /logs/tail` runs. A check route whose permission's routes refuse a
scoped caller for another reason still answers it 200: at least `/auth/check/messages:purge`
does, although every purge route refuses a channel-scoped caller. They are built for the web console's later ADR 0215 slices to
sub-request before a page that shows no engine data of its own renders; no console page calls one
yet. Apart from those refusals, which tell a channel-scoped caller what the real route's 403
tells it, a caller learns nothing it cannot read from its own `GET /auth/me`. Each writes an
`auth.permission_granted` row naming its permission wherever a grant of that permission is
audited (`record_check_grant`). Under `[security].audit_all_authorization_decisions`, on by default, that is every
permission, the two PHI views `messages:view_raw` and `messages:view_summary` included: their own
routes record the grant in the PHI-access row, which a check route has nothing to write. With the
switch off it is at least the sensitive set `_GRANT_AUDIT_PERMISSIONS`, the two PHI views and
`files:browse`, which a check route writes although a GET otherwise writes no grant row on that
trail. One request writes one grant row.
The [Permission catalogue](#permission-catalogue-29) counts these routes apart.

| Method | Path | Permission | Gate |
|---|---|---|---|
| `GET` | `/auth/check/monitoring:read` | `monitoring:read` | `require` |
| `GET` | `/auth/check/monitoring:diagnose` | `monitoring:diagnose` | `require` |
| `GET` | `/auth/check/messages:read` | `messages:read` | `require` |
| `GET` | `/auth/check/messages:view_summary` | `messages:view_summary` | `require` |
| `GET` | `/auth/check/messages:view_raw` | `messages:view_raw` | `require` |
| `GET` | `/auth/check/messages:replay` | `messages:replay` | `require` |
| `GET` | `/auth/check/messages:resend` | `messages:resend` | `require` |
| `GET` | `/auth/check/messages:edit` | `messages:edit` | `require` |
| `GET` | `/auth/check/messages:export` | `messages:export` | `require` |
| `GET` | `/auth/check/messages:purge` | `messages:purge` | `require` |
| `GET` | `/auth/check/connections:control` | `connections:control` | `require` |
| `GET` | `/auth/check/connections:test` | `connections:test` | `require` |
| `GET` | `/auth/check/dr:operate` | `dr:operate` | `require` |
| `GET` | `/auth/check/cluster:control` | `cluster:control` | `require` |
| `GET` | `/auth/check/config:deploy` | `config:deploy` | `require` |
| `GET` | `/auth/check/config:validate` | `config:validate` | `require` |
| `GET` | `/auth/check/code:edit` | `code:edit` | `require` |
| `GET` | `/auth/check/ai:assist` | `ai:assist` | `require` |
| `GET` | `/auth/check/service:configure` | `service:configure` | `require` |
| `GET` | `/auth/check/users:read` | `users:read` | `require` |
| `GET` | `/auth/check/users:manage` | `users:manage` | `require` |
| `GET` | `/auth/check/audit:read` | `audit:read` | `require` |
| `GET` | `/auth/check/audit:export` | `audit:export` | `require` |
| `GET` | `/auth/check/logs:view` | `logs:view` | `require` |
| `GET` | `/auth/check/files:upload` | `files:upload` | `require` |
| `GET` | `/auth/check/files:browse` | `files:browse` | `require` |
| `GET` | `/auth/check/files:delete` | `files:delete` | `require` |
| `GET` | `/auth/check/files:access_any` | `files:access_any` | `require` |
| `GET` | `/auth/check/approvals:approve` | `approvals:approve` | `require` |

#### Users, roles & directory maps

| Method | Path | Permission | Gate |
|---|---|---|---|
| `GET` | `/roles` | `users:read` | `require` |
| `GET` | `/roles/custom` | `users:read` | `require` |
| `POST` | `/roles/custom` | `users:manage` | `require_step_up` |
| `PUT` | `/roles/custom/{role_id}` | `users:manage` | `require_step_up_action` (action `save_ends_own_sessions`) **only when the save would end the caller's own sessions**, else the session window (BACKLOG #3401) |
| `DELETE` | `/roles/custom/{role_id}` | `users:manage` | `require_step_up_action` (action `save_ends_own_sessions`) **only when the save would end the caller's own sessions**, else the session window (BACKLOG #3401) |
| `GET` | `/users` | `users:read` | `require`. Each account's record is checked against its integrity seal (BACKLOG #5520); one that fails is listed by its `id` alone, with `integrity_failed: true` (`IntegrityFailedUser`). What that reports: *What an admin user read reports* below this table |
| `GET` | `/users/{user_id}/permissions` | `users:read` | `require` — the effective-permission inspector. The account is read with its record checked against its integrity seal (BACKLOG #5520): 423 when the record fails it, with nothing of the row answered. What the 423 reports, and when a row read mid-write is not refused: *What an admin user read reports* below this table; 404 for an unknown user |
| `POST` | `/users` | `users:manage` | `require_step_up`. Refuses (422) a `username` the new-username rule refuses, before anything is generated or written (BACKLOG #5521). The rule, and what it admits, is stated once, in the docstring of `messagefoundry/auth/usernames.py`; the service refuses the same name 400 for a caller that skips the request model. Which other paths write a username without this rule is stated there too |
| `POST` | `/users/directory` | `users:manage` | `require_step_up`. Creates a directory (AD) account's mirror row by name, without a sign-in (BACKLOG #2021). The row's `objectGUID`, display name and `mail` come from a service-account directory lookup, never from the request: the body carries `username` and an optional `notify_email`, and an unknown key is refused 422. The row is never born without a notification address: the directory's `mail` is it when BACKLOG #2014's rule adopts it, and `notify_email` is then refused; otherwise `notify_email` is required and checked as `POST /users` checks `email` (400). 404 when the directory has no enabled account by that name, 400 when it returns no readable `objectGUID`, 409 when a row already holds the name or id, 503 when the directory cannot be reached. No roles: they come from the AD-group map at sign-in |
| `PATCH` | `/users/{user_id}` | `users:manage` | `require_step_up_action` (action `admin_user_update`). The account is read with its record checked against its integrity seal (BACKLOG #5520): 423 when the record fails it, with nothing of the row answered. What the 423 reports, and when a row read mid-write is not refused: *What an admin user read reports* below this table; 404 for an unknown user |
| `DELETE` | `/users/{user_id}` | `users:manage` | `require_step_up` |
| `DELETE` | `/users/{user_id}/sessions` | `users:manage` | `require_step_up`; **refuses (400) when `user_id` is the caller's own** (BACKLOG #1149) -- end your own from `DELETE /me/sessions` and sign-out instead |
| `DELETE` | `/sessions` | `users:manage` | `require_step_up_action` (action `revoke_all_sessions`). Ends the sessions it finds and keeps the caller's current session, except at least when that session's seal fails, when it is ended too, and when the revoke declines to re-stamp it, because an earlier revoke's sweep missed it or its account's record fails its seal, when the revoke ends it in the same transaction (BACKLOG #4975 and its follow-up). Whether it kept that session, in the reply and in the audit row's scope, is the store's answer from the revoke's own transaction, not a read made after it (BACKLOG #4975). Then writes one `auth.session_revoked` row with the count, even a zero (BACKLOG #2614); the count includes the caller's own session wherever the call ended it, and every unrevoked row the sweep ended, an expired one never purged among them. The row is written after the revoke commits, so a store that refuses it fails the request with the sessions already ended. When the store's seal report fails after the revoke commits, the request fails before the row is written, so the sessions are ended and no `auth.session_revoked` row records it. What it may miss: *Limits of the session sweep* under [Federated sign-in](#federated-sign-in-oidc-browser-only--adr-0142). `messagefoundry admin-revoke-sessions` is the same act from the host, for when the API is not trusted |
| `PUT` | `/users/{user_id}/roles` | `users:manage` | `require_step_up`; **refuses (400) when `user_id` is the caller's own** (BACKLOG #1149). The account is read with its record checked against its integrity seal (BACKLOG #5520): 423 when the record fails it, with nothing of the row answered. What the 423 reports, and when a row read mid-write is not refused: *What an admin user read reports* below this table; 404 for an unknown user |
| `POST` | `/users/{user_id}/reset-password` | `users:manage` | `require_step_up_action` (action `admin_reset_password`). The account is read with its record checked against its integrity seal (BACKLOG #5520): 423 when the record fails it, with nothing of the row answered. What the 423 reports, and when a row read mid-write is not refused: *What an admin user read reports* below this table; 404 for an unknown user |
| `GET` | `/users/{user_id}/federated-identity` | `users:manage` | `require` (a read on the `users:manage` tier, like `GET /users/{user_id}/channel-scope`). The account's stored `issuer`/`subject`, the issuer a bind would use, and whether the account carries its directory id: the pair the console's federated-identity screen shows, for a JSON caller to send back as `expected_issuer`/`expected_subject` (BACKLOG #2331). No step-up, so it spends no grant. Audited as every satisfied route is, by its `auth.permission_granted` row, as the channel-scope read is. The console page of the same pair asks for the step-up window, because it also offers the link and unlink forms. 404 for an unknown user. The account is read with its record checked against its integrity seal (BACKLOG #5520): 423 when the record fails it, with nothing of the row answered. What the 423 reports, and when a row read mid-write is not refused: *What an admin user read reports* below this table |
| `PUT` | `/users/{user_id}/federated-identity` | `users:manage` | `require_step_up_action` (action `admin_federated_identity`). Binds the account to an IdP `sub` under the configured `[auth].oidc_issuer`, or rebinds it; either one revokes every live session of the account, in the same transaction as the write (vault BACKLOG #2609). **The only path that creates a federated binding** (ADR 0184, BACKLOG #1143): a federated login never binds, and an unbound one is refused. Directory (AD) accounts only, and only one that carries its immutable directory id (`users.directory_object_id`, the `objectGUID`): 400 `directory_object_id_missing` otherwise, audited as `auth.federated_bind_refused` (BACKLOG #1143 slice C). A local account is refused 400 too, audited with reason `not_a_directory_account` (BACKLOG #3174). 409 when another account holds the identity, audited with reason `federated_subject_held` (BACKLOG #3174), and 409 `federated_binding_changed` when the account no longer holds the body's required `expected_issuer`/`expected_subject`, the pair the caller saw (BACKLOG #2026), also audited as `auth.federated_bind_refused`, with reason `federated_binding_changed`, the expected pair (BACKLOG #2331), and the pair the row held as `held_issuer`/`held_subject` wherever the refusal read it (BACKLOG #3174). 404 for an unknown user, including one deleted while the bind ran (BACKLOG #2331). A rebind is still a clear then a separate set: if another bind lands between them the rebind is refused 409 without that code, and its clear has already removed the old binding, audited as `auth.federated_subject_unbound`. The refusal itself is audited as `auth.federated_bind_refused` with reason `account_bound_concurrently`; that row and the `federated_subject_held` one carry `previous_binding_removed`, which says whether this request's clear had removed a binding first (BACKLOG #3174). **A bound account is refused Windows SSO from then on**, whether or not `oidc_enabled` is on (vault BACKLOG #2609; [Federated sign-in](#federated-sign-in-oidc-browser-only--adr-0142) has the limits) |
| `DELETE` | `/users/{user_id}/federated-identity` | `users:manage` | `require_step_up_action` (action `admin_federated_identity`). Removes the binding and revokes the account's sessions (BACKLOG #1474's service method); its next federated login is refused until it is bound again. The body's required `expected_issuer`/`expected_subject` is the pair the caller saw: a stored pair that differs is refused 409 `federated_binding_changed` with nothing changed, compared under the clear's row lock (BACKLOG #2026). That refusal writes an `auth.federated_unbind_refused` audit row naming the actor, with reason `federated_binding_changed` and the expected pair (BACKLOG #2331) |
| `POST` | `/users/{user_id}/reset-mfa` | `users:manage` | `require_step_up_action` (action `admin_reset_mfa`); **refuses (400) when `user_id` is the caller's own** — use the self-service MFA settings instead. Targeting yourself here was a third route to zero factors that skipped the last-factor refusal both self-service paths make (BACKLOG #1022). Beyond this self-target refusal and the gate, the route checks nothing about the actor: cross-user reset is the recovery for a locked-out passkey user (ADR 0068 §2). The account is read with its record checked against its integrity seal (BACKLOG #5520): 423 when the record fails it, with nothing of the row answered. What the 423 reports, and when a row read mid-write is not refused: *What an admin user read reports* below this table; 404 for an unknown user |
| `POST` | `/users/{user_id}/enrolment-code` | `users:manage` | `require_step_up_action` (action `admin_enrolment_code_issue`). Issues a directory account's single-use enrolment code, returned once and `no-store` ([Directory-account enrolment codes](#directory-account-enrolment-codes-adr-0207), ADR 0207). **Refuses (400) the caller's own account**, a local account, an account holding a factor and a disabled account; 404 for an unknown one |
| `DELETE` | `/users/{user_id}/enrolment-code` | `users:manage` | `require_step_up_action` (action `admin_enrolment_code_revoke`). Clears an outstanding code; `revoked` says whether one was. Refuses (400) the caller's own account; 404 for an unknown one |
| `GET` | `/users/{user_id}/channel-scope` | `users:manage` | `require` (a read on the `users:manage` tier, not `users:read`). The account is read with its record checked against its integrity seal (BACKLOG #5520): 423 when the record fails it, with nothing of the row answered. What the 423 reports, and when a row read mid-write is not refused: *What an admin user read reports* below this table; 404 for an unknown user |
| `PUT` | `/users/{user_id}/channel-scope` | `users:manage` | `require_step_up`; **refuses (400) when `user_id` is the caller's own** (BACKLOG #1149). The account is read with its record checked against its integrity seal (BACKLOG #5520): 423 when the record fails it, with nothing of the row answered. What the 423 reports, and when a row read mid-write is not refused: *What an admin user read reports* below this table; 404 for an unknown user |
| `GET` | `/ad-group-map` | `users:manage` | `require` |
| `PUT` | `/ad-group-map` | `users:manage` | `require_step_up_action` (action `save_ends_own_sessions`) **only when the save would end the caller's own sessions**, else the session window (BACKLOG #3401) |
| `GET` | `/ad-group-scope-map` | `users:manage` | `require` |
| `PUT` | `/ad-group-scope-map` | `users:manage` | `require_step_up_action` (action `save_ends_own_sessions`) **only when the save would end the caller's own sessions**, else the session window (BACKLOG #3401) |

**What an admin user read reports (BACKLOG #5520).** At least these read each account with its whole
record checked against its integrity seal: `GET /users`, `GET /users/{user_id}/permissions`,
`PATCH /users/{user_id}`, `PUT /users/{user_id}/roles`, `POST /users/{user_id}/reset-password`,
`POST /users/{user_id}/reset-mfa`,
`GET /users/{user_id}/federated-identity`, `GET /users/{user_id}/channel-scope` and
`PUT /users/{user_id}/channel-scope`;
and in the web console (BACKLOG #5559) at least these. `GET /ui/users` answers 200 and lists a
failing account by its id alone; to a caller holding `users:manage` it links that account's
delete to `GET /ui/users/{user_id}/delete-confirm`, which, for a record its checked read refuses
with 423, shows a confirmation naming the id alone rather than the 423 this paragraph gives a
failing record. Where the id in its path is the caller's own, that page shows a note that the
caller cannot delete their own account, and no delete form.
`GET /ui/users/{user_id}`,
`GET /ui/users/{user_id}/federated-identity`, its unlink confirmation and
`POST /ui/users/{user_id}/channel-scope` answer 423 for a failing record. The console pages shown
after a password reset, a factor reset or an enrolment code has already been issued read the
account's name the same way; when the record fails its seal, they name the account by its id and
still show what was issued, rather than answering 423. A failure is reported
per account and rate-limited, in each engine process: only the first refusal of an account in
each report interval (`SEAL_FAILURE_REPORT_INTERVAL_SECONDS`, 300 seconds) logs a WARNING, writes
the `integrity.authority_seal_failed` audit row and raises the `integrity_drift` alert. A refusal
inside that interval, from any of these routes or any other reader of the same account in that
process, answers 423, lists the account as failed or, on the delete confirmation, shows its page,
and adds no row and no alert. Each engine
process sharing the store keeps its own interval, so each may report the same account once. The
interval holds only while the process still remembers the account: it remembers at most
`SEAL_FAILURE_TRACK_MAX` failing rows of every kind together, and past that it forgets the oldest,
so an account it forgot is reported again on its next refusal. A
record is refused only after two failing reads that name the same account, or when it fails
closed as this paragraph says below. One exception: a `users` row with a timestamp or counter cell
that does not parse is refused on the first read, with no re-read, on a store with or without an
integrity key, and a list read lists it as failing even when the row is restored before its check,
or leaves it out when its id cell is empty or not text (BACKLOG #5505). A `totp_recovery_codes` cell that does not parse as a JSON list reads as
holding no codes; on a store with an integrity key, one changed outside the store fails the
record's seal first. A check whose row is
deleted, renamed, rebound or re-keyed while it is read is unreported and read again by id, up to
three checks: one that then passes is served, or listed as it now reads, and one absent on a
re-read reads as gone, a 404 or left out of the list. **A row still there after every check raced
fails closed**: each of its checks failed, so it is reported and answered as a failing record, and
a writer with direct database access that keeps changing a tampered row's username, directory id
or federated pair cannot make it vanish from these reads. One that keeps changing the row's own
`id` still can: a re-read by the old id finds nothing, so the row reads as gone under that id,
unreported. Honest writes that race all three checks the same way would be a false alarm
too. **Two honest role writes to the account that commit across both of those reads
are still answered as a failing record and reported**, a false alarm the reads cannot tell from
tampering, because the role rows are read apart from the account's row. Since BACKLOG #5520,
`PUT /users/{user_id}/roles`, and the console's `POST /ui/users/{user_id}/roles` that calls it,
read the account this way before they write, so that false alarm there refuses the role change
with the 423 (the console answers a 423 page showing its text) and is reported as above. Before, a local
account's role write went ahead in that case, and a directory account's was refused 400: an
over-refusal, kept by decision d20261123T150929936-d70a0b. Where
`[auth].require_action_step_up` is on, the default, `PATCH /users/{user_id}` reads the account
after its gate has spent the single-use `admin_user_update` grant, so its 423 and its 404 cost that
proof, as the console's `POST /ui/users/{user_id}/update` does after its own gate. So does its 422
for a changed display name the name rule refuses (BACKLOG #5784), which the route checks against
the stored name after that read. `POST /users/{user_id}/reset-password` reads the account after
its gate has spent the single-use `admin_reset_password` grant, so its 423, its 404 and the 503 its
checked read answers for a Vault transit outage cost that proof too, as the same answers from
`POST /users/{user_id}/reset-mfa` cost its single-use `admin_reset_mfa` grant. Where it is off, the gate checks the step-up session window instead and spends nothing, so none of these
answers costs a proof. On a `vault_transit` store (ADR 0217), a record Vault transit cannot verify is
answered the same way as a failing record, but reported under
`integrity.authority_seal_unverifiable` and paged under its own capped subject, on an interval of
its own. A Vault transit Outage on any account these reads check answers 503 with `Retry-After`,
lists nothing, pages `authority-seal-transit` and writes no audit row.

A custom role save checks the role name (BACKLOG #5785) after its gate. Where
`[auth].require_action_step_up` is on, the default, and the save would end the caller's own
sessions, that gate has spent the single-use `save_ends_own_sessions` proof, so a refused name
costs it: on `PUT /roles/custom/{role_id}` the answer is a 422, and on the console's
`POST /ui/roles/custom/{role_id}/update` it is a 400 page re-rendering the form. The console's
proof is also spent on a form the request model refuses, such as a malformed permission id. Where
the setting is off, or the save ends none of the caller's own sessions, the gate checks the
step-up session window and spends nothing. The save reads the stored name only for a name the
rule refuses, to tell a re-sent stored name, which is exempt, from a new one. That read checks
no seal, so it calls no Vault transit and reports nothing; a name written outside the store is
exempt like any other, and the save re-seals the row as it always has.

#### Audit

| Method | Path | Permission | Gate |
|---|---|---|---|
| `GET` | `/audit` | `audit:read` | `require` |
| `GET` | `/audit/export` | `audit:export` | `require` — filtered CSV report (BACKLOG #170) |

#### Monitoring, status & diagnostics

| Method | Path | Permission | Gate |
|---|---|---|---|
| `GET` | `/security/posture` | `monitoring:read` | `require` |
| `GET` | `/channels` | `monitoring:read` | `require` |
| `GET` | `/connections` | `monitoring:read` | `require_monitoring_read` — `error` gated on `messages:view_summary` and masked; the `reveal=<connection name>` act also needs `messages:view_summary` (BACKLOG #2443) |
| `GET` | `/connections/{name}/metadata` | `monitoring:read` | `require` — per-channel for inbound; a shared outbound is barred to scoped users; a channel-scoped reader gets no `metadata` labels, which are operator free text that may name another connection, and `metadata_withheld: true`, so a null `metadata` there means "not shown"; nor an inbound's `settings.reply_from`, which names an outbound such a reader may not reach, so it is null with `reply_from_withheld: true` (BACKLOG #6638); credentials scrubbed unconditionally; `error` gated on `messages:view_summary` and masked; the `reveal=true` act also needs `messages:view_summary` (BACKLOG #2443) |
| `GET` | `/events` | `monitoring:read` | `require` — data rule: *Single-route data rules* below (BACKLOG #1151) |
| `GET` | `/connections/{name}/events` | `monitoring:read` | `require` |
| `GET` | `/stats` | `monitoring:read` | `require_monitoring_read` |
| `GET` | `/metrics` | `monitoring:read` | `require_monitoring_read` |
| `GET` | `/metrics/history` | `monitoring:read` | `require_monitoring_read` |
| `GET` | `/graph/edges` | `monitoring:read` | `require_monitoring_read` |
| `GET` | `/alerts/rules` | `monitoring:read` | `require` |
| `GET` | `/config/provenance` | `monitoring:read` | `require` |
| `GET` | `/status` | `monitoring:read` | `require_monitoring_read` — data rule: *Single-route data rules* below (BACKLOG #1151) |
| `GET` | `/cluster/status` | `monitoring:read` | `require` |
| `GET` | `/cluster/nodes` | `monitoring:read` | `require` |
| `GET` | `/dr/status` | `monitoring:read` | `require` |
| `GET` | `/service/status` | `monitoring:read` | `require` |
| `GET` | `/logging/level` | `monitoring:diagnose` | `require` |
| `PATCH` | `/logging/level` | `monitoring:diagnose` | `require_paced` (BACKLOG #287) |
| `POST` | `/statistics/reset` | `monitoring:diagnose` | `require_paced` — data rule: *Single-route data rules* below (BACKLOG #1151) |
| `POST` | `/status/integrity-check` | `monitoring:diagnose` | `require_paced` |
| `GET` | `/alerts/active` | `monitoring:diagnose` | `require` |
| `POST` | `/alerts/{alert_id}/ack` | `monitoring:diagnose` | `require_paced` — data rule: *Single-route data rules* below (BACKLOG #1151) |
| `POST` | `/alerts/{alert_id}/resolve` | `monitoring:diagnose` | `require_paced` — data rule: *Single-route data rules* below (BACKLOG #1151) |
| `POST` | `/alerts/{alert_id}/suspend` | `monitoring:diagnose` | `require_paced` — data rule: *Single-route data rules* below (BACKLOG #1151) |
| `POST` | `/alerts/{alert_id}/resume` | `monitoring:diagnose` | `require_paced` — data rule: *Single-route data rules* below (BACKLOG #1151) |
| `POST` | `/alerts/test-email` | `service:configure` | `require_paced` (BACKLOG #287) — operator test-send through the configured `[alerts]` email transport (BACKLOG #118); fires a live outbound SMTP dial, so it is admin-gated rather than `monitoring:diagnose`; sends a synthetic PHI-free event and returns no addresses; audited `alert_test_email` |
| `WS` | `/ws/stats` | `monitoring:read` | `authorize_ui_ws` first, when the web console is mounted: a same-origin browser, by session cookie. If that yields no identity, `authorize_ws`: `Origin` validated against `[api].ws_allowed_origins`, then the Authorization header only, no `?token=` fallback. Both run **before** `accept()`; the WebSocket note under the gate table has the detail |
| `GET` | `/service/identity` | `monitoring:read` | `require_service_cert` — **mTLS client certificate only**; PHI-fenced at app construction; writes a `service_cert_auth` audit row |

#### Connections, approvals, DR & config

| Method | Path | Permission | Gate |
|---|---|---|---|
| `POST` | `/connections/{name}/start` | `connections:control` | `require_paced` |
| `POST` | `/connections/{name}/stop` | `connections:control` | `require_paced` |
| `POST` | `/connections/{name}/restart` | `connections:control` | `require_paced` |
| `POST` | `/connections/{name}/test` | `connections:test` | `require_paced` — reachability probe; honors `[egress]`, sends no real data, audited |
| `POST` | `/connections/{name}/test-credential` | `connections:test` | `require_paced` |
| `POST` | `/connections/{name}/flag` | `config:deploy` | `require_paced` |
| `POST` | `/connections/{name}/purge` | `messages:purge` | `require_step_up_action` (action `connection_purge`, vault BACKLOG #2625) — may return **202 + `approval_id`** under dual control; data rule: *Single-route data rules* below (BACKLOG #1151) |
| `POST` | `/config/reload` | `config:deploy` | `require_step_up_action` (action `config_reload`, vault BACKLOG #2625; a `dry_run` takes it too, because the loader executes the config's Python either way) — the target dir must resolve within an allowed root (see below) |
| `GET` | `/approvals` | `approvals:approve` | `require` |
| `POST` | `/approvals/{approval_id}/approve` | `approvals:approve` | `require_step_up` — a fresh step-up, as the resolve asks (owner ruling 2026-10-13, #3241 R4); the requester can never approve their own request; data rule: *Single-route data rules* below (BACKLOG #1151) |
| `POST` | `/approvals/{approval_id}/reject` | `approvals:approve` | `require_paced` |
| `POST` | `/approvals/{approval_id}/resolve` | `approvals:approve` | `require_step_up` — records an `interrupted` release as `effects_applied` or `effects_not_applied`; never re-runs it, and the requester can never resolve their own request (BACKLOG #1562) |
| `GET` | `/approvals/executing` | `approvals:approve` | `require` — releases still claimed as `executing`, up to the store read's cap, with their claim owner and what an interrupt would judge of that owner now; params are not listed (BACKLOG #1562) |
| `POST` | `/approvals/{approval_id}/interrupt` | `approvals:approve` | `require_step_up` — moves a stranded `executing` release to `interrupted`, refused while its owner may be live; an owner with no heartbeat to read needs `attest_owner_stopped`; never runs the operation (BACKLOG #1562) |
| `POST` | `/cluster/stepdown` | `cluster:control` | `require_step_up` |
| `POST` | `/dr/activate` | `dr:operate` | `require_step_up` |
| `POST` | `/dr/release` | `dr:operate` | `require_step_up` |

#### Messages (PHI)

| Method | Path | Permission | Gate | Extra constraints |
|---|---|---|---|---|
| `GET` | `/messages` | `messages:read` | `require_phi_read` | per-property redaction; `messages:view_summary` unlocks `summary`/`error`/`metadata`; per-channel scope |
| `GET` | `/messages/search` | `messages:read` | `require_step_up` | explicit `enforce_phi_read_hop` + `enforce_phi_read_pacing` (a bulk-selecting GET) |
| `GET` | `/messages/export` | `messages:export` **+** `messages:view_raw` | `require_step_up_action` (action `message_export`, vault BACKLOG #2625) | one of the two-permission routes **on the JSON plane** (the console plane has its own — see the [`/ui` route map](#the-ui-console-plane-serve_uitrue)); explicit PHI-read hop + pacing; streams NDJSON, bypassing the response models; data rule: *Single-route data rules* below (BACKLOG #1151) |
| `POST` | `/messages/search` | `messages:read` | `require_step_up` | the needle-bearing sibling of the GET above (BACKLOG #1184): `content`/`field_value` travel in the BODY so they never reach a URL, access log or browser history. Same gate, same shared implementation, so the PHI-read hop and budget are charged identically |
| `POST` | `/messages/export` | `messages:export` **+** `messages:view_raw` | `require_step_up_action` (action `message_export`) | the needle-bearing sibling of the export GET (BACKLOG #1184); same two permissions, same fail-closed-on-either behaviour, same pre-stream audit — only the criteria's carrier differs; data rule: *Single-route data rules* below (BACKLOG #1151) |
| `GET` | `/messages/{message_id}` | `messages:view_raw` | `require_phi_read` | per-property redaction of the wrapper **and** each nested `OutboxInfo`/`EventInfo`; returns **no body** (BACKLOG #2345); `summary` and `metadata` come back display-masked unless the request passes `reveal_summary=true`, and the `message_view` audit row lists the properties returned complete in `revealed` (BACKLOG #2346); the error text (`error`, each `outbox[].last_error`, each `events[].detail`) comes back as a fixed `****` mask unless the request passes `reveal_errors=true`, a separate act, recorded in `revealed` as `error`, `outbox.last_error` and `events.detail` (BACKLOG #2436) |
| `GET` | `/messages/{message_id}/raw` | `messages:view_raw` | `require_phi_read` | the raw body, as its own act: writes a `message_body_view` audit row carrying a `surface`. An HTTP caller declares `harness`, `apiclient` or `api` (the default); the engine records `console` itself for the web console's in-process call, and the query parameter does not accept it (BACKLOG #2345) |
| `GET` | `/messages/{message_id}/attachments/{attachment_id}` | `messages:view_raw` | `require_phi_read` | raw attachment bytes, audited `attachment_download`; the handler's two 422 refusals (an undecodable stored value; SVG it cannot sanitize, which covers a document that is not an SVG but carries an SVG element, or an `svg` start tag in the head of SVG- or HTML-labelled bytes that are not markup, BACKLOG #3257) serve nothing and are audited `attachment_download_refused` with a `reason`; a request-validation 422 never reaches the handler and is not (BACKLOG #2387) |
| `GET` | `/messages/{message_id}/responses` | `messages:read` | `require_phi_read` | the reply **body** additionally needs `messages:view_raw` **and** `messages:view_summary`, enforced inline at the route; without either, `body` is null |
| `GET` | `/messages/{message_id}/outbound` | `messages:view_raw` + `messages:view_summary` | `require_phi_read` | the transformed outbound payload; one of the two-permission routes on the JSON plane, and it fails closed on either: a caller missing one gets 403 and an `auth.permission_denied` row. Owner ruling R18 makes this request the reveal act only for a `messages:view_summary` holder. Minting now refuses a custom role holding `messages:view_raw` alone, so this gate is the second line (ASVS 14.2.6, vault BACKLOG #1187) |
| `POST` | `/messages/{message_id}/replay` | `messages:replay` | `require_step_up` | per-channel scope |
| `POST` | `/messages/{message_id}/resend` | `messages:resend` | `require_step_up_action` (action `message_resend`, vault BACKLOG #2625) | per-channel access to **both** the origin's and the alternate outbound's channel |
| `POST` | `/messages/{message_id}/edit-resend` | `messages:edit` | `require_step_up_action` (action `message_edit_resend`, vault BACKLOG #2625) | implies `messages:view_raw`; the DIRECT `to` power-path additionally requires per-channel access to the alternate outbound's channel |
| `GET` | `/dead-letters` | `messages:read` | `require_phi_read` | per-property redaction; per-channel scope |
| `POST` | `/dead-letters/replay` | `messages:replay` | `require_step_up` | may return **202 + `approval_id`** under dual control; data rule: *Single-route data rules* below (BACKLOG #1151) |

#### Search presets & layered search (PHI)

| Method | Path | Permission | Gate | Extra constraints |
|---|---|---|---|---|
| `GET` | `/search/presets` | `messages:read` | `require` | **owner-scoped**: a caller sees only their OWN presets. Enforced on the identity's `user_id`, not on any client-supplied field, so the permission grants the FUNCTION and the row's owner grants the DATA (ASVS 8.1.1) |
| `POST` | `/search/presets` | `messages:read` | `require_step_up` | **owner-scoped**: a caller sees only their OWN presets. Enforced on the identity's `user_id`, not on any client-supplied field, so the permission grants the FUNCTION and the row's owner grants the DATA (ASVS 8.1.1) |
| `DELETE` | `/search/presets/{preset_id}` | `messages:read` | `require_paced` | paced since BACKLOG #287; **owner-scoped**: a caller sees only their OWN presets. Enforced on the identity's `user_id`, not on any client-supplied field, so the permission grants the FUNCTION and the row's owner grants the DATA (ASVS 8.1.1). A preset id belonging to another user is a miss, not a 403 -- ownership is part of the lookup |
| `GET` | `/search/layered` | `messages:read` | `require_step_up` | explicit `enforce_phi_read_hop` + `enforce_phi_read_pacing`; data rule: *Single-route data rules* below (BACKLOG #1151) |

#### Uploaded files (PHI at rest)

| Method | Path | Permission | Gate | Extra constraints |
|---|---|---|---|---|
| `POST` | `/uploads` | `files:upload` | `require_step_up` | stdlib multipart parse (no `python-multipart`) |
| `GET` | `/uploads` | `files:browse` | `require` | metadata only — no body, no summary; **owner-scoped** (ASVS 8.2.2) — the caller sees only the files they uploaded unless they hold `files:access_any`; **paged** `limit`/`offset` (50, 1..500 / 0..), the window applied AFTER the owner filter so a page's length can never encode another operator's file count |
| `GET` | `/uploads/{file_id}/messages` | `files:browse` | `require_step_up` | explicit `enforce_phi_read_hop` + `enforce_phi_read_pacing` (bulk decrypt + split); **owner-only** — another operator's file answers **404**, before the decrypt |
| `POST` | `/uploads/{file_id}/messages/search` | `files:browse` | `require_step_up` | the needle-bearing sibling of the browse GET (BACKLOG #1184); same owner-only 404 before the decrypt, same bulk PHI-read pacing |
| `POST` | `/uploads/{file_id}/resend` | `files:browse` **+** `messages:edit` | `require_step_up_action` (action `upload_resend`) | vault BACKLOG #2625: it injects a message, so `files:browse`, a read, is not enough alone; fails closed on either permission. Per-channel `can_access_channel` check on the target inbound (403) **and** an owner check on the source file (404). After the channel check, an acting username that is blank or has surrounding whitespace is refused 403 with `X-Refusal-Code: username_unusable` and an `upload.resend_reject` row, since it cannot label the injected message (BACKLOG #6589) |
| `DELETE` | `/uploads/{file_id}` | `files:delete` | `require_step_up` | destructive, audited; **owner-only** — another operator's file answers **404** and is never unlinked |

> **Object-level authorization for uploaded files (ASVS 8.2.2).** An uploaded file belongs to the
> **account** that uploaded it — `UploadedFileMeta.uploader_id`, which is `Identity.user_id` (an
> immutable `uuid4` hex), and *not* the username. A username is unique among live accounts but it is
> reusable: deleting a user frees the name and recreating it mints a different `user_id`, so a
> name-keyed rule would hand the recycled account the departed operator's files.
> `UploadedFileMeta.uploader` is retained as the **display/audit label** only. The per-uploader quota
> (ASVS 5.2.4) bills the same `uploader_id`, so ownership and the budget can never disagree about who
> a file belongs to.
>
> **Bound, and stated because the bound is the load-bearing part.** This closes local accounts and any
> AD account that goes through a MessageFoundry `delete_user`. It used **not** to close a
> `sAMAccountName` recycled in the directory *without* one: `_upsert_ad_user` resolved by username and
> minted a new `user_id` only when no mirror row survived, so on the default AD path the surviving row
> was adopted and **its `user_id` re-bound to the new principal**. BACKLOG #1471 closed that: an AD
> login now resolves its row by the directory's immutable identifier — the normalised `objectGUID`,
> stored in `users.directory_object_id` — as a federated login is identified by `(issuer, sub)`, and a
> principal whose identifier disagrees with the row holding its username is refused rather than handed
> that row. A recycled name gets a new account with a new `user_id`.
>
> **A directory that returns no immutable identifier signs nobody in (BACKLOG #2027).** It used to
> resolve by username, which left the recycle open on that path. A Windows SSO sign-in whose
> principal carries no `objectGUID` is now refused as `directory_object_id_missing`, and so are an
> AD step-up re-bind and `verify_mfa`'s directory check on a row with none; no such refusal counts
> toward the lockout. The re-bind binds the entry its search finds by the row's `objectGUID`, never
> by the name. Every lookup keyed on a row's `objectGUID` also treats an entry whose own
> `objectGUID` is absent, unreadable or another object's as no match, before it reads the entry's
> account state. The re-bind never binds the typed password as such an entry; like any unfound
> account, it still makes the timing-equalizing bind. The federated re-resolve, the IdP step-up,
> `verify_mfa`'s check and the reconciler read it as absent, so none of them takes another
> account's entry as this row's. The engine warns once per distinct cause -- the attribute absent,
> present in a shape it cannot read, or another object's -- so a site on that path learns why its
> sign-ins fail. The session reconciler asked about an id-less row with no federated binding by its
> name until BACKLOG #2434, so a directory that reissued the name answered for its new holder there.
> It now ends that row's sessions without a lookup. `verify_mfa` asked such a row by name too,
> until the rest of BACKLOG #2027 refused it.
>
> **Owner-only** is the whole rule: list, browse, resend and delete reach the caller's own files.
> `files:access_any` is the explicit cross-operator override, granted to **Administrator** only (it is
> the whole catalogue), never to Operator, and never mintable onto a custom role
> (`CUSTOM_ROLE_FORBIDDEN_PERMISSIONS`). The channel axis is deliberately **not** used here, and one
> of the two reasons originally given has since expired. The surviving reason decides it on its own:
> an uploaded file carries no channel, so a channel-scoped rule has nothing to match on and would
> deny every scoped operator their own file. The expired reason was that `Identity.allowed_channels`
> defaulted to `null` (= every channel), so such a rule would have protected nobody on a default
> install — BACKLOG #1152 flipped that default to deny, which changes nothing about the owner-only
> decision but does retire half of its stated justification. A denied by-id request answers **404** with the same body as a
> malformed or absent id; what makes the by-id routes non-enumerable is that a `file_id` is 128 bits
> of `secrets.token_hex(16)` and the listing no longer hands out another operator's — the denial is
> still distinguishable by timing and by its audit row. That denial is audited as `upload.denied` with
> the acting username, the acting `user_id`, the `file_id` and the operation — never the filename, the
> owner or any content. The id is there because the username is the value this rule exists to distrust:
> recycle a name and the actor column can no longer say which principal was refused, but the id can. The
> checks live in the **handler bodies**, not in the route gates, because the console invokes those
> same handlers over the seam and never runs their `Depends`. A sidecar with no `uploader_id` (a
> hand-placed one; `save()` refuses to write one) matches nobody and is reachable **only** by an
> override holder — fail closed. The age-based retention sweep stays owner-blind by design: it
> deletes by age, for every uploader.

#### Logs & AI

| Method | Path | Permission | Gate | Extra constraints |
|---|---|---|---|---|
| `GET` | `/logs/tail` | `logs:view` | `require_phi_read` | best-effort-redacted; writes a `logs_view` audit row |
| `POST` | `/ai/chat` | `ai:assist` | `require` | **not** paced; bounded by the central AI policy |

**PHI-egress route set.** Of the 152 route objects a default `create_app()` serves, **at least twenty-one**
can put PHI on the wire: the thirteen message/search rows above marked PHI (`/messages`, `/messages/{id}`,
`/messages/{id}/raw`, `/responses`, `/outbound`, `/attachments/{id}`, `/messages/search`, `/messages/export`,
`/search/layered`, the three `/search/presets` rows, `/dead-letters`), plus
`GET /uploads/{file_id}/messages`, `POST /uploads/{file_id}/resend` and `GET /logs/tail`, plus five
monitoring reads whose free-text field can carry a fragment the scrubber missed: `GET /events`,
`GET /connections/{name}/events`, `GET /alerts/active`, `GET /connections` and
`GET /connections/{name}/metadata` (BACKLOG #2443). Twelve of the first sixteen carry an explicit
PHI-read hop refusal + per-actor budget; the other four (`/search/presets` × 3 and
`POST /uploads/{id}/resend`) return no body content of their own. The five monitoring reads return
that field masked, and take the hop refusal and the budget only on their audited `reveal` act,
the one request that returns it whole.
*Corrected 2026-10-01:* this read **sixteen** and named none of the five, although PR 1856 had
already given the first three a `reveal` act.

**With the console served** (`serve_ui=True` — the deployed posture for a console-served instance) **at least thirteen more** emit PHI. **CAUTION: this is deliberately not a closed enumeration**, per CLAUDE.md §11: a fixed count is a liability that the next PHI-emitting route silently falsifies, and this one already was — it read "nine more" and omitted `POST /ui/messages/{id}/edit-resend`, whose `_reject` arm re-renders both the pristine body (from `core.get_message_body`, BACKLOG #2345) and the operator's edited `raw_value`. **The authority is the code, not this list:** a `/ui` route emits PHI if it renders a message body, and the ones that charge the per-actor read budget are those passing `phi=True` to `require_ui` / `require_ui_step_up` (`messagefoundry_webconsole/_auth.py`) **or** that reach `enforce_phi_read_pacing` some other way — a reused engine handler that paces in its own body (`search_messages` / `layered_search` / `browse_uploaded_file`), or a console route that charges it inline on a short-circuit render (BACKLOG #1025). Known today:
`GET /ui/messages`, `/ui/messages/{id}`, `/ui/messages/{id}/summary`, `/ui/messages/{id}/body`,
`/ui/messages/{id}/errors`, `/ui/messages/{id}/parse-tree`,
`/ui/messages/{id}/attachments/{id}`, `/ui/messages/{id}/edit`, `POST /ui/messages/{id}/edit-resend`,
`GET /ui/messages/search`, `/ui/messages/search/layered`, `/ui/dead-letters` and
`/ui/uploaded-logs/file/{file_id}` — all four charge the per-actor read budget (BACKLOG #1025): the reused engine handlers behind search, layered and uploaded-browse pace it in their own body, and #1025 additionally charges the two search routes' short-circuit renders (bare-form / no-preset) **inline**, since those return before the handler runs — the uploaded-browse route needs no extra charge (its handler paces every call and it has no short-circuit, so any second charge would double-count). Note
`GET /ui/messages/{message_id}/edit`: it renders the full message detail, so it requires
`messages:view_raw` **as well as** `messages:edit` and fails closed on either (BACKLOG #324). The
catalogue's "implies `messages:view_raw`" for `messages:edit` remains a **built-in-role convention,
not a minting rule** — `messages:edit` is not in `CUSTOM_ROLE_FORBIDDEN_PERMISSIONS`, so a custom role
holding it alone is still mintable; on a deploying instance that role would be refused the editor
rather than shown a body its permission set does not authorize.

#### The `/ui` console plane (`serve_ui=True`)

When the console is served, the `/ui` plane adds **130 routes + one `/ui/static` mount** (federation off,
the default — the three `/ui/oidc/*` routes, `GET`/`POST /ui/oidc/start` and `GET /ui/oidc/callback`,
and the IdP step-up start `POST /ui/reauth/oidc` are registered only when `[auth].oidc_enabled`). They are
functions too, and they gate on the **same 29-permission catalogue** through parallel wrappers —
`require_ui`, `require_ui_step_up`, `require_ui_reauth_only`, `require_ui_step_up_action`,
`require_ui_reauth_only_action` — but authenticate by the `SameSite=Strict` **session cookie**
rather than a bearer token, and refuse cross-site state changes on `Sec-Fetch-Site`/`Origin`.
**Route → permission map (`/ui` plane).** 119 of the 130 carry a gate. The 11 that do not are the
sign-in, sign-out, re-auth and second-factor entry points and the CSP report sink, listed after the table. Where the console is served it is the
*sole* operator UI, so ~20 of these have no JSON counterpart from which their authorization could be
inferred — `POST /ui/connections/bulk-control`, `POST /ui/connections/purge-bulk`, the
`/ui/statistics/reset-*` pair, the three `/ui/dead-letters/*/replay` variants,
`GET /ui/messages/{message_id}/parse-tree`, `GET /ui/messages/{message_id}/edit`,
`GET /ui/uploaded-logs/file/{file_id}` and the three `/ui/account/webauthn/*` routes among them.

**A `/ui` route that reads or changes engine data calls the engine's handler for it in-process,
so it carries the same data rule as that handler's JSON route (BACKLOG #1151).** At least
these do: the dashboard (`/ui`, `/ui/connections`), connection start, stop, restart, bulk control
and flag, the message list, search and by-id pages, single-message replay and resend, and the
dead-letter, alerts, events and monitoring pages. *Single-route data rules* below names more, and
the console routes with a rule of their own.

| Method | Path | Permission | Gate |
|---|---|---|---|
| `GET` | `/ui` | `monitoring:read` | `require_ui` |
| `GET` | `/ui/account` | *(authenticated session only)* | `require_ui` |
| `GET` | `/ui/account/mfa/confirm` | *(authenticated session only)* | `require_ui_reauth_only` |
| `POST` | `/ui/account/mfa/disable` | *(authenticated session only)* | `require_ui_step_up_action` |
| `POST` | `/ui/account/mfa/enroll` | *(authenticated session only)* | `require_ui_reauth_only_action` |
| `POST` | `/ui/account/mfa/verify` | *(authenticated session only)* | `require_ui_reauth_only_action` |
| `GET` | `/ui/account/notify-address` | *(authenticated session only)* | `require_ui` |
| `POST` | `/ui/account/notify-address` | *(authenticated session only)* | `require_ui` |
| `GET` | `/ui/account/password` | *(authenticated session only)* | `require_ui` |
| `POST` | `/ui/account/password` | *(authenticated session only)* | `require_ui` |
| `GET` | `/ui/account/sessions` | *(authenticated session only)* | `require_ui` |
| `POST` | `/ui/account/sessions/revoke-others` | *(authenticated session only)* | `require_ui_reauth_only_action`; a pending session is refused: one with a factor is sent to `/ui/reauth`, which asks for its code first (BACKLOG #1951), one with no factor under `[security].require_mfa` to the enrolment page (BACKLOG #1149) |
| `POST` | `/ui/account/sessions/{session_id}/revoke` | *(authenticated session only)* | `require_ui_reauth_only_action`; a pending session is refused as on the row above (BACKLOG #1149) |
| `POST` | `/ui/account/webauthn/enroll` | *(authenticated session only)* | `require_ui_reauth_only_action` |
| `POST` | `/ui/account/webauthn/verify` | *(authenticated session only)* | `require_ui_reauth_only` |
| `POST` | `/ui/account/webauthn/{credential_id_hash}/delete` | *(authenticated session only)* | `require_ui_step_up_action` |
| `GET` | `/ui/ad-groups` | `users:manage` | `require_ui_step_up` |
| `POST` | `/ui/ad-groups/map` | `users:manage` | `require_ui_step_up_when_own_sessions_end` (action `save_ends_own_sessions` only when the save would end the caller's own sessions, else the window; BACKLOG #3401) |
| `POST` | `/ui/ad-groups/scope-map` | `users:manage` | `require_ui_step_up_when_own_sessions_end` (action `save_ends_own_sessions` only when the save would end the caller's own sessions, else the window; BACKLOG #3401) |
| `GET` | `/ui/alerts` | `monitoring:read`**+**`monitoring:diagnose` | `require_ui` |
| `GET` | `/ui/alerts/{alert_id}/reason` | `monitoring:read`**+**`monitoring:diagnose`**+**`messages:view_summary` | `require_ui` |
| `POST` | `/ui/alerts/{alert_id}/ack` | `monitoring:diagnose` | `require_ui` |
| `POST` | `/ui/alerts/{alert_id}/resolve` | `monitoring:diagnose` | `require_ui` |
| `POST` | `/ui/alerts/{alert_id}/resume` | `monitoring:diagnose` | `require_ui` |
| `POST` | `/ui/alerts/{alert_id}/suspend` | `monitoring:diagnose` | `require_ui` — data rule: *Single-route data rules* below (BACKLOG #1151) |
| `GET` | `/ui/approvals` | `approvals:approve` | `require_ui` |
| `POST` | `/ui/approvals/{approval_id}/approve` | `approvals:approve` | `require_ui_step_up` — the fresh step-up the JSON approve asks for (#3241 R4); a stale window lands back on the page to approve again; the requester can never approve their own request |
| `POST` | `/ui/approvals/{approval_id}/reject` | `approvals:approve` | `require_ui` |
| `POST` | `/ui/approvals/{approval_id}/resolve/{outcome}` | `approvals:approve` | `require_ui_step_up` — the fresh step-up the JSON resolve asks for; the requester can never resolve their own request (BACKLOG #2460) |
| `GET` | `/ui/audit` | `audit:read` | `require_ui` |
| `GET` | `/ui/audit/export` | `audit:export` | `require_ui` |
| `GET` | `/ui/cluster` | `monitoring:read` | `require_ui` |
| `POST` | `/ui/cluster/force-stepdown` | `cluster:control` | `require_ui_step_up` |
| `GET` | `/ui/cluster/force-stepdown-confirm` | `cluster:control`**+**`monitoring:read` | `require_ui_step_up` |
| `GET` | `/ui/cluster/live` | `monitoring:read` | `require_ui` |
| `POST` | `/ui/cluster/stepdown` | `cluster:control` | `require_ui_step_up` |
| `GET` | `/ui/cluster/stepdown-confirm` | `cluster:control`**+**`monitoring:read` | `require_ui_step_up` |
| `GET` | `/ui/config` | `monitoring:read` | `require_ui` |
| `POST` | `/ui/config/reload` | `config:deploy` | `require_ui_step_up_action` |
| `GET` | `/ui/connection/{name}` | `monitoring:read` | `require_ui` — data rule: *Single-route data rules* below (BACKLOG #1151) |
| `GET` | `/ui/connection/{name}/events/{event_id}/reason` | `monitoring:read`**+**`messages:view_summary` | `require_ui` — data rule: *Single-route data rules* below (BACKLOG #1151) |
| `GET` | `/ui/connections` | `monitoring:read` | `require_ui` |
| `POST` | `/ui/connections/bulk-control` | `connections:control` | `require_ui` |
| `POST` | `/ui/connections/purge-bulk` | `messages:purge` | `require_ui_step_up_action` |
| `GET` | `/ui/connections/purge-confirm` | `messages:purge` | `require_ui_step_up_action` |
| `POST` | `/ui/connections/{name}/flag` | `config:deploy` | `require_ui` |
| `POST` | `/ui/connections/{name}/purge/{scope}` | `messages:purge` | `require_ui_step_up_action` |
| `POST` | `/ui/connections/{name}/restart` | `connections:control` | `require_ui` |
| `POST` | `/ui/connections/{name}/start` | `connections:control` | `require_ui` |
| `POST` | `/ui/connections/{name}/stop` | `connections:control` | `require_ui` |
| `GET` | `/ui/dead-letters` | `messages:read` | `require_ui` |
| `POST` | `/ui/dead-letters/replay-all` | `messages:replay` | `require_ui_step_up` |
| `POST` | `/ui/dead-letters/{channel_id}/replay` | `messages:replay` | `require_ui_step_up` |
| `POST` | `/ui/dead-letters/{channel_id}/{destination_name}/replay` | `messages:replay` | `require_ui_step_up` |
| `POST` | `/ui/dr/activate` | `dr:operate` | `require_ui_step_up` |
| `POST` | `/ui/dr/release` | `dr:operate` | `require_ui_step_up` |
| `GET` | `/ui/events` | `monitoring:read` | `require_ui` |
| `GET` | `/ui/events/{event_id}/reason` | `monitoring:read`**+**`messages:view_summary` | `require_ui` |
| `GET` | `/ui/messages` | `messages:read` | `require_ui` |
| `GET` | `/ui/messages/search` | `messages:read` | `require_ui_step_up` |
| `GET` | `/ui/messages/search/layered` | `messages:read` | `require_ui_step_up` |
| `POST` | `/ui/messages/search/run` | `messages:read` | `require_ui_step_up` |
| `POST` | `/ui/messages/search/presets` | `messages:read` | `require_ui_step_up` |
| `POST` | `/ui/messages/search/presets/{preset_id}/delete` | `messages:read` | `require_ui` |
| `GET` | `/ui/messages/{message_id}` | `messages:view_raw` | `require_ui` |
| `GET` | `/ui/messages/{message_id}/attachments/{attachment_id}` | `messages:view_raw` | `require_ui` |
| `GET` | `/ui/messages/{message_id}/body` | `messages:view_raw` | `require_ui` |
| `GET` | `/ui/messages/{message_id}/edit` | `messages:edit`**+**`messages:view_raw` | `require_ui_step_up_action` |
| `GET` | `/ui/messages/{message_id}/errors` | `messages:view_raw` | `require_ui` |
| `POST` | `/ui/messages/{message_id}/edit-resend` | `messages:edit`**+**`messages:view_raw` | `require_ui_step_up_action` |
| `GET` | `/ui/messages/{message_id}/parse-tree` | `messages:view_raw` | `require_ui` |
| `GET` | `/ui/messages/{message_id}/resend-confirm` | `messages:resend` | `require_ui` |
| `GET` | `/ui/messages/{message_id}/resend-done` | `messages:resend` | `require_ui` — data rule: *Single-route data rules* below (BACKLOG #1151) |
| `POST` | `/ui/messages/{message_id}/replay` | `messages:replay` | `require_ui_step_up` |
| `POST` | `/ui/messages/{message_id}/resend` | `messages:resend` | `require_ui_step_up_action` |
| `GET` | `/ui/messages/{message_id}/summary` | `messages:view_raw` | `require_ui` |
| `GET` | `/ui/monitoring` | `monitoring:read` | `require_ui` |
| `GET` | `/ui/monitoring/live` | `monitoring:read` | `require_ui` |
| `GET` | `/ui/nav-status` | `monitoring:read` | `require_ui` |
| `GET` | `/ui/roles` | `users:read` | `require_ui` |
| `GET` | `/ui/session-status` | *(none — authenticated, no permission)* | `require_ui` |
| `POST` | `/ui/roles/custom` | `users:manage` | `require_ui_step_up` |
| `POST` | `/ui/roles/custom/{role_id}/delete` | `users:manage` | `require_ui_step_up_when_own_sessions_end` (action `save_ends_own_sessions` only when the save would end the caller's own sessions, else the window; BACKLOG #3401) |
| `POST` | `/ui/roles/custom/{role_id}/update` | `users:manage` | `require_ui_step_up_when_own_sessions_end` (action `save_ends_own_sessions` only when the save would end the caller's own sessions, else the window; BACKLOG #3401) |
| `GET` | `/ui/roles/new` | `users:manage` | `require_ui_step_up` |
| `GET` | `/ui/roles/{role_id}/edit` | `users:manage` | `require_ui_step_up` |
| `GET` | `/ui/security-events` | *(authenticated session only)* | `require_ui` |
| `POST` | `/ui/statistics/reset` | `monitoring:diagnose` | `require_ui` |
| `POST` | `/ui/statistics/reset-many` | `monitoring:diagnose` | `require_ui` |
| `POST` | `/ui/statistics/reset-one` | `monitoring:diagnose` | `require_ui` |
| `GET` | `/ui/status` | `monitoring:read` | `require_ui` |
| `POST` | `/ui/status/integrity-check` | `monitoring:diagnose` | `require_ui` |
| `GET` | `/ui/uploaded-logs` | `files:browse` | `require_ui` |
| `GET` | `/ui/uploaded-logs/file/{file_id}` | `files:browse` | `require_ui_step_up` |
| `POST` | `/ui/uploaded-logs/file/{file_id}/filter` | `files:browse` | `require_ui_step_up` |
| `POST` | `/ui/uploaded-logs/file/{file_id}/delete` | `files:delete` | `require_ui_step_up` |
| `GET` | `/ui/uploaded-logs/file/{file_id}/delete-confirm` | `files:delete` | `require_ui` |
| `POST` | `/ui/uploaded-logs/file/{file_id}/resend` | `files:browse`**+**`messages:edit` | `require_ui_step_up_action` |
| `GET` | `/ui/uploaded-logs/file/{file_id}/resend-confirm` | `files:browse`**+**`messages:edit` | `require_ui_step_up_action` |
| `POST` | `/ui/uploaded-logs/upload` | `files:upload` | `require_ui_step_up` |
| `GET` | `/ui/uploaded-logs/upload-form` | `files:upload` | `require_ui_step_up` |
| `GET` | `/ui/users` | `users:read` | `require_ui` |
| `POST` | `/ui/users` | `users:manage` | `require_ui_step_up` |
| `GET` | `/ui/users/new` | `users:manage` | `require_ui_step_up` |
| `GET` | `/ui/users/{user_id}` | `users:manage` | `require_ui_step_up` |
| `POST` | `/ui/users/{user_id}/channel-scope` | `users:manage` | `require_ui_step_up` |
| `POST` | `/ui/users/{user_id}/delete` | `users:manage` | `require_ui_step_up` |
| `GET` | `/ui/users/{user_id}/delete-confirm` | `users:manage` | `require_ui_step_up`; see *What an admin user read reports* (BACKLOG #5559) |
| `GET` | `/ui/users/{user_id}/federated-identity` | `users:manage` | `require_ui_step_up` |
| `POST` | `/ui/users/{user_id}/federated-identity/link` | `users:manage` | `require_ui_step_up_action` (action `admin_federated_identity`) |
| `POST` | `/ui/users/{user_id}/federated-identity/unlink` | `users:manage` | `require_ui_step_up_action` (action `admin_federated_identity`) |
| `GET` | `/ui/users/{user_id}/federated-identity/unlink-confirm` | `users:manage` | `require_ui_step_up` |
| `POST` | `/ui/users/{user_id}/reset-mfa` | `users:manage` | `require_ui_step_up_action` (action `admin_reset_mfa`) |
| `POST` | `/ui/users/{user_id}/enrolment-code` | `users:manage` | `require_ui_step_up_action` (action `admin_enrolment_code_issue`); shows the code once (ADR 0207) |
| `POST` | `/ui/users/{user_id}/enrolment-code/revoke` | `users:manage` | `require_ui_step_up_action` (action `admin_enrolment_code_revoke`) |
| `POST` | `/ui/users/{user_id}/reset-password` | `users:manage` | `require_ui_step_up_action` (action `admin_reset_password`) |
| `POST` | `/ui/users/{user_id}/revoke-sessions` | `users:manage` | `require_ui_step_up` |
| `POST` | `/ui/users/{user_id}/roles` | `users:manage` | `require_ui_step_up` |
| `POST` | `/ui/users/{user_id}/update` | `users:manage` | `require_ui_step_up_action` (action `admin_user_update`) |

**The two-permission `/ui` routes**, each failing closed on either permission:

- `GET /ui/alerts` requires **both** `monitoring:read` and `monitoring:diagnose` — the page renders
  the active-alert census next to the diagnose-only controls.
- `GET /ui/messages/{message_id}/edit` and `POST /ui/messages/{message_id}/edit-resend` require
  **both** `messages:edit` and `messages:view_raw` (BACKLOG #324) — the editor *displays* the body it
  edits (the textarea, plus the pristine `data-original` copy behind Revert), and the POST's rejection
  arm re-renders that pristine copy. Reading the body is part of what the editor exercises, not an
  adjacent capability, so the read permission is required outright rather than implied.
- `GET /ui/cluster/stepdown-confirm` and `GET /ui/cluster/force-stepdown-confirm` require **both**
  `cluster:control` and `monitoring:read` (BACKLOG #1495). Each confirm page re-reads cluster
  membership through the `monitoring:read` handlers before it offers the stepdown, so that read is
  authorized outright rather than implied by the one role that holds `cluster:control`.
- `GET /ui/events/{event_id}/reason` and `GET /ui/connection/{name}/events/{event_id}/reason`
  require **both** `monitoring:read` and `messages:view_summary`, and
  `GET /ui/alerts/{alert_id}/reason` requires all **three** of `monitoring:read`,
  `monitoring:diagnose` and `messages:view_summary` (BACKLOG #2443). Each re-renders its page with
  ONE event's or alert's reason unmasked. The monitoring permission renders the page, and
  `messages:view_summary` unlocks the reason. Each also passes `phi=True`, so it charges the
  per-actor PHI-read budget and takes the serve-hop refusal. It fails closed on any one of them.

Rows showing *(authenticated session only)* carry no permission: they are the caller's **own**
account surface (`/ui/account*`, `/ui/security-events`), authorized by session ownership rather than
by an RBAC grant — the same basis as the JSON `/me/*` routes.

**Unauthenticated `/ui` routes (11).** `GET`/`POST /ui/login`, `POST /ui/login/passkey` (the
passkey sign-in's begin leg, which charges the sign-in window first; ADR 0197 Amendment A),
`POST /ui/logout`, `GET /ui/sso`,
`POST /ui/csp-report`, `GET`/`POST /ui/reauth`, `POST /ui/reauth/webauthn` and `GET`/`POST /ui/mfa`
(plus `GET`/`POST /ui/oidc/start`, `GET /ui/oidc/callback` and the IdP step-up start
`POST /ui/reauth/oidc` when federation is enabled). The three `/ui/reauth*` routes, four with
federation on, authenticate the session cookie **manually** rather than through `require_ui`,
because a gate that demanded a fresh step-up to *perform* a step-up would deadlock. The two
`/ui/mfa` routes (ASVS 6.3.3) are the same shape for the same reason: `require_ui` 303s every
MFA-pending session **to** `/ui/mfa`, so gating that page would redirect it to itself. Both
re-implement the gate's checks by hand, in the gate's order (`must_change` before the second
factor), with one exception: a must-change session that still owes a factor it has enrolled stays on
`/ui/mfa`, because the password page refuses it until then (BACKLOG #1954). `POST /ui/reauth/webauthn`
makes the same exception, since for a passkey-only account it is the only way to prove that factor.
`GET`/`POST /ui/reauth` make a second one: a must-change session whose account must enrol TOTP
first passes, so it can re-prove its password to reach the enrolment (ADR 0197 Amendment A).
`/ui/mfa` passes such a session too. With no factor to prove, its GET sends it to the enrolment
page (a session whose passkey is already proven gets there through `/ui`). Its POST charges one
per-actor ceremony attempt and refuses any code with a 400, because the account holds no TOTP to
check it against.
"Unauthenticated" here means "carries no `Depends` gate", not "open". Six of them act with no
session cookie at all, by design: the two `/ui/login` routes and `GET /ui/sso` start a session,
`POST /ui/login/passkey` stages the passkey sign-in's challenge before one exists,
`POST /ui/csp-report` is the browser's report sink, and `POST /ui/logout` answers a caller with no
session by sending it to the sign-in page. With federation on, the two `/ui/oidc/start` routes and
`GET /ui/oidc/callback` join them. Each of the others reads the session cookie by hand, and with no
live session it acts on nothing and sends the browser to sign in (`POST /ui/reauth/webauthn`
answers 401). `GET /ui/reauth` checks its `next` before the cookie, so an unregistered `next` goes
to `/ui` first.

The `/ui/static` **mount** is the eleventh unauthenticated served path, and it is not a route at all:
`StaticFiles` serves it with **no gate whatsoever** — no session, no permission, not even the 503
fail-closed arm that `GET /ui` returns when no `AuthService` is attached. It carries only the console's
own versioned CSS/JS — no PHI, no account state, no engine data — and it is still subject to the
pre-routing client-network deny. It is the only mount the app registers; a second one carrying anything
else would need its own authorization rule stated here.

**Behavioural differences from the JSON plane**, stated rather than assumed away:

1. `require_ui_step_up` answers a stale session with a **303 to `/ui/reauth`** instead of a 403 the
   browser cannot act on. The page names the action, and after the re-authentication it
   auto-submits a body-less action **only when a step-up gate issued that continuation to this
   session**, once; any other `next` ends on a page saying nothing ran (vault BACKLOG #2764,
   [ADR 0065](adr/0065-web-ops-dashboard.md) amendment of 2026-10-06). An unlock page (a confirm
   page or the editor) follows the same rule for its action-bound grant: the re-auth mints it only
   when a gate issued that page to this session, once. A crafted `/ui/reauth?next=<unlock page>`
   mints nothing. A password re-auth then ends on the page saying nothing ran; a federated one
   lands on the console's landing page (owner ruling 2026-10-13, #3241 R3). A link opened from
   outside the browser issues nothing when the browser sends `Sec-Fetch-Site: none`. **A browser
   that sends no Fetch Metadata is judged only by the origin check, which accepts a top-level GET,
   so there a crafted link to the page itself still issues it and the re-auth mints the grant.**
   The operator must still confirm on the page. "Once" holds when two re-auths race one issue:
   each leg takes the issue in one synchronous step, with no await between its read and its take,
   right before the leg's re-proof awaits, so the second finds nothing and mints nothing. A
   federated flow mints only while it still holds its issue; the ADR 0065 change cited below
   says when it does not. A re-auth that fails, a refused IdP prompt included, gives it back
   for the retry, which continues only while the issue has not lapsed (vault BACKLOG #3241,
   added items 7 and 9; [ADR 0065](adr/0065-web-ops-dashboard.md) change of 2026-11-05). Auto-retry actions and action-bound unlock pages each have their own per-session
   cap of issues, so one kind cannot evict the other (added item 8). `GET /ui/reauth` toward an
   action-bound unlock page this session was not issued shows a link to the page, not a password
   form, so a bookmarked or typed link costs one re-auth rather than two: following the link is a
   same-origin navigation, whose refusal issues the page (added item 2). The link reaches only a
   registered unlock page, which still asks for the re-auth and its confirm.
2. **The `/ui` write path charges the per-actor admin-write floor in `require_ui` itself**, because
   the console calls the JSON handlers in-process and their pacing `Depends` never runs (see *The
   `/ui` write path is paced* under [Anti-automation](#admin-password-reset-wp-l3-12-asvs-646)).
   It draws the same bucket, and its 429 carries the same `Retry-After` the JSON floor sends.
3. **The uploaded-logs resend-confirm GET is no longer weaker than its JSON equivalent (BACKLOG
   #1822).** `GET /ui/uploaded-logs/file/{file_id}/resend-confirm` was made `require_ui_step_up`, like
   the permission-equivalent JSON browse route, and since owner ruling 2026-10-13 (#3241 R2) it
   holds the `upload_resend` proof without spending it. The one weaker uploaded-logs GET left is
   `GET /ui/uploaded-logs`, under item 5, and the set of record is `_UI_WEAKER_THAN_JSON_EQUIVALENT`,
   not this prose.

   **It was plain `require_ui` on a claim that turned out to be false.** BACKLOG #1227 held that the
   page *could not* be gated because it is the re-auth continuation, so a gate there would bounce the
   operator back to `/ui/reauth` indefinitely. It does not bounce: `/ui/reauth` refreshes the window
   before it redirects back, so the gated page renders. `GET /ui/uploaded-logs/upload-form` already
   showed this, and the stepdown and purge confirm pages are gated continuations of the same kind.
   The one real difference from the upload form is that this page's selection (`index`, `to`) rides
   the query. A gate's default continuation is the bare path, which would come back as a 422 with the
   selection gone, so the page maps its re-auth to its own full URL, as the resend POST behind it
   does. `test_resend_confirm_is_step_up_gated_and_reauth_returns_to_it_once` drives that sequence.

   The same false claim sat on `GET /ui/messages/{message_id}/resend-confirm`, which stays plain
   `require_ui` for a different reason. No JSON route with the same method and permission carries a
   step-up, and the page reads nothing: it echoes the operator's own query. The POST behind it is the
   step-up-gated act.

   **Both uploaded-logs WRITE divergences are closed**, and are recorded here because the reasoning
   that kept one of them open is worth not re-deriving. `POST /ui/uploaded-logs/file/{file_id}/resend`
   became `require_ui_step_up` in BACKLOG #1227, reached through a body-less confirm step carrying its
   two parameters in the query, and `require_ui_step_up_action` with `messages:edit` beside
   `files:browse` in vault BACKLOG #2625, as its JSON twin is. `POST /ui/uploaded-logs/upload` became `require_ui_step_up` in BACKLOG
   #1739, matching `POST /uploads`, so a PHI-at-rest write is no longer gated on `files:upload` alone
   on this plane; its re-auth continuation is the unlock form at `GET /ui/uploaded-logs/upload-form`,
   and the multipart body is **lost** across that redirect so the operator re-picks the file — the
   same behaviour `POST /ui/users` has with a typed password. **That body loss was the stated reason
   the route carried no step-up, and it was never a reason:** it is the designed behaviour of the
   unlock primitive, and the claim beside it — that browsing PHI is the gated surface — did not cover
   an upload, which *writes* PHI at rest. The form sits on its own path because an unlock action may
   not name a path that also serves `POST`; a GET-redirect into a state-changing POST is an open-POST
   gadget.
4. **The ADR 0092 PHI-read hop refusal applies on the `/ui` browse routes, and it refuses LATER than
   its JSON twin (BACKLOG #1738).** `require_ui` calls `enforce_phi_read_hop` on its `phi=True` arm,
   so every console gate that sets `phi=True` takes it: `require_ui(..., phi=True)` directly, and
   `require_ui_step_up(..., phi=True)` by forwarding. That is `GET /ui/messages`,
   `/ui/messages/{message_id}`, `/ui/messages/{message_id}/summary`,
   `/ui/messages/{message_id}/body`, `/ui/messages/{message_id}/errors`,
   `/ui/messages/{message_id}/parse-tree`,
   `/ui/messages/{message_id}/attachments/{attachment_id}`, `/ui/dead-letters`, the three reason
   reveals (`/ui/events/{event_id}/reason`, `/ui/connection/{name}/events/{event_id}/reason`,
   `/ui/alerts/{alert_id}/reason`, BACKLOG #2443) and the edit pair
   (`GET /ui/messages/{message_id}/edit`, `POST /ui/messages/{message_id}/edit-resend`) — at least
   those; the set is whichever console gates pass `phi=True`, not a fixed list. Before this, those
   routes charged the per-actor budget and nothing else, so a production-PHI instance on an unproven
   serve hop would have refused a JSON PHI read and served the same body through `/ui` on first
   deployment.
   **The ORDER differs from the JSON plane on purpose.** `require_phi_read` refuses **before** any
   identity work; `require_ui` refuses **after** it, below the session check and the permission loop.
   A browser with no session has to get its 303 to the login page, and refusing first would answer an
   unauthenticated `GET /ui/messages` with a 403 naming the instance's serve-hop posture. The JSON
   plane has no such disclosure to trade away — it answers 401 either way — so it takes the cheaper
   check first. Inside the `phi` arm the refusal runs **before** the budget, so a read this instance
   will not serve never spends the actor's quota.
   Where a console route reaches a JSON handler that calls `enforce_phi_read_hop(request)` inline
   (search, export, uploads-browse, layered), that refusal carries over as it always did.
   **It is charged in the GATE, so it refuses `GET /ui/messages?defer=1` too** — the pre-filled
   form-only landing, which returns above `core.list_messages` and emits no body. That is fail-closed
   and deliberate: an instance that will not serve a body has nothing to offer that form. The
   content-search routes' own bare-form renders are NOT refused, because they pass no gate-level
   `phi=` (BACKLOG #1025) and short-circuit above the handler that would refuse. Neither render puts
   PHI on the wire, so the asymmetry costs no confidentiality; it is recorded here because a reader
   comparing the two surfaces will otherwise find it and read it as drift.
5. **Five further console routes are weaker than a permission-equivalent JSON route**, each for a
   stated reason: `GET /ui/uploaded-logs` is plain `require_ui` — it mirrors `GET /uploads` (also
   plain `require`), a metadata-only listing, not the step-up'd `GET /uploads/{file_id}/messages`;
   `POST /ui/connections/{name}/flag` mirrors `POST /connections/{name}/flag` (`require_paced` — a
   deploy-flag toggle, not `POST /config/reload`'s step-up'd deploy); and
   `POST /ui/messages/search/presets/{preset_id}/delete` mirrors
   `DELETE /search/presets/{preset_id}` (`require_paced`, a floor `require_ui` charges too), deleting
   a saved query, not PHI. It is flagged because `POST /search/presets`, same method and
   permission, carries `require_step_up`. The other is
   `POST /ui/approvals/{approval_id}/reject` (BACKLOG #1982), which mirrors
   `POST /approvals/{approval_id}/reject` (`require_paced`, a floor `require_ui` charges too). It is
   flagged because the JSON approve and resolve, same method and permission, carry
   `require_step_up`; a reject runs nothing. The console's approve (owner ruling 2026-10-13, #3241
   R4) and resolve (BACKLOG #2460) take `require_ui_step_up`, so that step-up is not missing from
   them.

Differences 4 and 5 are derived and pinned: a `/ui` route that is weaker than **any** JSON route holding
the same permission set on the same method reds CI until it is listed here.

> **Per-channel scoping (DLQ-SCOPE), and it DENIES BY DEFAULT (BACKLOG #1152, ASVS 8.2.2).**
> Operational permissions are confined to a set of connections per user via `users.channel_scope`
> (`PUT /users/{id}/channel-scope`). A new non-administrator is granted **no channel** — `create_user`
> writes no scope, and an absent scope denies — so `messages:read/view_raw/replay`, dead-letter
> list/replay and `connections:control` reach nothing until somebody grants a channel. Out-of-scope
> message access returns 404 to avoid leaking existence; connection control returns 403; denials are
> audited `auth.channel_denied`. All-channels survives as a grant somebody typed: the `*` token in the
> scope list (`{"channels": ["*"]}`). Sending `{"channels": null}` **clears** the scope and therefore
> denies — it is not the wide value it was before #1152.
>
> **Administrators are always all-channels**, by role, which is what keeps the first operator of a
> fresh install from locking themselves out of their own console. A non-administrator with an empty
> scope sees an empty console, and the landing page says so in a sentence rather than leaving it to
> read as broken RBAC; that is deliberately a page banner and not a start-time refusal, which would
> make a fresh single-operator install unbootable for the same condition. A channel-scoped user
> **cannot purge any outbound** (*Single-route data rules* below). **AD users** inherit
> their scope from the `ad_group_scope_map` (`GET/PUT /ad-group-scope-map`; channel `*` = all; a
> group is keyed by its full DN only, as the [AD-group to role map](#ad-group--role-mapping) says): on
> login the group-derived scope is persisted — a wildcard row persists the explicit `["*"]` grant —
> and stale sessions revoked. When no mapped group matches, the AD login sync withdraws the stored
> scope to NULL, which denies, and revokes the user's other sessions (BACKLOG #1927). It keeps a
> scope an administrator set, and a scope that already denies. A matching group still overwrites
> any scope, an administrator's included, and that scope then counts as the directory's. A scope
> with no recorded writer counts as the directory's too. So on a database older than #1927, an
> administrator's scope on an AD account would be withdrawn at that user's next unmatched login.
>
> **Saving over a directory scope needs explicit intent (BACKLOG #2098).** Any administrator write
> marks the scope manual, and the login sync never withdraws a manual scope. So when the stored
> source is `ad`, `PUT /users/{id}/channel-scope` answers **409** unless the body carries
> `"expected_source": "ad"`. When `expected_source` is sent, it must match the stored source
> (`ad` or `manual`), or the write answers 409. The write is a compare-and-set on the source it
> read, on all three store backends, so an AD sign-in that changes the source before the write
> lands also gets a 409 rather than being silently overwritten. The compare is on the source only:
> a write that sent `expected_source: "ad"` replaces a directory scope a sign-in rewrote meanwhile,
> which is the takeover it asked for. A client that omits the field on a
> scope the directory does not own is unaffected. **An AD account's stored scope with a null
> source counts as `ad` here (BACKLOG #2252):** it predates the source column, the sync withdraws
> it like a directory scope, and the GET still reports it as null. The 409 detail names the
> conflict, never the scope. Each 409 writes one `user.channel_scope_change_refused` audit row
> naming the administrator, the account and the conflict, never the scope (BACKLOG #2271); a
> reader without `users:manage` reads its conflict fields withheld (the `GET /users` bullet under
> *Every route of the default JSON API has a channel-scope class*, below, in
> [The `/ui` console plane](#the-ui-console-plane-serve_uitrue)). A store
> that refuses that row leaves an ERROR log line instead, and the 409 stands. The web console sends `expected_source` when the administrator ticks "Make this scope
> manual", and shows a race as a refused save with the edits kept.
>
> **The monitoring plane is narrowed too, and this used to say the opposite.** For a channel-scoped
> caller `GET /channels`, `GET /connections`, `GET /events` and `GET /graph/edges`
> return only their own inbound connections, and every **shared outbound** is suppressed outright
> rather than relabelled — its dashboard row, its graph node and its live status all disappear, because
> an outbound spans channels and its state can reflect another channel's downstream.
> `GET /alerts/active` is narrowed differently: it filters alert instances by exact scope
> membership of their `connection`, so a scoped caller sees the instances of every name its scope
> lists, an outbound's included. An alert on an outbound its scope does not list is not shown.
> `GET /connections/{name}/events` and `GET /connections/{name}/metadata` answer 403 outside the scope.
> What stays global is the **aggregate queue counters**, which carry no connection identity to narrow:
> `GET /stats`, `GET /metrics/history`, and the `outbox_by_status` field of the `/ws/stats` frame —
> whose sibling `connections_html` field **is** scoped, so a single frame carries both rules.
> `GET /metrics` is narrowed as well (BACKLOG #4346): a scoped caller reads the per-connection series
> of its own inbounds only, and no per-destination or latency series, because their `destination`
> label names an outbound, and the connections dashboard and the graph hide outbounds from such a
> caller. Its aggregates that carry no connection or destination label stay global, like the
> counters above. A scraper that needs the whole
> estate is given the all-channels grant. `GET /logs/tail`, `GET /audit` and `GET /audit/export`,
> with the console's `/ui/audit` and `/ui/audit/export`, refuse a scoped caller 403 and write an
> `auth.channel_denied` row naming no channel and the operation, `audit_read`, `audit_export` or
> `logs_view`: a log line names no single channel, and the owner's answer for the
> audit trail was to narrow or refuse such a reader. So a built-in Auditor, or an Operator reading
> the log, needs the all-channels grant. `tests/test_scoped_caller_metrics_logs_audit.py` executes
> these refusals on the JSON routes. `/ui/audit/export` calls the `GET /audit/export` handler, and
> `/ui/audit` calls the same core as `GET /audit` through the console seam; no test executes those
> two refusals.
> `tests/test_monitoring_scope_doc_drift.py` executes GET /channels, GET /connections,
> GET /events, GET /graph/edges, GET /alerts/active and GET /metrics as narrowed reads, and
> GET /stats and GET /metrics/history as global ones, against a scoped caller with an
> all-channels caller as the control. It does not measure at least the `/ws/stats` fields, the
> per-name 403s, an outbound the scope lists in GET /alerts/active, the control half of the
> GET /connections shared-outbound suppression, or the GET /metrics latency-series drop. On the prose side it checks, among other things, that each of those route tokens appears
> somewhere in this DLQ-SCOPE blockquote; it does not check which paragraph holds a token or which
> side of the rule it is on. It does not check the refusal sentence.

> **The per-name connection routes do not tell a scoped caller which names exist (BACKLOG #2551).**
> This covers at least `GET /connections/{name}/metadata` and `POST /connections/{name}/test`,
> `/test-credential`, `/start`, `/stop` and `/restart`, and the web console's bulk start, stop and
> restart. All of them resolve the name through one helper, `_resolve_connection` in
> `messagefoundry/api/app.py` (BACKLOG #3031). It looks the name up among the inbounds first and
> checks the scope then, and the answer does not depend on that order. A scoped caller reaches only
> an inbound in its own scope. Every other name gets one 403,
> one body and one `auth.channel_denied` row: an inbound outside its scope, any outbound, and a
> name that exists nowhere. That holds even when the caller's scope lists the outbound or the
> unknown name, since a scope is not checked against the registry (BACKLOG #2640). Only an
> unscoped caller gets 404 for an unknown name. So a denial row can name a channel inside the
> actor's own scope, for example one a reload removed. Read such a row as a miss, not a probe.
> A name that fails the connection-name rule is never in a scope. The per-name JSON routes above
> declare the rule on the path, so they answer such a name with 422 before any scope check and
> write no `auth.channel_denied` row for it. A name with a `/` in it, literal or encoded, never
> matches the `{name}` segment, so it is answered 404 before any dependency runs and writes no row.
> For any other name that fails the rule, the gate runs before the path is validated, so the gate's
> own row still records the attempt with the caller's path in its detail: `auth.permission_granted`
> for a caller it admits, or its refusal row for one it refuses (at least `auth.permission_denied`,
> `auth.gate_refused` and `auth.mfa_denied`). An admitted caller's grant row is written under the
> shipped default of `[security].audit_all_authorization_decisions`; with that switch off it is
> written on the POST routes, whose permissions are in the sensitive set, and not on the GET routes.
> The console checks the rule before it calls in, except on its flag route, which hands a
> channel-scoped caller's raw name to `refuse_connection_flag` first so the refusal is audited
> (BACKLOG #6638); there the bound below is the only one. `record_channel_denied`
> in `messagefoundry/api/message_scope.py`, which writes every `auth.channel_denied` row the API and
> the console seam record (`audit_channel_denied` and `refuse_a_channel_scoped_reader` call it), checks the name it is given against the rule too, and records a name
> that fails it as no channel, so `audit_log.channel_id` never holds a caller-chosen string of
> unbounded length. For its own refusal of a channel-scoped actor's bulk selection the console
> gives it an empty name, never the caller's text. A row written for a name that fails the rule
> carries `"malformed_name": true` in its detail, so it is told apart from a refusal that names no
> channel by design (BACKLOG #3031). At least some rows that name no channel carry `"operation"` in
> their detail, naming the operation refused: a channel-scoped caller's config reload is one, and a
> channel-scoped actor's web console bulk selection whose name fails the rule is another.
> `DeniedOperation` in the same file lists the values. A core handler such as `_dual_role_control`
> in `messagefoundry/api/app.py` passes no operation, so it would write a row with no channel and
> no operation only if called directly with a malformed name; no shipped route does (vault BACKLOG
> #3748 item 7).
> On a deployment with more than one engine shard the same row has a second cause. Each engine
> shard's graph holds only its own inbounds, and each serves its own API port. So a scoped caller
> who asks one engine shard about an in-scope inbound that another owns gets the 403 and a denial
> row, for a channel it may reach. The row does not say which engine shard answered. To read one,
> look the named inbound up in the whole config, which `messagefoundry check` reads: an inbound
> that exists and that the actor's scope lists was asked of the wrong engine shard, or was removed
> by a reload. `test_a_scoped_operator_asking_the_wrong_engine_gets_the_403_and_a_denial_row` in
> `tests/test_multishard_smoke.py` runs the wrong-engine cause on `GET /connections/{name}/metadata`
> only, against two plain `serve` processes
> over one store, each with its own graph and API port.
> `tests/test_engine_shard_wrong_shard_403.py` runs it on engine shards (BACKLOG #3031): two
> engines of one config, each on the graph `filter_registry_for_shard` gives it as `serve --shard`
> does, over one SQLite store, answering in process. It pins the metadata 403 and its denial row on
> both engine shards, and the flag route writing the flag for a sibling engine shard's inbound, as
> the flag paragraph below says. It runs no `serve --shard` subprocess and no server-DB store,
> which `serve --shard` requires with more than one engine shard (ADR 0063). Of the routes this
> paragraph lists it runs metadata and flag only. That `/test`, `/test-credential`, `/start`, `/stop`,
> `/restart` and the web console's bulk control answer the same on engine shards is read from the
> code, since they share `_resolve_connection`. Also read from the code, and run by no test on
> engine shards: `GET /connections/{name}/events` does not use that resolver. It checks the scope
> only, through `_control_guard`, on any deployment, so it answers an in-scope name the graph does
> not hold, and on the wrong engine shard an in-scope inbound, from the shared store, with no 403
> and no denial row. `GET /events?connection=<name>` and the web console's `/ui/events` page and
> its reason view check the scope only too, through `_admit_event_read`, and refuse a name outside
> it with their own 403 body, `connection is outside your channel scope`. The console's connection
> detail page answers 404 `connection not found`, with no denial row, for a name its scoped
> connection list lacks.
> A row naming an in-scope inbound has at least one more cause, on any deployment: a
> flag request refused for its direction. Such a row's detail carries
> `"flag_direction_not_inbound": true`, so a row without that marker was not refused for its
> direction (BACKLOG #3378). Both flag routes write it for any direction they read other than
> `inbound`, a request that names none or a malformed one included. The JSON route reads a
> direction only from a body sent as JSON, so a scoped caller's body of any other type is refused
> with a row that carries no marker, since it may have asked for `inbound` (BACKLOG #6638).
> With an engine bound but not started there is no graph and no name exists. Every route still
> checks the scope first, so a name outside it gets the 403. A name inside it gets 503 from the
> first three routes and 404 from the control routes, with no denial row. With no engine bound at
> all, every one of these routes answers 503 `engine not started` before any scope check, the same
> answer for every name. Names still show elsewhere. At least the Prometheus exposition above
> lists them.
> On `POST /connections/{name}/flag` (BACKLOG #1152), a scoped caller gets the 403 and a denial row
> above for a name outside its scope, a direction of `outbound`, or, with a graph loaded, a
> name `Registry.inbound_names()` does not hold. On an engine shard that set is every inbound in the
> whole config, so unlike the routes above, an in-scope inbound that a sibling engine shard holds is
> not refused by this one: the scope check does not refuse it, and `Engine.set_connection_flag` writes the flag
> and its `connection_flag_set` row to the shared store. What that method refuses is in its
> docstring. Both flag routes, the JSON route and the web console's twin, run this refusal on
> the request's raw name and direction before they validate either (BACKLOG #3378, #6638). So a
> scoped caller whose direction names neither side or is missing, or whose name fails the
> connection-name rule, gets the 403 and a denial row marked `"flag_direction_not_inbound": true`
> for the direction, the row naming no channel for a bad name. Only the name and the direction
> are read first: a scoped caller's request on its own inbound with any other fault, such as a
> `flagged` that is not a boolean or an unknown key, is still a 422 with no row. So is a body
> sent as JSON that does not parse, for every caller, since the framework refuses it before the
> JSON route's refusal runs. Sent as JSON means the framework's own test: a Content-Type whose type
> is `application` and whose subtype is `json` or ends `+json`. A body of any other type, such as
> `application/x/y+json`, is not parsed, so it names no direction to a scoped caller and is
> refused, with a row that carries no direction marker. An all-channels caller gets the 422 for a
> malformed name or body, and on the console 404 for a direction that names neither side, with no
> row.
> `GET /alerts/rules` shows a scoped caller
> only the rules that name no connection outside its scope: `connection` is `*` or a name in its
> scope, and `control_target` is unset or in it. Each name a rule carries must also be an inbound
> in `Registry.inbound_names()`, the set the flag route's scope test reads, even when the scope
> lists it (BACKLOG #3378). The owner ruled on 2026-11-04 that this part "stays strict", which the
> batch 606 Manager recorded as a scoped caller seeing no outbound rules; this allowlist is the
> batch Manager's 2026-11-22 reading of that ruling. So a rule
> naming an outbound, or a name that
> exists nowhere, is withheld from a scoped caller, and with no graph loaded every rule that
> names a connection is. A name the runner also knows as an outbound
> (`RegistryRunner.knows_outbound`, which counts a reload-dropped outbound still draining), a
> name declared on both sides included, is withheld too, since a rule on it can match the outbound's events. Every
> `restart_outbound` rule is withheld from a scoped caller too, whatever the graph holds, since
> its action names the outbound side. So is every rule whose event type only an outbound raises,
> a `"*"` rule included: `_ALERT_EVENT_SIDE` in `messagefoundry/api/app.py` records each type's
> side, and an event type or action with no side recorded is withheld too. A `"*"` rule of a
> type both sides raise, or of `any`, is withheld as well, since it also matches outbound events.
> A rule of such a type that names an in-scope inbound passes this test.
> The alert-instance routes were left as they were, on
> purpose. The batch Manager decided this on 2026-11-22. It read the owner's ruling as covering
> rules and flagging, not instances. What the ack, resolve, suspend and resume routes admit is in their bullet under
> *Single-route data rules*, below. Each rule it shows has a null `id`
> and `id_withheld: true`, labelled or not, so a null `id` there means "not shown" (BACKLOG #3378,
> #6638). The id is the operator's free-text label, so whoever writes `[alerts]` can put any
> connection name in it, and nothing here reliably tells a label that names one from one that
> does not. An
> all-channels caller reads every id. A withheld id writes no audit row, since the rule itself is
> shown. When it withholds at least one rule, it writes an
> `alert_rules_withheld` audit row. The row holds two counts, shown and withheld, and no rule
> contents. The write is best-effort. A withholding read tries one row. A row the store refuses,
> or a defect in `AUDIT_WRITE_DEFECTS` loses, is logged at ERROR and the read still answers. A row
> a cancel cuts off is logged at ERROR too, but the cancelled read does not answer. The catch set
> is `audit_write_errors()` in `messagefoundry/store/base.py`, which the auth service's
> store-refusal audit writes catch too, and any other fault still escapes as a 500. So a
> missing row does not prove nothing was withheld. The row is not coalesced. With the default
> `audit_all_authorization_decisions`, every JSON request already writes a grant row, so this
> adds at most one row per request. With that switch off, this row is the only one such a read
> writes. The console's alerts page does not poll, which `test_ui_object_scope.py` pins; a page
> that polled would need the row coalesced. The counts are a disclosure in their own right, but
> not to the scoped caller itself: `GET /audit` and `GET /logs/tail`, where they are written,
> refuse a channel-scoped caller (BACKLOG #4346). The withheld count includes at least rules
> outside the caller's scope, rules withheld by the inbound, outbound, `restart_outbound` and
> event-type tests above, and, with no graph loaded, every rule that names a connection, so it is
> not a count of rules outside the scope alone. One extra write's latency can show the scoped
> caller that some rule was withheld. It cannot show which rules or how many. Why it is not
> `auth.channel_denied` is in `_audit_alert_rules_withheld` in
> `messagefoundry/api/app.py` (BACKLOG #3403).
> `tests/test_channel_rbac.py` pins the six routes, not that list.
> `tests/test_object_scope_flag_and_alert_rules.py` pins the flag route, the rules and the
> `alert_rules_withheld` row. The console's
> `test_webui_bulk.py` pins the bulk page's 403 for an in-scope name no connection uses, on both
> roles.

> **Single-route data rules: at least these routes narrow or refuse by scope, owner or permission,
> each in its own way (BACKLOG #1151).** Their route rows above point here. A *scoped caller* is any
> non-administrator without the all-channels grant, including one with no channel at all. An
> administrator is always all-channels, as the DLQ-SCOPE blockquote says, whatever scope is stored.
>
> - `GET /search/layered` reads each preset it layers by the caller's own `user_id`. Another user's
>   preset id answers 404, the same answer an unknown id gets. The search it then runs is narrowed
>   to the caller's channel scope.
> - `POST /statistics/reset` with `all` set answers 403 to every scoped caller, whatever its scope,
>   because a reset of every counter spans every channel. A targeted reset checks each target's
>   `channel_id` against the scope. One target outside it refuses the whole request with 403, and
>   nothing resets. A destination target is one inbound's edge into an outbound, so it passes when
>   that inbound is in scope, and it resets only that edge. Both refusals are audited
>   `auth.channel_denied`.
> - `GET /status` narrows two fields by scope. `channels_failed_names` lists only the failed inbounds
>   in the caller's scope. `fhir_lookups_failed` names an isolated `FhirLookup` to an estate-wide
>   caller only, because a lookup belongs to no channel (vault BACKLOG #3008). A scoped caller gets
>   an empty list, which does not mean every lookup started. At least `channels_failed`, `channels_total`, `outbox_by_status`, the
>   `kpis` block and the `db` message and event counts are not narrowed. So a scoped caller can see
>   a failure count higher than the names it is shown. Two other fields, `db.audit` and
>   `logs.size_bytes`, follow a permission rule rather than a scope rule. The `## Audit` section
>   near the end states it, under *Closed on the same channel*.
> - `POST /alerts/{alert_id}/ack`, `POST /alerts/{alert_id}/resolve`,
>   `POST /alerts/{alert_id}/suspend` and `POST /alerts/{alert_id}/resume` first read the alert
>   through the caller's scope. An alert whose `connection` value is not in the scope answers 404,
>   the same answer an unknown id gets. That includes an alert on a shared outbound an in-scope
>   inbound feeds. Only a scope that lists the outbound by name reaches it. The handler stops before
>   any state change and writes no audit row, not even `auth.channel_denied`. Only the gate's
>   admission row, `auth.permission_granted`, is written.
> - `GET /events` with a `connection=` filter outside the scope answers 403 and is audited
>   `auth.channel_denied`. Without the filter it returns only the caller's own connections, as the
>   monitoring paragraph above says.
> - `POST /connections/{name}/purge` answers 403 to every scoped caller, for any outbound and for a
>   well-formed name that names none. That holds even when the scope lists every inbound that feeds the
>   outbound, because a purge spans every inbound feeding it. Only an all-channels caller can
>   purge. The refusal is audited `auth.channel_denied`.
> - `POST /dead-letters/replay` from a scoped caller must name a `channel_id` in its scope. A
>   replay with no `channel_id`, which would replay every channel, answers 403, and so does a
>   `channel_id` outside the scope. Both refusals are audited `auth.channel_denied`. A
>   `destination_name` only narrows a replay inside the channel it names.
> - `GET /messages/export` and `POST /messages/export` read each selected message through the
>   caller's scope before they stream it. An id in `ids` that is outside the scope is skipped, not
>   refused: the export still answers 200 and leaves that row out. Each skipped row writes one
>   `auth.channel_denied` row. An unknown id is skipped with no denial row. The `selected` count
>   in the `messages_export` audit row still counts the skipped ids. How a scope change stops a
>   running export is in *A revoked privilege reaches the next request* below.
> - `POST /approvals/{approval_id}/approve` checks the requester's channel scope again before it
>   releases a held request, by the rule the request route used. A held dead-letter replay needs
>   a scope that still covers its `channel_id`, and a held replay of every channel needs an
>   all-channels requester. A held purge, and a held config reload, need a requester who is still
>   all-channels. Otherwise the release answers 409, the request stays pending, and an
>   `approval.stale_requester` row records the reason `requester_out_of_scope`. The approvals
>   queue reads the same check when it lists the request, and marks it `release_blocked:
>   requester_not_authorized` (BACKLOG #3189).
> - `GET /me/security-events` returns the `auth.*` rows recorded under the caller's username, and
>   only those at or after the account's `created_at`. So an account does not see rows written
>   under its name before it existed, such as a failed sign-in or a deleted account's history. The
>   bound does not help when an account keeps its `created_at` while its name or holder changes.
>   At least a directory rename onto the name does that.
> - `GET /ui/connection/{name}` answers 404 for any name that is not a row on the caller's own
>   dashboard. For a scoped caller that is an inbound outside its scope, any outbound, and a name
>   that exists nowhere. That differs from the 403 the JSON per-name routes give, and it writes no
>   `auth.channel_denied` row. Its reason page, `/ui/connection/{name}/events/{event_id}/reason`,
>   shares the rule. On an in-scope page, a refused event read shows an empty event list.
> - `GET /ui/messages/{message_id}/resend-done` answers 404 "No such resend" unless the store holds
>   a resend record under the `key` it names, for that message and for the target `to` names. It
>   also answers 404 when that target is outside the caller's channel scope, the same answer an
>   unknown `key` gets. A `to` that fails the connection-name rule is refused with 422 before any
>   lookup. It does not read the message, so it does not check scope on the message's origin
>   channel, and a caller scoped to the target alone is shown the page. The page names the target
>   and no source. Whether the origin channel should be checked here is an open question (vault
>   BACKLOG #4776 item 1).
> - `POST /ui/alerts/{alert_id}/suspend` refuses with 400 a `minutes` value that does not parse as a
>   number, such as one of only whitespace, or that falls outside the suspend window's bounds, and
>   re-renders the alerts page carrying the refusal. The JSON route refuses the same values with
>   422. Both routes refuse before they read the alert, so for such a value an alert id outside the
>   scope, or an unknown one, gets the same 400 here. A missing `minutes`, or an empty
>   one, is not refused: `ui_suspend_alert` in `messagefoundry_webconsole/routes/monitoring_writes.py`
>   reads it as 60 minutes, suspends the alert and writes `"minutes": 60.0` into the
>   `alert_suspend` audit row, where the JSON route refuses it with 422. That contradicts the
>   route's own BACKLOG #1744 comment, which says the 60-minute substitute was removed. It is an
>   open defect. With a window it accepts, the route calls the JSON handler `suspend_alert`
>   in-process, so the alert-writes rule above applies, its 404 included, except for the admission
>   row: the route's gate is `require_ui`, which writes no `auth.permission_granted` row. The page
>   lists only the active alerts in the caller's channel scope. It shows the alert rules only to a
>   caller that also holds `monitoring:read`, since the route itself needs only
>   `monitoring:diagnose`.
>
> The console reaches the same rules, because its routes call these handlers in-process. That
> covers at least `/ui/messages/search/layered`, the `/ui/statistics/reset*` routes, the four
> `/ui/alerts/{alert_id}/*` writes, `/ui/status`, `/ui/nav-status`, the two `/ui` purge POSTs, the
> three `/ui/dead-letters` replay routes, the `/ui` approve route and `/ui/security-events`. The
> console's preset list, save and delete call the `/search/presets` handlers, so they carry those
> rows' owner rule. The console differs in at least these ways.
> `POST /ui/messages/search/presets/{preset_id}/delete` swallows the 404 and redirects, so another
> user's preset id looks like one already deleted. `/ui/connections/purge-confirm` checks the
> purge rule itself, before any purge: a scoped caller gets its own 403 and denial row. The
> `/ui/nav-status` alert bell is null without `monitoring:diagnose`. The `/ui` suspend differs
> in at least the ways its own bullet above states.
>
> `tests/test_single_route_data_rules_doc_drift.py` executes the main facts of each bullet, with an
> all-channels caller as the control. The security-event feed has no channel axis, so its control
> is the raw audit log. The suspend page's rules gate is a permission fact, so its control is a
> `monitoring:read` holder. It reds if a bullet loses its route, a named fact, or its
> route-map pointer, or names a route nothing executes. It does not execute this console paragraph,
> the outbound-by-name case, or the administrator case; those are read from the code.

> **Every route of the default JSON API has a channel-scope class, and a new one fails the build
> until it gets one (BACKLOG #2627).** `tests/test_route_channel_scope_classification.py` holds the
> table: scoped, not channel-bearing, administrator-only, or unscoped. It does not cover routes that
> only the flags in `ROUTE_REGISTERING_FLAGS` (`scripts/security/route_gates.py`) register.
>
> The test runs each scoped GET that takes no path parameter twice: as a scoped caller, and as an
> all-channels caller for control. It also checks the `/messages` and `/dead-letters` totals. Apart
> from those and the by-id message routes below, no scoped route is executed. That leaves at least
> `/ws/stats`, the POST search and export, and every other route with a path parameter.
> `GET /status` gives no signal on its fixture.
>
> It aims each by-id message route at another channel's message, which must answer 404. Those
> routes all open the message through one helper, `messagefoundry/api/message_scope.py`. A test
> fails if any other API module touches the store's `get_message`. That guard does not cover the
> other by-id reads, such as `outbox_for`, which today run only after the helper.
>
> The store reads that take `allowed_channels` require it, so a caller cannot read every channel by
> leaving it out. A test refuses a literal `allowed_channels=None` on those reads under
> `messagefoundry/api/`. The table's class for routes that no backlog item tracked is empty since
> BACKLOG #3189 classed its three:
>
> - `GET /security/posture` shows a scoped reader a per-connection entry only for an inbound in its
>   own scope that the graph holds. That covers the loosenings, the static-credential hops and
>   their opt-outs, and the audit row. `loosenings_scope` and `static_credential_hops_scope` then
>   say the reading is narrowed, with or without a loaded graph. The audit row carries
>   `loosenings_scope` too, and the console's status page shows it. An alert rule is labelled by
>   its position alone, with no `id`, as `GET /alerts/rules` shows such a reader no `id` (BACKLOG
>   #6638). The rest is shown whole. Some of it is operator free text, such as an attestation
>   reason, which may name a connection.
> - `GET /users` sends each account's `channel_scope` and `channel_scope_source` only to a
>   `users:manage` holder, the tier `GET /users/{user_id}/channel-scope` reads on. Everyone else
>   gets null for both and `channel_scope_withheld: true`, so a null there means "not shown". The
>   console's user list reads that flag and drops both scope columns for such a reader. On the
>   same rule, `GET /audit`, its console page and `GET /audit/export` narrow, for such a reader,
>   the detail of the four audit actions a census of the writers on 2026-11-09 found naming a
>   channel list or who owns a scope: `user.channel_scope_changed` reads as the account's
>   `user_id`, where the row has one, and `"channels": "withheld"`; `auth.ad_scope_resynced` reads
>   as `"channels": "withheld"` alone, since its writer stores no `user_id` and the row names the
>   account only as its actor;
>   `auth.ad_session_revoked` reads `scope_from` and `scope_to` as `"withheld"` on a scope-delta
>   row, the only row that carries them, and keeps `scope_changed`; and
>   `user.channel_scope_change_refused` reads `owner`, `read_source`, `expected_source` and
>   `reason` as `"withheld"` (vault BACKLOG #3748). Each rule is an
>   allowlist, so a key a later writer adds to one of those four is withheld, but a NEW action
>   whose detail names a scope is shown whole until a rule for it is added to `_NARROWED` in
>   `messagefoundry/auth/audit_visibility.py`, which holds each action's kept and withheld keys.
>   `tests/test_audit_scope_census.py` fails on some such writers, not all: its docstring lists at
>   least the shapes it misses, among them a detail built outside the call and a key it does not
>   know. `GET /logs/tail` gives such a reader no audit
>   copies at all. **Left open:** this hides the stored lists and sources, not every inference.
>   Rows left whole can still let such a reader piece a scope together: at least an `auth.channel_denied`
>   row or a channel-attributed access row, each naming an actor and one channel, and the actors of
>   `auth.ad_scope_resynced` rows, which say the directory owned that account's scope.
>   `/me/security-events` is not narrowed either: it shows a holder its own `auth.*` rows whole,
>   and, on the residuals its own bullet under *Single-route data rules* names, another account's.
> - `POST /config/reload` refuses a scoped caller 403, a dry run included, because a reload loads
>   the whole graph and a dry run's reply describes it. So a deployer needs the all-channels grant.
>   The refusal writes one `auth.channel_denied` row naming no channel. The approval gate refuses
>   to release a held reload whose requester has been scoped since, as it does for a purge, and
>   `GET /approvals` marks such a request blocked. `GET /config/provenance` carries
>   `reload_refused`, the refusal the reload gives this caller, read off the same rule, and the
>   console's configuration page shows that reason in place of its Reload form.
>
> `tests/test_channel_scope_posture_users_reload.py` pins at least the three routes' rules, the
> queue's prediction for a held reload and purge, `reload_refused`, and the bound on a malformed
> name in a denial row.

> **A dry-run reload executes config code too, and no approver holds it (BACKLOG #2623).**
> `POST /config/reload` with `dry_run` runs every config module's top-level code in the engine's
> own process, because the load happens before the dry-run branch. It takes the same `config:deploy`
> and step-up as a reload, but `[approvals]` never holds it. A dry run is not held on purpose: the
> IDE promote pre-flight would stall on a second person. So under dual control, a `config:deploy`
> holder who can also write the config directory can have a module run with no second approver,
> though nothing is applied. That stays true until a dry run can run in a throwaway worker. A restart
> also executes what the directory holds. `tests/test_connection_flag.py` pins that a dry run runs
> the modules and applies nothing, and `test_dry_run_reload_is_never_held` in
> `tests/test_dual_control_reload.py` pins, through the route, that `[approvals]` does not hold it.
> A change to either fails there and this note gets read again. A connection flag
> toggle is not such a route: the store holds the flag, so a toggle runs no config module and writes
> no file in the config directory.
>
> **`/config/reload` executes Python** from the target directory in-process, so it is constrained
> beyond the `config:deploy` permission: the directory must resolve **within** an allowed root —
> the server's startup `--config` dir or an entry in `[api].config_reload_roots` — otherwise it is
> rejected (403). The engine reads the path as text first: one that is not under a root as written
> is refused before any filesystem call on it. A path that passes is then resolved and compared
> again, which catches a link inside a root that points out of it; that second refusal comes after
> the resolve (vault BACKLOG #2581). An omitted `config_dir` reloads the startup dir. Every reload (and every denial)
> is audited with the acting user; error responses are generic so a holder can't probe the
> filesystem via reload errors. Lock down the config/staging directories' ACLs accordingly
> (see [SERVICE.md](SERVICE.md#security-hardening-recommended)).

### Dual-control approval for high-value actions (WP-L3-04, ASVS 2.3.5)

High-value operations can require a **second approver** before they execute — a maker-checker control.
It is **opt-in and deny-by-default** (`[approvals]`, off unless `enabled`): a single-operator
deployment is never blocked, and existing behavior is unchanged until you turn it on.

When enabled for an operation, invoking it does **not** execute inline. The request (operation + its
parameters + the requester) is **persisted** and the endpoint returns **202** with an `approval_id`; the
action is held until a **distinct** user holding `approvals:approve` releases it via
`POST /approvals/{id}/approve`. The requester can **never approve their own request** (enforced
server-side, not a client confirmation). On release the captured operation is **re-executed** and
**both identities** are written to the hash-chained audit log (`approval.requested` by the maker,
`approval.approved` by the checker); `POST /approvals/{id}/reject` declines it (`approval.rejected`), and
a request older than `[approvals].expiry_hours` can no longer be approved. Approvers see the open queue
at `GET /approvals`, or on the console's **Approvals** page (`/ui/approvals`, BACKLOG #1982), which
offers Approve and Reject on each pending request and the resolve on each `interrupted` release.
Each queued request carries `caller_is_requester`, compared on the user id as the refusals are
(BACKLOG #2460). On the requester's own pending request the page offers only Withdraw, a reject;
on their own interrupted release it offers nothing. Each queued request also carries the `params`
its hold captured (BACKLOG #2458), so an approver sees what a release would re-run. What they may
carry is stated on `PendingApprovalInfo` in `api/models.py`; only an Administrator holds
`approvals:approve`, so no channel scope masks them.

**A repeat of an open request files nothing (vault BACKLOG #2445).** When the same requester asks
for the same operation with identical captured parameters while their earlier request is still
pending and unexpired, the endpoint answers the same **202** with the earlier `approval_id`, and the
gate writes an `approval.request_repeated` row against the requester naming that request. A retried
promote, a double click, a retrying API client and two such calls racing all land on one request.
The store makes the check and the insert one serialized step on all three backends. A **different**
requester always gets a request of their own: the release re-checks the requester's authority, so
one person's ask must not ride on another person's standing.

**A renamed requester's purge repeat joins their open purge request (BACKLOG #3740 item 9).** The
captured parameters of all three gated operations include the requester's display name, because
each release attributes its audit row to that name. On its own, the rule above would treat a repeat
after a rename as a new request. For a purge, both the route and the console look first for the
caller's open purge request, matched on the user id and on every parameter except that name. Only
after that do they reach the store's rule. Past the step-up proof this lookup takes only a repeat
whose name differs, so an exact repeat there still gets the store's serialized step. The joined
request keeps the name it was filed under, which the approver sees and the release records. That
name is a label, not an identity: it may since have passed to someone else, whose own requests then
show the same name. The self-approval refusal and the requester's authority re-check still use the
user id. This lookup files nothing. A request settled before its read is not found, so the store's
rule files a new request under the current name. A renamed repeat's request settled after its read
is still named in the **202**, as the first limit below says. Past the proof, that repeat has also
spent its proof, so filing again needs a new one. The lookup has the same scan limit as the one
below, and past it a renamed requester's purge repeat files a second request. A renamed
requester's replay or reload repeat still files a second request.

**A repeat of an open purge or reload needs no new step-up proof on the JSON plane (vault BACKLOG
#2625).** `POST /connections/{name}/purge` and `POST /config/reload` take a single-use proof bound to
their action, listed under [Step-up re-verification](#step-up-re-verification-on-sensitive-operations-wp-l3-16-asvs-753).
Each route looks for the caller's open request first, when the session's step-up window is
live. If it finds one, it answers the same **202** and writes the same `approval.request_repeated`
row. It spends no proof, even one the request brought. Every other request needs the proof before
it is held or run. So a first request, or a different one, still needs it. A purge repeat is
answered only while the purge would still be held. If the route would now refuse that purge, the
repeat goes to the proof and then gets the refusal. The rest of the route's gate applies to a
repeat as well. That is at least the permission, pacing, the second factor, the new-address check
and the factor-binding refusal. At least these limits apply:

- the lookup and its audit row are two steps. A request approved, rejected or expired between them
  is still named in the **202**. Nothing new is held or run because of it;
- the lookup reads the newest 1000 open requests. A repeat of an older one needs a proof, and the
  store's rule above then joins it;
- a session inside its window can learn, with no proof, whether it holds an open request matching
  what it sends. Each match writes an `approval.request_repeated` row naming that session's user.
  Only its own requests match, and pacing limits how often it can ask;
- a grant the session minted and did not spend stays live until it expires, as any unspent grant
  does. A repeat that brought one leaves it unspent;
- the console's purge and reload ask for a proof on every request. A repeat there goes to re-auth,
  and joins only when the operator submits it again;
- a repeat that races the first request's commit may spend a proof and then join.

**A held request cannot be released once dual control stops applying to it.** If an operator turns
`[approvals].enabled` off, or removes the operation from `[approvals].operations`, a request held
before the change is refused at release with **409** and an `approval.no_longer_gated` row against
the approver, whose `reason` says which (`approvals_disabled` or `operation_not_gated`). Nothing
runs. The request stays pending until an approver rejects it or it expires. The refusal's wording
tells the approver to reject it and, if the operation is still needed, to run it again, which now
runs it without a second approver. `GET /approvals` marks such a request `release_blocked:
"not_gated"`, below, read from the same settings test at listing time, which the console's
Approvals page keys on.

**`GET /approvals` names at least some of the releases the gate refuses whoever approves them
(vault BACKLOG #3192).** Each pending request carries `release_blocked`, which the release refuses
on directly, so where it names a reason the two cannot disagree. `PendingApprovalInfo` in
`messagefoundry/api/models.py` lists the values and what each means. One of them,
`requester_not_authorized` (BACKLOG #3189), turns on the requester's standing, such as a held
reload or purge whose requester has since been channel-scoped. That standing is read when the
queue is listed, by the rule the release applies, so a change after the listing, or a standing
the listing could not read, is met only at release. A `null` does not promise a release: at least
the self-approval refusal, the expiry, the dwell floor, the row's seal and the operation's own
refusals are met only then. The console's Approvals page keys on `release_blocked`, and offers a blocked request only Reject, or Withdraw on the requester's own row,
with a note saying why. A release refused for unreadable parameters writes an
`approval.params_unreadable` row against the approver, which carries no parameters, and one refused
as `params_no_requester` or `params_no_fingerprint` writes an `approval.params_no_requester` or
`approval.params_no_fingerprint` row against the approver. A
release refused on the requester's standing writes `approval.stale_requester`, above. One an
operation refuses on this node's state before the claim, at least a config reload on a cluster
node that lost its lease (BACKLOG #5906), writes `approval.node_refused` against the approver and
leaves the request unclaimed. A refusal for
a request with no requester id, or for an operation no longer registered, still writes no row.

**A listing that shows `requester_not_authorized` writes one audit row (vault BACKLOG #3747).** Each
listing, on `GET /approvals` or on the console's `/ui/approvals`, that marks at least one request
with that value writes one `approval.standing_shown` row against the caller. The row carries the
caller's `client` address (ADR 0150), then `count` and those requests' ids in `approval_ids`, in
that order. The off-box copy of the row holds `detail` to 200 characters, so from about five
requests it is cut: it keeps `count`, may lose the ids past about the fourth, and is no longer valid
JSON. The on-box row keeps every id, so read the ids there. A listing that
shows no such value writes no row. Repeats are not folded together, because a held request may have
no expiry, so a de-dup key or a throttle would hide months of views. Nothing paces the listing, so
a client that polls it while such a request is held writes one row per poll. On the console this
row is the listing's only record, because the console's gates write no grant row. On the JSON route
it sits beside `auth.permission_granted` while `[security].audit_all_authorization_decisions` is on, and it does
not depend on that switch. A failed write of this row leaves the listing answering 200, and is
logged and paged, as below. That covers this row alone. While that switch is on, the JSON route
writes its grant row first, so a store that refuses every audit write answers that route 500 before
this row is reached, with no page. The write has no time bound of its own, so a write that stalls
rather than fails holds the listing until the request timeout, with no row and no page. The value
itself still needs no step-up.

This row records what that listing disclosed, and only that. It does not record every route to the
fact. The same audience can learn much of it elsewhere: an Administrator holds `approvals:approve`,
and `GET /users` shows an Administrator each account's disabled flag, roles and channel scope, for every account whose record passes its integrity seal. The
console's user pages write no grant row. So a missing `approval.standing_shown` row does not show
that a caller never learned a requester's standing.

**Each state change and its audit row are one write (vault BACKLOG #2255).** The store
moves the request and appends its audit row in one transaction, so the two commit or roll back
together. That holds for the request itself (`approval.requested`), the claim, the rejection, each
outcome below and the resolve. A change that matches no row, such as a claim that lost the race,
moves nothing and writes no row.

**The audit log must accept a release before the operation runs.** The gate claims a request with
an `approval.release_attempted` row against the approver, naming the requester, in that one write.
If it fails, the approve returns **503**, nothing runs, and the request stays pending.
`approval.approved` is written after the operation, with its result. If that later write fails,
the release still succeeds, because the operation has already run; see the outcome table below.

The 503 means the claim and its row are absent, not merely unconfirmed. When a COMMIT fails, no
later write can commit them. SQLite's writer guard rolls it back. SQL Server's audit appends roll it
back explicitly, and discard the connection if that rollback fails too. Postgres ends the
transaction itself, and its pool rolls a connection back before lending it again. There is at
least one exception, where the row may have committed after all: a COMMIT whose reply is lost on
the network to Postgres or SQL Server.

The per-statement `[store].command_timeout` is not a second one, by a reading of pyodbc's
documentation rather than a measurement (vault BACKLOG #3193). pyodbc applies the timeout to each
cursor's statements, and a commit is a call on the connection, so the timeout does not bound a SQL
Server COMMIT at all. A COMMIT that stalls is waited on, not abandoned.

A config reload applies the same rule to its own `config_reload` row, inline or released. The graph
has already swapped when that row is written. So a failed write is logged at ERROR, and the reload
still answers success. It reports `degraded: true` with `audit` among its `failures`. A released
reload carries that into its `approval.approved` row.

**An ungated reload proves the audit log works before it swaps (vault BACKLOG #2254).** A reload
that dual control does not hold has no `approval.release_attempted` row before it. So
`POST /config/reload` writes its own `config_reload_attempted` row first, naming the requester and
the requested directory. If the audit log refuses that row, the route answers **503**, nothing
loads or swaps, and an `audit_write_failed` alert keyed `config_reload:inline` is raised. A dry run
writes no such row, because it swaps nothing. Like the gate's row, it says *attempted*, and an
attempt row with no row after it is not proof the reload was refused or cancelled. At least a
refusal, a fault or a cancellation whose own row then fails leaves it alone. An unexpected fault
in the reload now writes a `reload_fault` row after it (BACKLOG #3157). The 503 has the same lost-COMMIT exception as the gate's, stated above, where the attempt
row may have committed after all.

**A reload's `config_reload_failed` row names why in `reason`.** At least these values are
written: `trust_anchor`, `invalid_config`, `not_found`, `unreadable`, `digest_mismatch`,
`no_approved_digest` (reached only past the gate's own check, below), `digest_unavailable`,
`store_unavailable`, `lease_lost` and `reload_fault`. **An operator
reload's faults write a row too (BACKLOG #3157).** On the reload routes, inline, a dry run
included, and released, any error the reload raises that none of the other reasons names is
`reload_fault`, with the error's type name: at least a `FileNotFoundError` or a `PermissionError`
raised by a runner start or swap. A `FileNotFoundError` there is never `not_found`. That reason is
for the config directory itself: at least one that is missing, and one moved away between the
reload's target check and its read of the directory. An executor fault is named by its own type,
at least when a worker-thread hop with no fallback meets it. The row never
carries the error's text. A connector build or build check that the executor refused at submit
with a `RuntimeError`, before a worker took it, or cancelled or failed with an `Exception` before
it began, runs on a thread of its own instead, and on the event loop when that thread's start
raises, whether or not the thread began, unless a thread that began has already taken the build,
with a WARNING in the engine log either way. So a `RuntimeError` from the executor at submit, a
cancellation or an `Exception` from the executor while the build was queued, and an `Exception`
from that thread's start do not fail that hop; a bad config is still refused (BACKLOG #5747). Any
other exception from the executor at submit fails the hop, at least a `MemoryError` from the
pool's own thread start: no fallback runs and the queued build is not cancelled, so a worker that
takes it later may still build it, with nothing left to take or close what it built. The
refused-executor hop list follows (BACKLOG #5755). At least
these hops also fall back, each to a thread of its own rather than the loop, though not quite the
same way: their fallback counts only a `RuntimeError` from the thread start as no thread, so any
other fault starting it, at least a `MemoryError`, is not caught there. Where the executor refused
the work at submit, the hop fails; a start there can also raise after its thread began, so a hop
that failed that way may still run its work, with nothing left to take the result. Where the
executor cancelled or failed the work while it was queued, and the fallback thread's start raised
before that thread began, at least on a `MemoryError`, the work never runs and the caller is always
stranded: it waits with no result until something cancels it, and no WARNING names the hop: the
loop's exception handler, the engine's last-resort handler under `serve`, logs the `MemoryError` at
ERROR, without the hop's name. At least a bound around the hop, such as a DR activation's
`takeover_timeout_seconds`, and the shutdown drain of an in-flight operator reload cancel such a
wait. Where nothing does, the engine must be restarted, and at least a stranded hop that holds the
runner's reload lock where nothing cancels it, or a stranded sandbox session close, which stop waits
on, keeps the engine's own stop from finishing, so the process has to be killed. A hop holding that
lock also blocks a demotion's teardown and every later reload. A start that raised after its thread
began strands nothing there: that thread runs the work and answers the caller. A stranded sandbox
session close that the runner's teardown itself makes hangs a demotion's teardown as well as stop,
since both wait on it without a bound; a detached session close, such as one a graph change left, is
bounded under a demotion and then abandoned. The hops: some trust-anchor reads (at least a lane's
anchor check, the settings preflight and the registry anchor preflight), a reload's target check,
its content snapshot and its reload snapshot of the config directory, its approval check, a DICOM
listener's start and stop, and the sandbox session closes. Only when the thread start raises a
`RuntimeError` does such a hop run on the event loop, which then blocks while it runs: an anchor
read on
a stalled share for as long as the read takes, and a DICOM stop or a sandbox close for as long as
it runs, which includes waiting out an in-flight C-STORE or brokered lookup whose own wait on the
loop then times out and fails it. A C-STORE failed that way can still be committed once the loop
is free, because the commit it waited on was already scheduled, so a re-send by the sender then
makes a duplicate. A DICOM listener's start still fails there, because it starts its accept loop
on a thread of its own. Work still queued behind a busy or hung pool waits for it and is not run
on the loop. Other worker-thread hops have no such fallback, at least: in a reload, the
environment value read, the config load, which runs author code, the bundle fingerprint, which
also reads the config directory, and a connector's own startup check, such as a remote-file
listing; at a load the engine runs, a reload or a DR activation's profile included, the connection
key-file check that `serve` runs as the first registry preflight (`config/key_file_access.py`); in
a DR activation, the cold-seed restore-verify (`pipeline/dr_backup.py`) and the confinement of an
archive the request names; and at serve start and store open, the SMTP alert CA check and the SQL
Server store's certificate pin checks. So a pool that stays broken still fails an operator reload
at the first of these it meets, which comes before either registry preflight. A DR activation on
such a pool aborts before any VIP step, at the latest at its first step, the cold-seed
restore-verify. A pool that breaks later in an activation, once the takeover hook has run, meets
the key-file check under `serve` at the profile's preflight, so the activation aborts there and
the VIP may already have moved. Nor does a rollback on such a pool bring every inbound back. It
restarts, one at a time, the inbounds that were listening when the runner took its reload lock,
which is after the engine has loaded and checked the new config, so an inbound stopped or started
in between is not put back as it was when the reload was asked for. One whose start meets such a
hop is recorded `failed` and stays down after the rollback, while the rollback still tries to
restart the rest. That record alerts once while it stands: a repeat failure of the same class, a
store fault or not, records and alerts nothing new. The row does not claim the old graph is still serving: at least a
fault raised after the swap committed leaves the new one live, and `GET /config/provenance` says
which is. At least these write no such row: a DR activation's reload, and a row whose own write
fails, which is logged. A cluster convergence reload records such a fault with reason
`reload_error` instead (vault BACKLOG #3109). A cancellation is not a fault: an applied reload's
writes `config_reload_interrupted`, and a cancelled dry run or digest capture writes nothing. An
inline reload answers **500** with a generic detail for `reload_fault`; a released one answers 422,
the approve route's answer for a release the engine did not run. A trust-anchor check that the
store stops, by refusing the `auth.trust_anchor` audit read or write it needs, is
`store_unavailable` (BACKLOG #3091). The checks of the file run before any store call, so this
reason is written only for an anchor that passed them. An anchor they refuse is still
`trust_anchor` when its audit row then fails, and so is an anchor file that cannot be read.
Such a refusal may then have no `auth.trust_anchor` row behind it, so the engine log is the record
of it. An inline reload answers **503** for `store_unavailable`; a released one answers 422, as
every refused release does. The engine log carries the store's error. An applied reload on a
cluster node whose coordinator no longer reads it as leader, while its graph still runs, is
refused as `lease_lost` (BACKLOG #5906). "The lease" here is the coordinator's cached
`is_leader()` flag, not a read of the lease row, so it can lag that row. On such a node an inline
reload answers **503**. A request that dual control gates files its hold as usual, since the hold
reads no lease. A release approved on that node is refused with **503** before the gate claims
it, so the request is not spent and can be approved on the leader; the refusal writes an
`approval.node_refused` row against the approver. If the flag goes false after that check and
before the runner's second read, below, the reload itself refuses, and the approval is then
marked failed and answers 422, as every refused release does. If it goes false after that second
read, the release is not refused and runs on this node, as an inline reload would. A release on
the leader, or on this node once its graph has stopped, is not refused for the lease. A dry run
there is not refused for the lease: it swaps nothing and never asks for it. An inline reload
reads the flag first in `Engine.reload_detail`, before its target check. When it reads false the
target check still runs, so a directory outside the reload roots is still refused as denied, and
the reload is then refused before the settings preflight and the config load. A flag that goes
false during the target check is left to the runner's reads. A released reload skips that first read, so its refusal still follows its digest
check. The runner then reads the flag twice: once it holds the reload lock, and again before the
reload stops any listener. Each read is point in time, so what they guarantee is at least this: a
reload is refused when the flag reads false at any read, and a flag that goes false after the
runner's second read is not refused. That reload then
binds listeners and resumes lanes on the node, and `Engine._stop_graph` takes them down only once
the reload ends, since it waits on the same lock. A cluster convergence pass on such a node is
refused the same way, before it loads the config, and retried each interval; the first pass of
such a run logs at INFO with no traceback, the rest at DEBUG. A DR activation's reload would be
refused too, and its `dr_activation_aborted` row names the lease. Only an embedder that skips the
settings check reaches that, since the service settings refuse `[dr]` together with `[cluster]`.
There the activation reads the lease after its archive confinement, again before its store
recovery and again before any takeover hook, and aborts with kind `lease` (**503**) at the first
read that finds the flag false or finds this node a cluster follower. The read before the hook
comes after the store recovery and the seed marker, and its reason says so. A lease lost after
the last of those reads, once any takeover hook has run, is refused at the profile step with kind
`profile` in at least these cases: when the engine's read before the preflight finds it; when
the runner's two reads of a reload find it, after the preflight has read the anchors and written
their rows; and when the graph stopped during the step, as a demotion's teardown stops it, which
the runner reads once its reload holds the lock every teardown also holds. At least this is still
not refused: a lease lost after the runner's second read while the graph keeps running, whose
reload binds and resumes lanes, so the activation is recorded active though the teardown then
takes them down once the reload releases the lock.

**The same store fault would not read as a refused anchor on an operator start or on a connection
test (vault BACKLOG #3746).** A start or restart whose CA check the store stopped would answer
**503**, not the **409** a refused CA answers on an inbound, and its `connection_control` row would
carry `reason` `store_unavailable`. A restart would have stopped the lane before the check ran, so
its 503 would say the connection is left stopped until the next start. The lane would read
`failed`, with a line saying the CA could not be checked. That line would replace one recorded
earlier for any other reason, with one alert. It is written only for a CA its file checks did not
refuse (the `store_unavailable` reason for a reload, vault BACKLOG #3091, says why), so it does
not hide a refusal: a later start failure that is not a store fault, a CA refused once the file
changed included, replaces it in turn, with one alert. The class compared is only whether the line
is a store fault (vault BACKLOG #5146). A later failure in the class the line already records keeps
the line and alerts no more. So a refused CA after an unrelated line, such as a failed bind or
build, keeps that line, and the lane's line does not name the refusal. The refusal shows at least
in the server log and, on an operator start of an inbound, in the 409's fixed detail `trust anchor
refused; see the server log`. Where the CA check wrote one, it shows in the `auth.trust_anchor`
rows too; a CA setting refused before any audit row is written has none. The lane is still held
failed across a reload that leaves its config unchanged. On an inbound the rule holds for any start
failure. On an outbound it holds for a failure raised as a `TrustAnchorError`, as a refused or
store-stopped CA check is; any other outbound start failure records its line and alerts each time. A
refused-CA lane whose line a store fault replaced is no longer kept failed across a reload, so the
next reload reads its CA again. An outbound checks its CA at a start only when it has no connector.
An operator start of such a lane that was paused would leave it paused with its rows pending.

**A lane the store stopped from building would charge no row an attempt, whichever door resumed it
(vault BACKLOG #5147).** The rule is at the claim: while the lane has no connector and its line is a
store fault, each row it claims goes back with its attempts and its place in the lane kept, due
again after a delay that starts at 1 second and doubles each time it passes, to 60 seconds. Rows
taken back before it passes share that deadline, and once a start builds the connector they may
wait out the rest of it, up to 60 seconds, before they are sent. That delay is the engine's,
not the lane's retry policy, and nothing is charged against it. It covers at least a lane that
failed at boot on the fault and was never paused, a schedule's window open, an alert rule's restart,
the calendar's resume and an operator start. A lane whose CA was checked and refused is not covered,
nor is a lane a reload dropped from the graph, which no start can build; the rows of both are still
charged as any connector-less lane's are. A start that builds the connector ends it.

**The pause the operator route leaves a lane in ends at the lane's next start**, which at least an
operator, a schedule or a rule can make. The route's start makes no pause of its own: it leaves a
lane that was already paused, by `auto_start = false` or an earlier stop, as it was. Its restart's
stop half pauses the lane before the check. While that hold lasts, the lane still pages its buildup
and stall, as a lane held after a failed DR build does (vault BACKLOG #5148). An operator stop
after it makes the pause the stop's, and the lane is then silent as any paused lane is; the route's
restart, while the store still stops the check, holds the lane again and it keeps paging. A #122
halt or a schedule's window close does not silence it either. A lane the DR run-profile parks is
silent, as that park is by design.

A connection test the store stopped would report `success: false` with one fixed line, and the row
the route writes to `audit_log.detail` would carry that line and the same `reason`. The
`connection_control` row of a start or restart answered this way is fail-soft, as is that row for
any refused inbound start or restart, and so is the `connection_test` row of a test stopped in its
CA check step, before its connector is built. A store that also refuses the row would leave the answer
standing, and the row's loss would be logged at ERROR. Any other test's row stays required. A
refused start's or restart's row carries `refused` true beside the lane's `running`, so it cannot
read as a completed action.

**An inline, released or cluster convergence reload's `config_reload` row names that reload's own
config (vault BACKLOG #2257, #3109).** It is built from the reload's own result: its directory,
connection counts and the digest it took before the swap. A convergence reload's row can also
carry `initiator_digest`: the unsigned digest read from the shared `cluster_config` row, never
authenticated. The row is written after the swap, so a
second reload can move the engine on first. The row then still names
its own config, but is marked `superseded` and `baseline_unchecked`, so the next start passes over
it and does not compare against it. Only a committed reload that moves the engine's loaded
fingerprint counts. A later reload that fails and rolls back does not mark the row. The check
runs just before the write, so a change after it is not caught.

**A released reload loads only the config its approval named (vault BACKLOG #2596).** When
dual control holds a reload, the hold's `params` carry `fingerprint`: the ADR 0041 D1 content
digest of the target directory, taken at request time. An approver sees it in the queue. At
release the config source's trust check runs before the directory is read. It stats paths and
reads no file's contents. The release then reads the directory once, into a snapshot, and checks
that snapshot's digest against the approved one before any config module runs. The load compiles
and runs that same snapshot, and the `config_reload` row records its digest. So the config
modules, helpers and tables checked are the ones the loader runs, and an edit to them on disk
during the load is neither run nor recorded. The limits below name at least one import that runs
from disk instead. On a store that holds an in-process key, the approval covers `serve`'s
environment value file wherever `[environments].base_dir` puts it. A store with none binds a value
file outside the config directory to nothing, as a later paragraph says. In the config directory's
`environments/` folder the digest
folds it. Elsewhere, the default layout, the release reads it into the snapshot and checks it
against a keyed binding the hold took at request time, which the next paragraph describes. In
either place a reload with `serve`'s value provider vets the value file before it reads the config
directory: the file, its folder, and, along the links a walk that models the open follows, the
real folder holding each link, a folder link anywhere in its path included, each such link
itself on Windows, and the real file and folder the links lead to (`_link_chain` in
[`config/wiring.py`](../messagefoundry/config/wiring.py), vault BACKLOG #6654 item 5). Where a
link leads to a file that is not there, the last folder the walk reaches on the way to it is
vetted. A start vets
the file and the links it follows the same way when the engine is built, before its first load
reads the directory; where the value file is not there and no link leads to it, that check does
not vet its folder. On Windows the open can resolve the `..` of a relative link reached through
a junction against the path through the junction, not the real folder the walk reached
(measured), so a relative link target holding `..` met after the walk crossed a junction is
refused, whether or not a file is there. The refusal holds for the rest of the walk, so it also
refuses some layouts the open would land on safely, such as one with an absolute link between
the junction and the relative link: it fails closed. The check also stats the value file through the open's own resolution and
refuses it where that and the walk disagree: one reaches something and the other reaches
nothing, or `os.path.samefile` says they reach two different ones. That refuses at least a
value file whose final link names a file with a trailing separator, which the open cannot read
but the walk reads as that file; it is refused rather than read as a missing file. Where some
other gap in the walk's model leads it and the open by different routes to the same object, or
to nothing, the check passes, and what only the open's route passes through can go unvetted,
the folder where a writer could plant the file before a read included. `MEFOR_ALLOW_INSECURE_CONFIG_SOURCE` downgrades
neither refusal. A
folder holding a link is judged by the rule the file's own folder is, so a link that sits directly
in `C:\` or `C:\ProgramData`, as Windows ships them, is refused. The file or folder vetted, or a
name along the links it follows, that cannot be stat'ed, for any reason but nothing being there,
is refused rather than skipped, and on POSIX so is one whose `stat` by the policy's own read
fails after that, past the dev/test escape too ([SERVICE.md](SERVICE.md), *A path the check
cannot read*). On Windows a name in the path or in a link's target that holds a
colon, or ends in a dot or a space, is refused, as `anchor_path.windows_chain` refuses it: there
the open can reach another object than the walk would vet. The walk stats each name from the
root, so on Windows a value or settings file is refused where the engine's account may traverse a folder above it but not read
its attributes, though the open would succeed. That vet misses at least the folders above each of
those folders, the folders a `subst` drive letter stands for, and every other `environments/*.toml`
file the snapshot reads but never applies.
Where that value file alone cannot be read, the
reload is refused, released or not, rather than reading it again from disk. Where the config
directory cannot be read whole, a value file in its `environments/` folder included, a released
reload is refused and an ungated one still reads the values from disk. `serve` parses
it from the same snapshot, so an edit to it during the load does not apply, and a value file
created or removed since the snapshot is refused. Every engine shard and cluster node shares one
config directory by contract, and is expected to read the same value file too. Nothing checks
that, and a value file outside the config directory is not shared with it. A node whose value file
there differs refuses as `digest_mismatch` a hold filed through another node, as the cluster limit
below says, and so does a node started with another `--env` name. Otherwise, at least where an
embedded engine has another value provider, the
release reads the values from disk and then takes the digest again, which refuses a change made in
between to a file the digest covers. If the digest differs, nothing loads and nothing swaps. The running graph keeps
the environment values it had. A reload applies the values it re-read only with the swap, and a
rolled-back swap puts the old ones back. A dry run checks the values and never applies them. The
approve answers **422**, the request moves to `failed`, and a `config_reload_failed` row records
reason `digest_mismatch` with `approved_fingerprint` and `current_fingerprint`. A hold whose
params carry no digest, or one not of the form the engine writes, is refused before its claim
instead (vault BACKLOG #3192): the queue marks
it `release_blocked: "params_no_fingerprint"`, the approve answers **409** and writes an
`approval.params_no_fingerprint` row, nothing runs, and the request stays pending for a reject.
A hold with no usable digest whose release skipped the gate's check is still refused by the
executor, with reason `no_approved_digest` where it reaches the digest check. A release that
cannot take the digest now is refused with reason `digest_unavailable`, and the engine logs the
cause at WARNING. The requester asks again, and a second approver reviews the new bytes.

**What the published config digest does and does not reveal (vault BACKLOG #2596).** The ADR 0041
D1 digest is an unkeyed SHA-256 fold, published at least in `GET /config/provenance`, in the
`config_loaded`, `config_reload` and `config_reload_failed` audit rows, and in a held reload's
`params`, which every approver sees. Anyone holding a candidate file can recompute it, so it
reveals whether a reader's guess at every covered file's bytes is right. It never folds the
environment value file a reload reads from outside the config directory, which can hold
credentials, so no published digest changes with that file's bytes. A held reload binds that file
instead with `params.value_file`, an HMAC-SHA256 under a key HKDF derives from the store key (the
`Reload hold value-file binding` row in
[ASVS-L2-PHASE0-CHANGES.md](ASVS-L2-PHASE0-CHANGES.md)). A reader without the store key cannot
test a guess against it; anyone with the key can. A release whose value file is not the one bound
is refused as `digest_mismatch` with `value_file_check` set to `mismatch`, and the two published
fingerprints in that row are equal. A binding no key the store holds can check, as after a
rotation drops the retired key, is refused as `digest_unavailable`. A store with no in-process key, a keyless store or a Vault
Transit cipher, binds nothing: the release then applies whatever value file it reads, as it did
before the file was read into the snapshot, and logs a WARNING naming the file. A value file
inside the config directory's `environments/` folder is still folded into the published digest,
so there the digest is a test of a guess at its secrets.

**A release refused before the digest check never reaches it.** At least the settings preflight
and the config source's trust check run before it. So where the trust check refuses rather than
warns, a tamper that also loosens the permissions on a file it covers, such as a config module,
is refused as `invalid_config`, not `digest_mismatch`. A `WiringError` refusal made before the
check, by those two or another step, writes a row carrying `approved_fingerprint`, the approval's
digest, and `approval_digest_check` set to `not_reached`, and no `current_fingerprint`, because no
digest was taken. A missing, unlistable or disallowed directory is refused before the check too,
with its own reason and neither field. A refusal after the digest check passed carries neither
field either, whether the approved bytes caused it or an input the digest does not cover, such as
a `MEFOR_VALUE_*` variable or a connection's CA file. The value-file binding is checked with the
digest, so its refusal carries both fields and `value_file_check`. The second
digest above is the exception: it refuses as `digest_mismatch` with both fields, or as at least
`digest_unavailable` or `not_found`, as the first check does.

**Every start and reload refuses a config directory holding a file the load reads that the engine
cannot read, a `_` helper no module imports included.** An unreadable file or folder under
`environments/` is left out, because the load never reads it. A released reload reads strictly, so
it refuses that too, as `digest_unavailable`.

This digest fails closed, unlike the provenance fingerprint, which skips what it cannot read. A
file or folder it covers that cannot be read gives no digest at all, never the digest of the rest.
A directory that is gone when the digest first lists it is refused as missing. So is a name or
path too long for the filesystem, or a name Windows refuses. A directory removed after that first
listing is not refused as missing. The digest covers the files it still finds, down to an empty
bundle. That digest does not match an approved bundle that held files, so the release is refused
as `digest_mismatch`. A file that goes between its stat and its read gives `digest_unavailable`
instead.

At least these requests file no hold, because their release could only be refused. Each is
answered and audited at once, as an inline reload's refusal is:

- a directory outside the reload roots, or a missing one;
- a directory the engine cannot resolve or list, such as one under a parent the service account
  cannot traverse. Its reason is `unreadable`;
- a directory holding a covered file or sub-folder that cannot be read. Its reason is
  `digest_unavailable`, with `approved_fingerprint` and `current_fingerprint` both null.

The engine logs the cause of the last two at WARNING. None writes a `config_reload_attempted` row,
because nothing was attempted. A repeat request joins an open hold only while the digest is
unchanged. An ungated reload takes no request-time digest. At least these limits remain:

- the digest is sealed only on a store that holds a key. There the whole request row carries an
  integrity seal, so a writer to the `pending_approvals` table who replaces the digest leaves a
  request the gate refuses. The seal does not stop an older sealed copy of the row being put back,
  and a keyless store checks nothing (vault BACKLOG #2592);
- the digest covers what `config/fingerprint.py` hashes and no more. The release reads a
  `MEFOR_VALUE_*` variable and the secrets directory after the digest check, so an edit to either
  changes the values a release applies under an unchanged digest. So does an edit to the value
  file outside the config directory on a store with no in-process key, which binds no value file,
  as the paragraph on what the published digest reveals says. The second digest samples the files, so where an embedded engine's other value
  provider reads a value file under the config directory, an edit to it reverted before that digest
  is not seen. The second digest also refuses an edit to any covered file made after the first,
  though the load runs the snapshot the first one checked.
  The loader compiles each config module, and each `_` helper a config module imports with an
  `import` statement, from the snapshot. A module reached through the ordinary import system runs
  from disk, a matching `__pycache__` file included, so the bytes that run are not the bytes the
  digest covers. At least `importlib.import_module`, and a sibling import while the config directory
  is on `sys.path`, reach it that way;
- the request-time digest is taken before the route checks its step-up proof;
- the digest checks that each folder it reads can be listed, and then lists it again. A folder
  removed between the two is left out of the digest;
- a directory moved away during a release is recorded as `not_found`, not as an edit, unless the
  move lands while a digest is reading it;
- a value file, or a config directory, on a drive letter this process does not have reads as
  absent, not as a fault, even where the letter is mapped in another session. For a value file an
  `env()` reference with a default then takes that default, with no refusal. A share Windows
  reports it cannot reach (errors 53 and 67) is a fault, and a start or a reload that reads the
  value file there is refused;
- a DR backup bundle's config digest is a separate, ordinary read, not the digest above, and it
  can be partial. `include_config` under
  [`[backup]`](CONFIGURATION.md#backup--scheduled-dr-backup--restore-verify) gives at least part
  of what the backup records of that, and of what it does not;
- a swap that fails while reconciling outbound connections does not roll those connections back.
  Any it already rebuilt keep the new graph's settings and values;
- a repeat after an edit files a second hold and leaves the first pending. The first is refused
  at release unless the edit is reverted, and then it can be released;
- in a cluster, the release compares the digest with the disk of the node that handles the approve,
  which may not be the node that took it;
- a value file anywhere but the config directory's `environments/` folder is parsed as values from
  no start snapshot, one inside the config directory under another `[environments].dir` included, so
  no start digest names it as the values the start applied; at least one in `codesets/` can still be
  loaded and folded, as a code-set table. With `serve`'s value provider, a value file in the
  `environments/` folder is
  parsed from the load's snapshot, the one the start's `config_loaded` digest folds, so that digest
  names the value-file bytes the start applied (vault BACKLOG #2596). The digest folds every `.toml`
  file the load could list and read in that folder, so it also names bytes the start never parsed:
  another environment's value file, and in the default layout, where the start's value file is
  outside the config directory, a same-named file left in that folder. Where the load could not read
  the start's own value file in that folder, the start applies the values read when the engine was
  built, which no digest names, and the digest names the file, or a folder holding it, as left out.
  An embedded engine whose provider cannot read a snapshot, or whose start does not call
  `Engine.apply_start_env_values`, resolves its values when the engine is built, so its digest may
  name `environments/` bytes it did not apply;
- a restart, a cluster convergence reload, a DR activation and a sandbox worker respawn check no
  approved digest. Whether a restart under dual control refuses an unapproved digest is an open
  owner question.

Unlike a reload, a released dead-letter replay fails closed (vault BACKLOG #2624). Its `dead_letter_replay` row
commits in the same transaction as the re-queue. So when that row fails, nothing is re-queued, the
request moves to `failed`, and `approval.failed` names the error type. A released purge does the
same with its `connection_purge` row, which names the outbound, the scope and the count and is
attributed to the requester (vault BACKLOG #3217). A released purge re-reads the refusals the route
makes about its target, through `_purge_target_refusal` (vault BACKLOG #3798). The release skips at
least if no graph is loaded, or the outbound has left the graph, is running, or is owned by another
engine shard, or if this node does not hold the cluster lease (BACKLOG #5792). It cancels nothing, writes no
`connection_purge` row, and its `approval.approved` row records the route's refusal text as the
skip. The operator clears the cause and requests the purge again. The on-box row is whole. Its
off-box copy is cut at the bound stated for `approval.standing_shown` above, and this row's detail
puts the request id, the operation, the requester and the count before the reason. So the copy may
lose the reason. The requester's name is the field that can use up the bound, so a long requester
name can leave no reason at all. Read the reason on-box. A held purge whose stored scope
is neither `top` nor `all`, or whose stored name the route would not admit, cancels nothing either.
No request files one and no operator act clears it, so it answers 422, moves to `failed`, and
`approval.failed` names the error type; a WARNING in the engine log says why. The queue does not predict this refusal: `release_blocked` stays `null`, as
for the operation's other own refusals, and the request is claimed first.
At least one case does not fail closed: a COMMIT the server applied whose reply was lost, the same
exception the claim has. The re-queue or the cancel and its row are then committed, and the gate
still tries to move the request to `failed`. That row is not forwarded off-box, and no alert says
the operation ran (vault BACKLOG #3324). Before you request a `failed` replay or purge again, look
in the local audit log for a `dead_letter_replay` or `connection_purge` row written when it ran.

**An audit or store outage that refuses writes answers a mapped status on at least these approval
paths (vault BACKLOG #2255).** A refusal runs nothing, so a refusal whose own audit row fails still
answers **409**: that is at least `approval.too_early`, `approval.stale_requester`,
`approval.no_longer_gated`, `approval.params_unreadable`, `approval.params_no_requester` and
`approval.params_no_fingerprint`. An `approval.node_refused` refusal answers the status its
operation raised, at least **503** for a config reload approved on a cluster node that lost its
lease, whether or not its row is written. A claim, a rejection or a resolution that the store cannot write with
its audit row answers **503**. The request does not move, except where a COMMIT lands despite the
error, as stated for the claim above.

When an audit row write fails, the gate logs it at ERROR and pages `audit_write_failed` on at
least these paths. The alert is keyed `approval:<id>` and carries the row's action name. A
resolution's lost `approval.approver_provenance` row is keyed `approval:<id>:resolve` instead, so it
cannot fold into a lost release flag on the same request (vault BACKLOG #3438). A lost
`approval.standing_shown` row is keyed `approval:listing`, because it belongs to a listing rather
than to one request. A lost `approval.seal_check_unavailable` row is keyed
`approval:<id>:seal-check`, so it cannot fold into a lost request or outcome row on the same
request.

- a refusal's row, or an outcome row written alone after its status. The log line carries the
  row's detail;
- the `approval.standing_shown` row a listing writes. The log line carries the row's detail, the
  caller and their address;
- the `approval.approver_provenance` row a release or a resolution writes after it has gone ahead.
  The log line carries the row's detail;
- the request or repeat write, except one that reads back as held, as below. The log line names
  the actor and the operation;
- a claim, a rejection or a resolution that answers 503, and a claim whose approve was cancelled.
  The log line carries the exception, not the row's detail;
- an outcome whose status write found the row moved, where the read-back does not find this
  write's row at its status and decision time, as below. The log line carries the row's detail;
  on an interrupted or failed outcome its `recorded` or `compensated` field reads `false` where
  another caller moved the row, and `unknown` where the read-back cannot tell;
- the best-effort `approval.seal_check_unavailable` row, below. The log line carries the row's
  detail.

**Under `vault_transit`, a request whose seal Vault transit cannot check may get a best-effort,
throttled `approval.seal_check_unavailable` row under the actor `system` (vault BACKLOG #8202 item
146).** The gate pages `authority-seal-transit` and tries the row, naming the request whose seal
went unchecked, not who was refused, from where, or for which act. A route that meets it answers
**503** with `Retry-After`; the gate's own read-back after a failed write, and the restart
reconcile, meet the same check, try the row and answer nobody. The row is not tried when the check
met an error that chains an `OSError` (at least a connection error, a timeout, a TLS handshake or
certificate-verification failure, a missing CA file, or a reply head the HTTP client could not
parse) or a gateway or server
timeout reply (HTTP 408 or 504), so the refusal does not hold the store's writer lock for an audit MAC; that row is logged and paged as
lost. Where it is tried, the 503 does not wait on it.
Where it is tried it may still fail to write;
[ADR 0217](adr/0217-an-unverifiable-transit-row-seal-is-denied-like-a-failed-one-and-the-ad-reconciler-ends-sessions-rather-than-holding.md),
*Open audit gaps*, states how, and what stays open.

For some failed writes the gate logs at ERROR and pages nothing. At least this one: a restart
cannot move a leftover `executing` row to `interrupted`.

An outcome's combined write can fail while the status write that follows finds the row already
moved. The gate then writes no row alone, and reads the row back (vault BACKLOG #3193 N1). If it
reads at the outcome's status with that write's decision time, the combined write committed and only its reply
was lost, so its row is in the local audit log but not the off-box copy, which the store writes
only after a commit it saw succeed. The gate logs at ERROR and pages `audit_offbox_copy_missing`,
keyed `approval:<id>` with the row's action name. If the row reads otherwise, or cannot be read, it
logs at ERROR and pages `audit_write_failed`.

The `audit_write_failed` alert's reason says the row was not written or its write's outcome is
unknown: a COMMIT can land despite the error, as stated for the claim above, and a row the step-up
return audit budget sheds is never written.

A call can be cancelled mid-write, for example by the request timeout. The gate then writes no
ERROR line and no alert for at least two writes: a rejection, and a refusal's row. The gate
shields at least the request or repeat write, the claim, each outcome and a resolution from a
cancel. Those writes finish on their own, and log and page as above.

A store that refuses a READ on the approval routes answers 503 for at least the queue, the request
row and the requester's `users` row (BACKLOG #3157). The gate logs it at ERROR, at most once per
five minutes for each kind of read, and pages nothing, because a read loses no audit row. Nothing
is decided or run.
The queue's own read of each requester's `users` row, which predicts a refusal (BACKLOG
#3189), is the exception: a fault there leaves that requester's requests with no prediction, the
queue still answers, and the fault is logged at ERROR once per requester on every listing. Approving
the request reads the row again and answers 503 as above.

What this does not cover, at least: a request or a repeat whose write fails, and that does not
read back as held, is not mapped. It answers a raw 500, or the request timeout's 503 when the call
is cancelled. At least these reads are not mapped either, and can answer a raw 500: the
requester's roles and scope, which the release reads through the auth service, and the
open-request read a reload or purge makes before its step-up to answer a repeat. A read that fails
on a programming defect, rather than a store fault, is raised as it is.

**A failed request write is read back, and the write outlives its caller (vault BACKLOG #3193).**
The request and its `approval.requested` row are one write, as above. When that write reports an
error, the gate reads the request back by its id. If it is held and its seal holds, the COMMIT
landed and only its reply was lost. The gate then answers the same **202** with that id, logs a
WARNING, and still pages, as `audit_offbox_copy_missing` (vault BACKLOG #3193 N1). Its row reaches
the local audit log but not the off-box copy, which is written only after a commit the store saw
succeed, and the page is what reports that gap. A cancel reaches the caller at once, while
the write finishes on its own, and the shutdown drain waits for it.

A retry can still file a second request. At least these cases leave the request held while the
call fails or never answers:

- the read-back fails, or finds a row whose seal fails. The gate raises, logs at ERROR and pages.
  A row whose seal fails can never be released;
- the read-back finds nothing, and a COMMIT still finishing on the server lands after it. The gate
  raises, logs at ERROR and pages, saying that most likely nothing is held;
- a call cancelled while the write runs, for example by the request timeout. The write lands, and
  the requester gets the timeout's 503 rather than the 202. The gate logs a WARNING naming the
  request;
- a repeat whose `approval.request_repeated` row fails. The earlier request it named stays held.

A retry files nothing new when the repeat rule above joins it to the held request. The rule misses
it in at least these cases:

- a different user retries, or the captured parameters differ. At least two gated operations capture
  the requester's name, so a rename counts. Both requests can be released, so the operation can run
  twice;
- an approver claimed the held request before the retry. It may already have run, so releasing the
  new one can run the operation twice;
- the held request was rejected or expired before the retry. It can never be released, so the new
  one is the only live copy;
- dual control stopped gating the operation, so the retry ran at once. If the operation is gated
  again before the held request expires, an approver can release that one too.

**A release records what happened to it (BACKLOG #1562).** The gate claims the request as
`executing` before it runs the operation, so two approvers cannot both release it. It then settles
the row to one of three outcomes. Each move carries its own audit row, after the
`approval.release_attempted` row:

| Status | Meaning | Audit row (against the approver) |
|---|---|---|
| `approved` | The operation ran and returned | `approval.approved` |
| `failed` | The operation raised, or the release was cancelled before it started. It did not complete | `approval.failed` |
| `interrupted` | The release was cancelled while the operation ran, for example by the request timeout. Or the released operation was cancelled while the approve itself was not, at least by the shutdown drain or by a cancel of a task the executor awaited; the approve then answers 503 (BACKLOG #5903). Or the engine process that claimed it restarted before it recorded an outcome. Or an operator interrupted a release stranded in `executing`. It may have done none, some or all of its work | `approval.interrupted` (against `system`, with `reason` `engine_restart`, when a restart finds it; against the operator, with `reason` `operator_interrupt`, when an operator interrupts it) |
| `resolved_applied` | An operator checked an `interrupted` release and recorded that its effects were applied | `approval.resolved` (against the resolver) |
| `resolved_not_applied` | An operator checked an `interrupted` release and recorded that its effects were not applied | `approval.resolved` (against the resolver) |

The operation has run, or its outcome is unknown, by the time one of the first three is written, so
that write never fails the call. If the move and its row cannot be written together, the gate
writes the status alone, so an audit outage never leaves the row at `executing`. It then writes the
audit row alone. If that fails too, the loss is logged at ERROR and pages `audit_write_failed`.
One case skips the row: the combined write fails, and the status write that follows finds the row
already moved. The gate then writes no row alone and pages, as above.

Nothing retries an `interrupted` request. Re-running an operation that may already have run would be
worse than a stuck row, so an operator has to check the operation's own effects. `GET /approvals`
lists `interrupted` rows after the pending ones, each with its `status`, the approver who released it,
and its `decided_at`. Once the operator has checked, `POST /approvals/{id}/resolve` with
`{"outcome": "effects_applied"}` or `{"outcome": "effects_not_applied"}` records the finding and moves
the row to the matching `resolved_*` status (owner ruling 2026-09-26). The resolve:

- needs `approvals:approve` **and a fresh step-up** (`require_step_up`), as approve does since owner
  ruling 2026-10-13 (#3241 R4); reject does not ask for one. The console's resolve and approve ask
  for the same (see the /ui route map). A stale window
  lands the operator back on the page to choose again; the outcome is never re-posted for them;
- refuses the original requester with **403**, keyed on the user id like the self-approval refusal. The
  approver who released the request may resolve it;
- **never runs the operation again**, whichever outcome is chosen. If the effects are missing, request
  the operation afresh, through dual control;
- answers **409** for a row that is not `interrupted`, including one another operator resolved first;
- writes `approval.resolved` against the resolver in the same write as the move, naming the
  requester, the releasing approver, the outcome, the new status and the row's earlier `decided_at`
  as `interrupted_at`. If that write raises anything but a seal refusal, the resolve answers **503**
  and pages `audit_write_failed`. A resolver who loses a race
  moves nothing and writes no row. The row keeps the releasing approver;
- flags a resolver whose account changed after the request, and still resolves (BACKLOG #2125). It
  runs the approver check below on the resolver, against the request time. Once the row has moved,
  it writes `approval.approver_provenance` with `act` `resolve` and raises the same alert, keyed
  `approval:<id>:resolve`. A resolve that answers 409 or 503 is not flagged, even where its COMMIT
  landed despite the error. The check compares against the request time, not `decided_at`,
  so a row left `interrupted` for a long time also flags a routine password change or TOTP
  enrolment made while it waited. This is a seat decision under owner delegation
  2026-10-08, not an owner ruling.

`GET /approvals` lists at most 100 `interrupted` rows, oldest request first, so the requests that
have waited longest are never the ones cut off.

**A restart settles its own leftover releases (BACKLOG #1562).** At least three things leave a
row at `executing`. A process can die mid-operation. A release's outcome write can fail twice: if
the operation ran but the move from `executing` to `approved` fails even when written alone, the
error is logged and the release still succeeds, because an error would invite a new request that
runs it twice. The gate still tries to write the `approval.approved` audit row. And a claim can
commit after its reply was lost, so nothing ran. The status cannot tell these apart, so the
restart claims no outcome for any of them.

The claim records which engine process owns the release, in the row's `claim_owner` column. At its
next start, before the API serves an approval, that process moves each `executing` row it owns to
`interrupted`, with an `approval.interrupted` row; so does the catch-up an embedded engine shard
runs once its name is known. Each row is in the same write as its move, written against `system`,
and carries `reason` `engine_restart`, the claim owner and the claim time. The move keeps the row's `decided_at` as the
claim time, so an `interrupted` row a restart settled shows when it was claimed, not when the
engine restarted. Nothing re-runs. The operator checks the effects of an `interrupted` row and
resolves it as above. A move that fails is logged.

Engine shards and cluster nodes share one store, so a process touches only its own rows: a
sibling's `executing` row may be a live release. The owner is:

| Engine | Claim owner | Same after a restart? |
|---|---|---|
| A plain `serve` | `engine` | Yes |
| An engine shard of a multi-shard config | `shard:<id>`, the `serve --shard` name | Yes |
| A `[cluster]` node | `node:<node_id>` | Only when `[cluster].node_id` is pinned |

A row owned by another process is left alone and logged at WARNING at each start, with its owner and
claim time. The start reads other owners' rows apart from its own, so its own rows never fill that
read and hide a sibling's. If that owner never returns, as with an unpinned cluster node, the row
stays `executing`. Nothing settles it on a timer, because no check here can tell a dead owner from
a slow one. An operator settles it instead, through two routes (owner-delegated decision of
2026-10-29, `d20261029T205247402-81159c`):

- `GET /approvals/executing` lists `executing` rows, up to the store read's cap and leaving out
  any that fail their seal, with its claim owner, its claim time,
  whether this process owns it, and what an interrupt would judge of its owner now. It needs
  `approvals:approve`. `GET /approvals` does not list `executing` rows.
- `POST /approvals/{id}/interrupt` moves one to `interrupted`, so it takes the resolve above. It
  needs `approvals:approve` and a fresh step-up, and it refuses the original requester, **403**, as
  the resolve does, comparing user ids; a row with no recorded requester id is refused, **409**. It
  never runs the operation and never records an outcome. It judges the owner in three tiers:

| Owner | The interrupt |
|---|---|
| This process is running the release, or still writing its outcome | refused, **409** |
| `node:<id>`, and that node's heartbeat is fresh | refused, **409** |
| `node:<id>`, and the heartbeats cannot be read | refused, **503**; try again |
| `node:<id>`, on an engine that is not a cluster node and reads no heartbeats | refused, **409**; interrupt from a cluster node |
| `node:<id>`, and the heartbeat has lapsed or the node is gone | moves the row |
| `shard:<id>`, `engine`, no owner, or any other name | moves the row only with `{"attest_owner_stopped": true}`, a JSON `true` and nothing a parser could coerce to one (any other value is **422**), the operator's word that no process under that name is running; otherwise **409** |

A cluster node whose `[cluster].node_id` is not pinned comes back under a new id, so its old claims
read as a lapsed heartbeat here and can be interrupted without an attestation. The heartbeat is the
`fresh` reading `/cluster/nodes` shows. A fresh heartbeat on this process's own node id refuses too,
even for a row this process is not running.

The move is guarded on `executing` and on the claim owner it judged, so a row that moved or changed
owner since answers **409** and moves nothing. Its `approval.interrupted` row is in the same write,
against the operator, with `reason` `operator_interrupt`, the claim owner, the tier as `liveness`,
and `owner_stopped_attested`. If that write raises anything but a seal refusal, the call answers
**503** and pages `audit_write_failed`. The move keeps `decided_at` as the claim time.
An attestation is the operator's word, and nothing checks it. A row interrupted while its owner was
in fact still running it is recorded when that owner writes its outcome: the outcome write finds
the row moved and logs it, and the outcome row is written alone. If that outcome write raised
instead, no outcome row is written alone, and it pages `audit_write_failed`, as the list above says.

A row claimed before the column existed has no owner, and the first process to start treats it as
its own. Two plain `serve` processes over one store would share the `engine` owner; that layout is
unsupported anyway. A second app over the same engine leaves alone a release a gate in this process
is running, but still moves this process's other unsettled claims and records them with reason
`engine_restart`, so build one app per engine.

An app embedded around an engine (`create_app(engine=...)`) can start before its engine holds its
graph, when the engine shard's name is not known yet. Its start then puts the reconcile off, and
the first queue read that finds the owner known runs it, over rows claimed before the app started
(BACKLOG #3252). A release made before the engine holds its graph claims under `engine` and keeps
that owner for the app's life, so start the engine before the app serves approvals.

**A request must also be old enough before it can be approved (ASVS 2.4.2).** The expiry is a
ceiling. `[approvals].min_dwell_seconds` is the floor, default **2 s**. An approve that arrives sooner
gets **409** and writes an `approval.too_early` audit row against the approver, with the request's age
and the floor. The 409 carries `Retry-After` with the remaining wait in whole seconds, and the engine
raises an `approval_too_early` alert keyed `approval:<id>`, carrying the operation key and a fixed
reason (BACKLOG #287). An age below zero is a clock behind, not a fast approver, and raises no alert. The request stays **pending**, and nothing retries it: the approver approves again. The
check is inside the approval gate itself, so every release path meets it. Setting the floor to `0`
removes it. A floor below the default, or `0`, can be named as a loosening (see
[SECURITY-LOOSENING.md](SECURITY-LOOSENING.md)). When requests expire, a floor as long as the expiry window is refused at startup, because
no request could ever be approved.

**Where the default comes from.** It is **provisional**, and it comes from published human-timing
research, not from a timed session. The keystroke-level model (Card, Moran and Newell, "The
keystroke-level model for user performance time with interactive systems", *Communications of the ACM*
23(7), 1980, pp. 396-410) gives these operator times:

| Operator | What the person does | Time |
|---|---|---|
| M | prepare mentally: see the request and decide | 1.35 s |
| P | point at a target | 1.10 s |
| K | press a key or button (the fastest typist the model lists) | 0.08 s |

To release a request a person must at least see it and decide (M), pick out that one request (P), and
submit (K). That is about **2.53 s**, even with the request on screen the instant it exists. The
console's Approvals page has an Approve button beside each request another user raised, and that is exactly this path: see
it, point at the button, click. From an HTTP tool, `POST /approvals/{id}/approve`, the person must carry
the request's 32-character id into the command. Pointing at it costs P, and typing
it costs 32 K, about 2.56 s, so the bound holds either way. The default sits about 20% below 2.53 s,
because M and P are averages and some people are faster. The margin is a judgment, not a measurement:
nothing here shows that no person is ever faster than 2.0 s. The aim is that no genuine reviewer is
refused.

**What the floor does not do.** It refuses a release faster than the published figure above allows
for, and the alert makes that refusal visible. It does not otherwise detect automation.
`GET /approvals` publishes each request's `requested_at`, and the 409 names the wait, so a script that
waits out the floor is not refused and raises no alert. The floor also compares two wall-clock readings. A
clock that jumps forward between request and approve lets a release through early, by the size of
the jump. That happens on one host after a clock step or a VM resume. It also happens across hosts
that share a store, when the approver's clock runs ahead. A clock that runs behind refuses for
longer, and the 409 states the real wait.

**The requester is re-checked at release (ASVS 8.3.2).** A request can wait hours for its second
approver, and the requester's authority can be withdrawn in that time. So the release reads it again.
It refuses with **409** if the requester's account is gone or disabled, or no longer holds the
operation's permission (`messages:replay`, `messages:purge` or `config:deploy`). It also refuses if the
requester has left the channel scope the operation needs. The refusal writes an
`approval.stale_requester` audit row against the approver, with a reason slug, and raises the
`approval_stale_requester` alert. The request stays **pending**, so an approver can reject it. If the
requester's authority comes back inside the expiry window, the request can still be released.

The check reads the **engine's copy** of the account: its user row, stored roles and channel scope. A
local disable, delete, role change or scope change is seen at once. **A directory (AD) change is seen
only after it reaches that copy.** The reconciler below revokes an absent principal's sessions but
does not disable its row. It re-diffs roles only for principals that hold a live session. It never
writes channel scope, so a scope the directory narrowed reaches that copy only at the requester's next
login. So an AD requester who was disabled, deleted, demoted or narrowed in the directory after making
a request can still pass this check. Probing the directory at release is not built.

**One Administrator is enough to defeat dual control (BACKLOG #315).** The control cannot prove
that two people concurred, and nothing in the engine can. Only an Administrator holds
`approvals:approve`, and every Administrator also holds `users:manage`. So an Administrator can create
a second Administrator account and choose its password. An Administrator can also take over an
existing one: `POST /users/{id}/reset-password` returns the temporary password to the caller, and
`POST /users/{id}/reset-mfa` removes the target's second factors. Either way, that one person can then
request an action and approve it. Creating accounts and changing roles cannot be placed under
approval, because `[approvals].operations` has no user-management key. The server does refuse
self-approval by user id. A second account is a second user id, so that refusal does not stop this.

An auditor would be wrong to read `approval.approved` as proof that two people agreed. Treat it as
proof that two accounts did.

What the engine does instead is make the cheap routes loud. It refuses none of them:

| Signal | When | Where it goes |
|---|---|---|
| `approval.approver_provenance` audit row and `approval_approver_provenance` alert | A release goes ahead and the approver's account was created, had its password changed, or enrolled TOTP **after** the request was made. A resolution of an `interrupted` release does the same for the resolver's account (BACKLOG #2125) | Audit row against the approver or resolver, with their `client` address (ADR 0150). Its `act` field is `release` or `resolve`. Alert keyed `approval:<id>` for a release and `approval:<id>:resolve` for a resolution, carrying the changed facts only |
| `administrator_granted` alert | `POST /users` creates an account with the Administrator role, `PUT /users/{id}/roles` adds it, `PUT /ad-group-map` newly maps a group to it, or a directory sign-in's role sync or a directory reconcile pass newly gives an account the role (vault BACKLOG #2610, #3141), or `provision-admin` grants it at the host (vault BACKLOG #3849) | Alert keyed `user:<username>` or `ad-group:<group>`, naming the granting administrator, `<directory>` for a directory sign-in or reconcile pass, or `cli:<OS user>` for `provision-admin` |
| `client` on the `user.created` audit row | An account created through `POST /users` or `POST /users/directory` (BACKLOG #2021) | The creating administrator's address, like the approval rows |
| `account_created` notice | An account created through `POST /users` or `POST /users/directory`, neither of which creates one without a notification address (BACKLOG #2018, #2021) | The new account's own notification address |

**These signals miss at least five routes.** Each ends in one person holding two approver accounts
with no page.

- **Takeover before the request.** An existing Administrator's password and second factor are reset
  before the request is filed. All three timestamps predate the request, so the release is not
  flagged. No role changed, so `administrator_granted` does not fire either. Only the audit rows for
  the resets record it.
- **Mint before the request.** A new Administrator created before the request is not flagged at
  release. Its `administrator_granted` alert fired when it was created.
- **Promotion after the request.** Promotion changes none of the three timestamps, so the release is
  not flagged. Its `administrator_granted` alert is the only page.
- **Re-enabling a disabled Administrator, or binding a directory Administrator's federated
  identity.** Neither changes a timestamp or grants a role, so neither pages. Creating a directory
  Administrator's row with `POST /users/directory` (BACKLOG #2021) pages nothing either: the row
  holds no role until the group map gives it one at sign-in. Created after a request, it is still
  flagged at that release, like any new account, and its notification address gets the
  `account_created` notice.
- **A directory grant.** An account can get Administrator because the *directory* added it to a
  group already mapped to Administrator. The engine sees that grant in one of the two places below,
  whichever comes first. Either one raises `administrator_granted`, but at least these cases raise
  none. A sign-in that sees it first and fails with a server error after the revoke and the
  notice, for example in the session mint, loses it; the retry then gains nothing. A reconciler
  pass the mass-revoke breaker aborts writes no roles.
  An account that never signs in again raises nothing when no pass reaches it: it holds no live
  session, or `[auth].ad_session_recheck_seconds` is 0. So watch membership of the mapped group in
  the directory itself.
  **CORRECTED 2026-10-01:** this read "raises no alert. The engine never sees that grant."
  **CORRECTED 2026-10-06:** this read "raises no `administrator_granted` alert", and the sign-in
  case below read "It raises no alert." Vault BACKLOG #2610 added the sign-in alert.
  **CORRECTED 2026-10-16:** this read "A reconciler pass that sees it first raises
  `ad_session_revoked`, which does not name the role. The later sign-in then gains nothing, so it
  raises no `administrator_granted`." Vault BACKLOG #3141 added the reconciler's alert.
  - **At the account's next sign-in.** The engine writes an `auth.ad_roles_resynced` audit row
    with the old and new roles, in the role write's transaction, and sends a best-effort
    roles-changed notice to that account's own notification address, when the account has one and
    security notices are set up. If the store refuses the row there, the roles are written without
    it and the row is then written on its own. Refused again, the row is lost,
    `audit_write_failed` pages keyed `directory-sign-in:auth.ad_roles_resynced`, and the sign-in
    fails. An error there that is not a store refusal, such as a defect, also fails the sign-in,
    even when its row then lands on its own, and so does an error from writing the roles again.
    That last case pages the same `audit_write_failed` key whatever the error was, a seal fault or
    an unknown role included, although no row was refused on its own: the page means the roles may
    have been written with no row, not only that a row was refused.
    In each of these cases the engine first tries to revoke the account's other sessions and sends
    the notice. The sign-in route raises `administrator_granted`, keyed `user:<username>`, with
    `granted_by` set to `<directory>` and `via` naming the route: `directory_sign_in_negotiate`
    for `POST /auth/negotiate`, `directory_sign_in_sso` for `GET /ui/sso`, and
    `directory_sign_in_oidc` for the `/ui/oidc` callback. A sign-in the engine refuses after the
    sync ran raises it too, because the role was written all the same. When the role sync holds
    an error until after the revoke and the notice, or the revoke raises, the route gets no
    outcome, so the engine raises the alert itself before the sign-in fails, with `via` set to
    `directory_sign_in`. An account that already
    held Administrator raises nothing.
  - **Sooner, when the account holds a live session.** A pass of the
    [directory reconciler](#directory-session-reconciliation--propagating-an-ad-disable-adr-0079-mechanism-2)
    that completes stores the new roles and revokes the session. It writes
    `auth.ad_roles_resynced` in the role write's transaction and `auth.ad_session_revoked`, with
    the new roles, in the revoke's, sends the same notice, and raises
    `ad_session_revoked` with reason `roles_changed`. Right after the role write it raises
    `administrator_granted`, keyed `user:<username>`, with `granted_by` set to `<directory>` and
    `via` set to `directory_reconcile`. That alert clears the account's `no_enabled_administrator`
    cooldown, as a sign-in's does. An account that already held Administrator raises nothing. The
    next sign-in then writes no `auth.ad_roles_resynced` row and raises no second
    `administrator_granted`. A sign-in that runs at the same time as the pass can still raise a
    second one, since each judges against its own read of the roles; a duplicate page is the safe
    direction. That section lists when a pass revokes or alerts nothing.
    No pass runs at `[auth].ad_session_recheck_seconds = 0`. A pass probes at most
    `ad_session_recheck_max_users` accounts (200 by default), least recently probed first. When more
    directory accounts than that hold live sessions, an account can wait several passes.

The check also flags some releases that changed nothing. A login that rehashes a password after an
argon2 parameter change restamps `password_changed_at`, so each approver's first release after such a
change is flagged. The comparison uses two clocks, the requester's and the store writer's, so the
skew described under the dwell floor shifts it too.

The provenance check flags rather than refuses on purpose. A refusal would stop only the careless
route, and it would also refuse an honest directory approver whose engine row is created at first
sign-in.

**A request whose row fails its integrity seal can only be rejected, and the queue lists it
flagged (BACKLOG #3638, #3639; owner ruling 2026-10-26).** On a store that holds a key, each
request row carries a seal over every column (vault BACKLOG #2592). A row changed outside the
store fails it, and is never released or resolved. The failure writes an
`integrity.authority_seal_failed` audit row and raises `integrity_drift`. Nothing expires such a
request when `[approvals].expiry_hours` is 0, so the reject is what closes it:

- `GET /approvals` and the Approvals page list a failing `pending` request after the sound
  `pending` ones,
  with `release_blocked` set to `seal_failed`. Its `params` are always withheld, never decoded or
  sent. Its `approver` and `decided_at` are withheld, and its status reads `pending`. Its other
  values are shown as stored and are unverified; a time no page can render is
  shown as the epoch, or as no expiry. The page offers Reject and no Approve. RBAC is unchanged:
  the queue and the reject still need `approvals:approve`.
- The reject is a narrow store write on SQLite, SQL Server and PostgreSQL. It reads the row in the
  write and moves it only while it reads `pending` and fails its seal. Its SQL writes the status
  `rejected` as a literal, guarded on `status = 'pending'` and on the seal it read, so it cannot
  move a row to `executing` or `approved`. It writes a tombstone seal, under a kind of its own,
  over the id, the status, the approver and the decision time. It never seals the changed values
  in, so the row keeps failing its approval seal. The params stay in the row as found.
- The move, an unthrottled `integrity.authority_seal_failed` row and an `approval.rejected` row
  holding only the id and `seal_failed` commit in one transaction. The first keeps the
  `approver`, `decided_at` and seal the tombstone overwrote, as read, under `prior`. The
  `integrity_drift` alert is raised after the commit, because an alert sink cannot join a
  transaction. A crash in that gap leaves the audit rows and no page, and nothing raises it again.
  The alert's subject is `authority-seal-rejected:<approval id>`, apart from `authority-seal`, so
  a report inside the notifier's cooldown cannot hold it back. A rule matches every such subject
  with the glob `authority-seal-rejected:*`. Each is its own alert instance, so an escalation tier
  above one occurrence never fires on it. One reject writes one such row and raises one such alert.
- A reject whose write moved nothing (its status or seal changed since the read), raised a store
  fault, or raised a defect writes the ordinary report instead, throttled per request as the queue
  listing and an approve do: an `integrity.authority_seal_failed` row and an `integrity_drift`
  alert under `authority-seal`. A store fault is read as nothing committed, so where a COMMIT
  landed and only its reply was lost, this report and a 503 stand in for the rejection's alert.
  The audit rows committed with it, and a second reject answers that it is already rejected.
- `rotate-key`'s re-seal pass checks a row that fails its approval seal as a tombstone, under the
  key the tombstone names. One that holds gets a tombstone under the active key and is counted
  re-sealed. One that fails, like any other failing row, is left as it is, counted and logged.
- A seal also fails for a row sealed under a store key this engine does not hold, so a flag is not
  proof of tampering. The page says so, and says to restore a missing key first: a reject cannot be
  undone.

At least these limits remain:

- a row no honest write leaves can be listed flagged and still not be rejectable: one whose id the
  routes refuse (not 32 lowercase hex), or, on SQL Server, one whose status matches `pending` only
  under the column's case-insensitive collation. Its reject answers 422 or 409;
- the queue reads only requests unexpired by their own stored `expires_at`, an unverified value.
  A failing row whose stored expiry has passed is not listed, and the queue does not report it.
  A reject by its id still closes it;
- a failing `interrupted` release is still left out of its list, and its resolve answers 409;
- the write compares only the status and the seal. Another column changed between the reject's read
  and its write, with the seal left alone, is tombstoned as it then stands, and `prior` holds what
  the read found;
- on SQLite, a column holding invalid UTF-8 fails the store's read itself, before any seal check, so
  the queue answers 503 for every request, and so does that request's reject, until the row is
  repaired by hand;
- the listing reads the newest 100 open requests by their stored request time, an unverified value,
  so a failing row past them is neither listed nor reported, and planted rows can push others out.

The gated set is configurable (`[approvals].operations`); the first cut covers the two highest-PHI-impact
flows — **bulk dead-letter replay** and **connection purge**. With dual control on, a list that leaves
either out is named as a security loosening (vault BACKLOG #3123);
[SECURITY-LOOSENING.md](SECURITY-LOOSENING.md) says what that gives up. (The web console's "are you
sure?" confirm prompts are **client-side only** and bypassable via the raw API — they are *not* a second approver
and do not satisfy this control.)

### Step-up re-verification on sensitive operations (WP-L3-16, ASVS 7.5.3)

A highly sensitive operation requires the caller's session to have **re-proved its credential recently** —
not merely to hold a valid token. The `require_step_up` dependency refuses with **403** (header
`X-Step-Up-Required: 1`) unless the session re-verified within `[auth].step_up_max_age_seconds` (default
**300s**). For a local sign-in that owes no second factor, the **initial
login usually counts as the first verification** (the sudo-timestamp model): the session's `reauth_at`
is stamped at login. The exception is a sign-in from an address the account's known-address
record has not seen in the last 90 days, by an account that has a baseline. Signing in from an
address does not record it. A sign-in must finish every factor and challenge it owes, or a step-up
must pass from that address. The *First-seen sign-in address* rows of Table A list the events that
write the record. A sign-in from such an address is minted with no window, which is the whole of the
first-seen address challenge (BACKLOG #288). The signal fails open, and the session is seeded, on an
account's first sign-in, with no client address, or when the account's known-address record
cannot be read (the *First-seen sign-in address* rows of Table A). An account an administrator
reset before its first sign-in is the exception: its first sign-in is judged (vault BACKLOG #2946). A **combined** sign-in (password and
a TOTP code on an account with TOTP enrolled, or a passkey assertion on a local account holding a discoverable passkey under the request's relying party,
in one request; ADR 0197 and its Amendment A, and [WebAuthn passkeys](#webauthn-passkeys-wp-14b-adr-0068)) is seeded from any
address, because it proved the second factor in the same request. A local sign-in that still owes a factor is minted with no window, and so is **every
directory sign-in**: Windows SSO by either route (`GET /ui/sso` and `POST /auth/negotiate`) and the
OIDC callback (see the Authentication ambience row). `POST /auth/negotiate` stamped the window at
login until BACKLOG #1144 step 5; the engine now decides this for every directory leg, and no caller
can pass a different answer.
**A session minted with no window can still get one before its first sensitive action.** The
step-up stamps it, and so does a TOTP or recovery code proved at the MFA gate (`POST /ui/mfa` or
`POST /auth/mfa-verify`), because `verify_mfa` calls `mark_session_reauthed` on every session but an
`oidc` one. A passkey assertion (`POST /ui/reauth/webauthn`) that completes a factor the session
had not yet met stamps the window too, but only when the authenticator reports user verification
(the UV flag); without it the assertion still re-anchors the session and clears the window (vault
BACKLOG #2964 item 14, owner rulings 2026-11-14). Unlike a code, an assertion on a session that
already met its factor stamps no window. So a Windows SSO session whose holder
answers the MFA gate with a code, or with a user-verified passkey that completes a pending factor, passes the window check for `step_up_max_age_seconds` with no further challenge. CORRECTED 2026-11-26 (vault BACKLOG #2964 item 28): this sentence named a user-verified passkey with no condition. **An `oidc` session's code opens no
window** (BACKLOG #2142, ADR 0142 Amendment F; a seat decision under owner delegation 2026-10-08, not
an owner ruling). The code still meets a pending factor and re-keys the session, but the window opens
only at the IdP. An action-bound route still asks while
`[auth].require_action_step_up` is on (the default), because its single-use grant comes only from the
step-up itself (see the Action-bound step-up grant row). A Windows SSO session's first
window-gated action does force a step-up when it met the gate another way: owing no factor, or
proving a passkey without user verification. That holds
until its holder submits a code to `verify_mfa`, through at least `POST /auth/mfa-verify` or `POST /ui/mfa`, which an account
holding a TOTP can do with effect only when, at least, the second-step lock is not live and, for a
directory account, the directory confirms it (below, with more of the conditions).
`GET /ui/mfa` renders its code form only to a session that owes a second factor it has not met.
That limits the page, not the code: `POST /ui/mfa` can still hand `verify_mfa` a code from a
session that has met its factor or owes none (below). CORRECTED 2026-11-26 (vault BACKLOG
#2964 item 26): this said the holder "submits a code to the MFA gate", and did not say that no gate
page is rendered for a session that has met its factor or owes none. An `oidc` session's first window-gated action always forces the IdP
step-up. A passkey assertion on an `oidc` session marks the factor and stamps no window, so that
session still owes the IdP leg.
`reauth_at` is refreshed by **`POST /me/reauth`** and the console's `POST /ui/reauth`, and for an
`oidc` session by the **IdP step-up leg** (`POST /ui/reauth/oidc`, then the IdP's return to
`GET /ui/oidc/callback`, which runs `complete_oidc_step_up`). So a session only needs to re-verify
once its window lapses. **On any session but an `oidc` one, a TOTP or recovery code can refresh it
too, while the second-step lock is not live**
(a directory account also needs the directory to confirm it, next paragraph):
`verify_mfa`, behind at least `POST /auth/mfa-verify` and `POST /ui/mfa`, does not ask whether the
session already met its factor. `POST /ui/mfa` asks around it at least twice: before the code,
through `rotation_comes_first`, whether a must-change session must change its password first, in
which case the code is not read and the browser goes to `/ui/account/password`; and after a refused
code, to send a satisfied session to `/ui` rather than re-render the gate. `POST /auth/mfa-verify`
has no such must-change ask: the must-change confinement lets it through
(`_MUST_CHANGE_EXEMPT_PATHS` in `api/security.py`), and `verify_mfa` reads the code of a
must-change session that has met its factor, unless, at least, the temporary credential has lapsed, which
ends the session instead. So, outside the console's must-change case,
an account holding a TOTP can renew its window with a code alone, with no password or directory
re-bind. That renews the window only; it mints no action-bound grant. An `oidc` session cannot: its
window opens only by the IdP round trip. For that one mechanism `verify_mfa` does ask: a code on an
`oidc` session that already met its factor is refused before it is read, so no TOTP step or
recovery code is spent and nothing is charged to the lockout. The route's rate-limit budget is
still drawn. `POST /auth/mfa-verify` answers 403 with
`X-Step-Up-Via: idp`, and `POST /ui/mfa` sends the browser to `/ui`. CORRECTED 2026-11-26 (vault
BACKLOG #2964 item 19): this paragraph read "outside that must-change case", as if the case held on
both routes, and did not say that `POST /auth/mfa-verify` reads a must-change session's code.

**Injection and bulk export take a proof bound to the action (vault BACKLOG #2625).** On a first
deployment, one live session inside the window, from the same address, would otherwise be enough to
deliver a fabricated message to a partner or export bodies in bulk. These routes take a single-use
grant that a step-up mints for that action instead:

| Action | Routes |
|---|---|
| `message_resend` | `POST /messages/{id}/resend`, `POST /ui/messages/{id}/resend` |
| `message_edit_resend` | `POST /messages/{id}/edit-resend`, `POST /ui/messages/{id}/edit-resend` |
| `upload_resend` | `POST /uploads/{id}/resend`, `POST /ui/uploaded-logs/file/{id}/resend` |
| `message_export` | `GET` and `POST /messages/export` |
| `connection_purge` | `POST /connections/{name}/purge`, `POST /ui/connections/purge-bulk`, `POST /ui/connections/{name}/purge/{scope}` |
| `config_reload` | `POST /config/reload`, a `dry_run` included, and `POST /ui/config/reload` |

A JSON client answers the 403 with `POST /me/reauth`, setting `purpose` to the action the 403 named
in `X-Step-Up-Action`; the engine client does this itself. The console's re-auth page mints the grant
when it continues to the action's confirm page, editor or auto-retry, and only for a continuation a
gate issued to this session (owner ruling 2026-10-13, #3241 R3). The message editor asks for the
grant before it opens and the resubmit spends it after its own input checks, so a re-auth no longer
drops an edit the operator is about to type, and a refusal of the console's own input costs no proof.
The purge and upload-resend confirm pages hold their proof the same way, so the window alone no
longer opens a page whose POST then asks for a re-auth. The JSON export spends its proof after its
own criteria check, so a malformed export costs no proof (owner ruling 2026-10-13, #3241 R2). The
bulk purge confirm page keeps its selection across a re-auth (vault BACKLOG #3241): its refusal
carries the `dest` and `scope` query to `/ui/reauth`, which returns to the page with it, unless the
query is past the 512-character cap on `next` or not ASCII, when the page opens with no selection as
before. The page still re-derives each destination's eligibility from live quiescence, and the
operator still submits the confirm form.
A refusal the engine handler raises before its store write gives the proof back (owner ruling
2026-10-13, #3241 R1; ADR 0197 Amendment C), so the operator resubmits without a new password,
except a 403, 404 or 409, which keeps the spend (owner ruling 2026-11-07, #3241 added item 1; ADR
0197 Amendment D). An ingress guard refusal gives the proof back, and ADR 0197 Amendment D,
*The order of the checks*, says which target checks run before the guard in each mode and so
what such a refusal still tells the caller. A refusal from the store
call on keeps the spend too, because the store may have committed. After any refusal that keeps
the spend, the next submit asks again and re-opens the editor from the stored body, as an
expired grant (300 s by default) does. The console resend checks
its own input before it spends the proof too. On both, a double-click asks for no second proof.
The console marks each request it spends a proof on. Only an identical request rides on that mark.
For a resend that means the same key, target and source. For an edit-resend it means the same key,
target and edited body. A plain resend whose key already has a `resend_log` row also needs no
proof, whatever its source, because the store answers it as a duplicate and queues nothing. A
repeat that arrives while the first request runs waits for it, for two minutes at most. Past that,
or if the session changed meanwhile, it goes to re-auth. If the handler refused the first,
the repeat gets the same refusal and runs nothing. The mark goes with that refusal, so the next
submit asks for a proof again. A refusal of a repeat drops the mark too. A request that ends any
other way keeps its mark, an error or a cancel by a timeout or a disconnect included. The store may
already have committed it, and the repeat must then reach the store's duplicate check. The store
answers a repeat of a committed request as ADR 0090's duplicate. If the first never committed, each
repeat while the mark lasts (300 s) runs the handler on the proof the first one spent. The key lets
at most one of them commit, so one proof still gives one delivery at most. A double-clicked resend
lands on "already resent"; a repeated edit-resend lands on the child the first one made. One grant covers one request, and a bulk purge from the console is one request. The
grant is keyed on the session and the action, not on a target. The rest of the step-up surface keeps
the shared window on purpose: a bound proof is a typed password per action, and an operator replaying
dead letters during an incident would type it per message. `[auth].require_action_step_up = false`
puts these routes back on the window, as it does every action-bound route.

Under dual control, a JSON purge or reload that repeats the caller's own open request answers with
that request's id and needs no new proof while the session window is live. [Dual-control approval](#dual-control-approval-for-high-value-actions-wp-l3-04-asvs-235)
states when, and its limits.

Upload resend also needs `messages:edit` beside `files:browse` (vault BACKLOG #2625). It injects a
message, and `files:browse` is a read. `edit-resend` with a reroute was already the same power under
`messages:edit`, so no permission or role is new. The built-in Operator holds both.

**On a directory account, the directory must confirm the account before the code is checked (BACKLOG
#2023).** Before `verify_mfa` renews a directory account's window, it asks the directory about that
one account. It uses the lookup and the key the reconciliation pass uses, off the event loop. Only a
present, enabled account goes on to the code check, where it meets the same lock and lockout feed as
any account. An account under the second-step lock (ADR 0197) is refused as locked before the lookup. The engine refuses an account the directory
reports disabled, cannot find, or cannot read `userAccountControl` for. An unreachable directory
refuses every directory account. A row with no directory object id is refused without a lookup,
whether or not it holds a federated binding, because its only other key is its name, which a
directory can reissue (ADR 0184 AC-5, BACKLOG #2027). A refusal
checks no code, spends no TOTP step or recovery code, charges nothing to the lockout, and revokes
nothing. It is audited as `auth.mfa_failed` with `reason=directory_unconfirmed` and the lookup's
outcome. `POST /auth/mfa-verify` answers **403** saying the directory could not confirm the account,
and `/ui/mfa` and `/ui/reauth` say the same. A local account is never looked up.

**After a confirmed lookup, the code leg reads the session, the account and its lock once more,
inside the account's queue and before any code is checked (BACKLOG #3780 item 2).** That one read
takes the place of a re-read right after the lookup, so a revocation, a disable or a lock that
landed during the lookup or the wait is still refused before the code is checked. For a directory
account the lock is asked first and its locked row written. A lock that landed with a TOTP disable
or a key move is then refused as locked; with a temporary credential that lapsed and TOTP on, the
lapse is asked next and ends the session, so the attempt is refused as a lost session with both
rows. **A key move that no lock or lapse answered first is refused as a lost session, and the
session is ended (vault BACKLOG #8242 items 1 and 4).** When the account's lookup keys, at least
its name, its OIDC binding and its directory object id, moved between the directory check's role
test reading the row and the in-queue read, or the directory object id the lookup asked by moved
before the role test's read, the attempt checks no code, charges nothing to the lockout, is audited
as `auth.mfa_failed` with `reason=session_lost`, and ends the session. A key move together with a
lock answers locked and leaves the session live, as any lock refusal does. A live session whose
account the in-queue read finds no record for, on either account kind and at least when a key move
races that read's seal check, is ended the same way. `POST /auth/mfa-verify` answers **401**
`session ended; sign in again`. The keys are not compared after the in-queue read, so a key move
during the code check is not refused by this rule. A rename that lands during the lookup itself,
before the role test reads the row, moves no key the directory was asked by and is not refused.
**A change put back before the in-queue read can go unrefused.** The read judges the row as it
finds it, so at least a lock or a disable cleared again, and an account record that failed its seal
and was repaired, are not refused when they are put back before that read. A rename, rebind or
re-key put back is not refused when the role test read the row on the same side of the change as
the in-queue read: both before it, or both after it was put back. One the role test read
mid-change is refused, as above.

**The passkey leg asks the same question before it marks the factor (BACKLOG #2239).** A passkey
marks the factor met. So without the check, an account disabled in the
directory would clear the MFA gate with its passkey until the reconciliation pass revoked it.
`finish_webauthn_assertion` uses the same lookup and refuses the same answers, through the one
helper both legs call (`_directory_vouches_for_factor`, BACKLOG #3068). That includes a row with
no directory object id, refused without a lookup as on the code leg, so such an account cannot
clear the MFA gate by verifying a passkey either. It asks after the second-step lock and the
`[auth].mfa_verify_min_elapsed_seconds` floor, and only once the assertion has verified against a
ceremony staged for the session, before the sign count moves. So a caller that has proved nothing
causes no lookup and does not learn what the directory said on this leg (BACKLOG #3068): a post with
nothing staged, which includes every post from an account that holds no passkey, gets the plain
failure audited `reason=expired`, and a response that does not verify against a staged ceremony
gets the leg's ordinary failure. The code leg does not gate this way: it asks the directory before
it checks any code, so a session that has proved nothing can still read the directory refusal
there, up to the route's rate limiter. After a confirmed lookup the leg reads the session, the
account and its lock again. A refusal puts the ceremony back in flight with its deadline unchanged,
leaves the sign count alone, and charges nothing to the lockout, so the same assertion verifies once
the directory confirms the account.
It is audited as `auth.webauthn_failed` with `reason=directory_unconfirmed` and the lookup's
outcome. For that refusal `POST /ui/reauth/webauthn` answers **400** with the same words the other
legs use. A session or account gone after the lookup answers **401**.

**The two enrolment legs ask the same question before a new factor marks the session (BACKLOG
#3061).** Confirming a TOTP enrolment (`confirm_mfa_enrollment`) and finishing a passkey
registration (`finish_webauthn_registration`) each mark the session's factor met. So without the
check, an account disabled or demoted in the directory that still held a session could clear the
MFA gate by enrolling, until the reconciliation pass revoked it. Both call the same helper the two
legs above call, so they refuse the same answers, including a row with no directory object id and
an account that lost a role in the directory (BACKLOG #2240). Each asks after the
`[auth].mfa_verify_min_elapsed_seconds` floor. The TOTP leg asks before it checks the code, so a
refusal spends no TOTP step, mints no recovery codes and leaves MFA off with the staged secret in
place. The passkey leg asks before it takes the challenge, so a refusal verifies no attestation,
stores no passkey and leaves the ceremony in flight. Each refusal is audited as the leg's own
failure event, `auth.mfa_failed` or `auth.webauthn_failed`, with `reason=directory_unconfirmed`,
the lookup's outcome and `phase=enroll`. After a confirmed lookup each leg reads the session, the
account and its lock again, and a session or account gone meanwhile is a lost session, which
also ends a staged passkey ceremony. That re-read refuses a second-step lock too, so a locked
directory account cannot enrol a factor, while a local account is not lock-checked at enrolment.
The TOTP leg judges the code as of the request's arrival, so a slow lookup does not push a good code
out of its step. A refusal is not free: the route in front of each leg has already drawn its
per-actor attempt budget, and `POST /me/mfa/confirm` and `/ui/account/mfa/verify` have spent their
single-use password step-up, so each retry costs a password re-proof, except under
`[auth].require_action_step_up = false` ([CONFIGURATION.md](CONFIGURATION.md#auth--authentication--rbac);
CORRECTED 2026-11-26, vault BACKLOG #8391: this named no exception).
For the directory refusal, `POST /me/mfa/confirm` answers **403** with the words
`POST /auth/mfa-verify` uses, and the account page's two enrolment finishes show the words `/ui/mfa`
shows. A local account is never looked up.
The lock refusal reads as a lock, not as a wrong code, since the code or passkey was never
checked (BACKLOG #3810 finding 4): `POST /me/mfa/confirm` answers **403** `account locked; try
again later`, and the account page's two enrolment finishes show `Account locked. Try again
later.`, the words `/ui/reauth` shows. On either account kind, a session
found gone at either factor-binding ask of the passkey finish, or at the TOTP confirm's second
one, is a lost session audited as the leg's failure event with `reason=session_lost` and
`phase=enroll` (BACKLOG #3807), the row a directory account's re-read writes.

**Both second-factor legs read the session, the account and its lock once more right before they
write the factor (BACKLOG #3068).** This applies to every account, local ones included. A
revocation, a disable or a second-step lock that lands while a good code or a good assertion is
being checked stops the write, and so does the proved factor itself going meanwhile: a TOTP
factor turned off (`reason=factor_removed`), or turned off and enrolled again with a new secret
(`reason=factor_replaced`, read from the enrolment stamp and the opened secret, neither of which a
store-key rotation changes), or the passkey that signed deleted (`reason=factor_removed`). An
administrator's TOTP replace swaps the secret and revokes the account's sessions in one
transaction, so a re-read answers it as a lost session. An MFA reset removes the factors and then
revokes the sessions in separate writes, so a re-read that falls between them reads as the factor
gone. The factor is then not marked and no counter is cleared, and because the proof is already
spent the refusal is audited, with at least the reasons named here. A factor that cannot be read
at the re-read is refused `reason=factor_unverified`. That covers a TOTP secret whose stored
enrolment, its stamp or its cell, moved during the check and that then does not open, which is
also logged, and a passkey set that fails its seal. A re-read that finds the stored TOTP enrolment
unmoved opens nothing (BACKLOG #5781): the request opens the secret once, before the check, and
checks the code against that open. Where the TOTP secret does not open there, only the recovery
codes are checked (BACKLOG #5783, owner ruling 2026-11-28), and a valid recovery code still signs
in. A TOTP code cannot be judged then, so a code of digits alone is refused
`reason=factor_unverified` before the check and charged nothing on this leg; the combined sign-in
still reads it as a wrong code and charges it. On this path only, a matched recovery code is asked
about the session, the account, its lock and its stored enrolment again right before its spend.
At least a lost session or a lock answers as itself, and a TOTP factor turned off, enrolled again
or otherwise moved from the one read before the check is refused with `reason=factor_removed`,
`reason=factor_replaced` or `reason=factor_unverified`; in each the code is neither spent nor
charged. A change landing after that read can still leave the code spent and then refused. On a
cell that opened, no such read runs before the spend. **A correct code whose TOTP factor is
turned off or enrolled again during the check charges no lockout** (BACKLOG #3780 item 1). Either
change can leave the check nothing to spend, so the code fails its spend. Only a code that
MATCHED the factor is asked further: the session, the account and its lock are read again, as
before a factor write. A session revoked or an account disabled or gone meanwhile answers
`reason=session_lost`, and a lock answers locked, both charged nothing. Otherwise a factor turned
off or replaced since the check began is refused with `reason=factor_removed` or
`reason=factor_replaced` and charged nothing. A code that matched nothing is a wrong code and is
charged unread, whatever lands meanwhile. A matched code whose spend failed is still charged when
the secret does not open, when the re-read raises, or when the factor is unchanged, as for a replayed code: none proves a
change. When the re-read answers, the charge and its `auth.mfa_failed` row name the account as it
found it, so a rename during the check is charged under the new name; when the re-read raises, they
name the account as the check began. The
passkey leg re-reads whether or not its
sign-count compare-and-set succeeded. It reads its passkey set again before that re-read, not after,
so on both legs the session, account and lock re-read is the last read before the factor write and
nothing else awaits between them (BACKLOG #3068). Every store, sealed or not, rewrites the account
row's passkey digest on each passkey write, so a passkey deleted during that re-read moves it and
the leg reads the set again and then the holder. A set still moving after three such passes is
refused `reason=factor_unverified`. What a miss means is stated once, under
[WebAuthn passkeys](#webauthn-passkeys-wp-14b-adr-0068).
A session or account gone answers
as gone on at least these surfaces: **401** on `POST /auth/mfa-verify` and
`POST /ui/reauth/webauthn`, and a sign-in redirect on `/ui/mfa` and the `/ui/reauth` code leg.
On the code leg it answers the same when it goes during the directory lookup or the account
queue. A lock answers as the leg's locked refusal, audited `reason=locked`. By then the proof is
spent: the code leg has consumed the TOTP step or the single-use recovery code, with no refund.
On the passkey leg the challenge is spent, and the sign count has moved, because the passkey did
sign that challenge, except where the compare-and-set missed.
**A window remains on the passkey leg, and it is accepted.** It runs from the re-read through the
factor stamp to `record_login_success`, which clears both lockout counters unconditionally. A
change landing there is not seen: for example, a run of wrong codes on another session of the same
account can set the second-step lock there, and the passkey leg, which takes no account queue,
would then clear it. The re-read does not check the session's expiry either; the rotation that
follows refuses an expired session, but only after the counters are cleared. Closing the window
would take a store write conditional on the state the re-read saw, which the passkey leg does not
make. The re-read narrows it from the whole proof check to those writes.
**The code leg makes that write (BACKLOG #5782).** Its clear and its `auth.mfa_verified` row come
after the rotation, so a session revoked before the rotation, or lost at it, records no success
and clears nothing. The clear is a compare-and-set on the row the re-read returned: a failure or
a lock committed since, at least during the rotation's wait for the account's re-proof lock, is
kept, and the success row is still written; an account disabled, re-bound or gone since, or an
account whose session epoch moved, revokes the rotated session, best effort, and never hands back
its token; the row's `revokes_landed` says whether the revoke landed. Any exception at the clear
or the row also revokes the rotated session, best effort. At least an account change, a store
refusal, a Transit Outage, a refused success row and an account record failing its seal are then
recorded as `auth.session_rotation_failed` with `after_rotation` set, and the caller signs in
again; at least a cancel and a code defect are re-raised after the revoke, with no such row. A
revoke landing after the rotation and before the clear is not seen.

**The password re-auth leg's lockout clear is a compare-and-set (BACKLOG #5900).** The re-proof
decides whether a clear is due: the account holds lockout state, no lock is live, and the session
has met its second-factor requirement. A due clear is written only once the session has rotated, so
a correct password on a session the ceremony lost clears nothing and raises no
`auth.login_after_failures`. The write is `record_login_success` with an expected snapshot. On
every backend it writes only while the account row, read inside the write's own transaction, still
holds the six lockout columns, `disabled`, `auth_provider`, `directory_object_id` and
`session_epoch` of the row the proof decided on. So a failure, a lock, a disable, a re-bind or a
raise of the account's own `session_epoch` that any writer commits after that read, on this engine
shard or another, leaves the counters as they are. The store's global session epoch (BACKLOG
#5091) is not in the snapshot: an every-account revoke is seen only once it has raised this
account's own `session_epoch`, which it does after raising the global one. On SQLite the
conditional write does the account row's seal work, a Vault transit call under a Transit sealer,
before it takes the write lock; the audit-chain MAC of each row it appends is still computed under
that lock. It then re-reads the row under the lock and writes only if the row is the one that seal
work read, so another process cannot commit in between; a changed row redoes the seal work. The compare reads the account
row only: a revoke of the rotated session itself, after the rotation and before the clear, is not
seen. At least these outcomes follow, and **only on a re-auth whose clear is due**; a re-auth with
nothing to clear makes no such check:

- A changed lockout column clears nothing, and the re-auth keeps its rotated session.
- An account gone, disabled, re-bound or whose own `session_epoch` moved, or whose record fails
  its seal or cannot be verified by Vault transit, is granted nothing. A failing record is
  reported, the store is asked to end the rotated session, and the re-auth answers
  `session_lost`. Its `auth.reauth` row carries `clear_denied` and `session_ended`, which says
  whether that revoke landed as far as the re-auth saw.
- A Vault transit Outage at the account record's seal, which is paged, clears nothing, and the
  clear does not end the rotated session; the re-auth then writes its `auth.reauth` row hard.
- The `auth.reauth` row, and the `auth.login_after_failures` row when the clear ends a run of
  failures, are appended in the reset's own transaction, so the counters are not reset without
  them, and a refused append rolls the reset back.
- At least some raises from the stamp onward, such as one from the clear, write an `auth.reauth` row
  marked `interrupted`, softly, beside any row the clear already committed. At least these write no
  interrupted row: a hard `auth.reauth` row write that raises or is cancelled (ADR 0217's 2026-11-19
  amendment, case (a)), a stamp-window error that is answered and suppressed, and a rotation that a
  store error or an Outage refused. A raise inside the re-proof itself, after the password verified,
  writes no `auth.reauth` row.

**A password re-auth that holds a rotated token asks the store, best effort, to revoke that session
when its hard `auth.reauth` row write raises or is cancelled, or when its clear raises (BACKLOG
#5900, PR 3100).** In both cases it raises and never hands back the rotated token. The user is
signed out because the rotation already retired the old token, not because of the revoke. Which
revoke outcomes are recorded where, the federated step-up's gap, and the Lander's delegated decision
that accepts this sign-out during a Vault transit Outage, are stated once, in the 2026-11-19
amendment to the Outage row of
[ADR 0217](adr/0217-an-unverifiable-transit-row-seal-is-denied-like-a-failed-one-and-the-ad-reconciler-ends-sessions-rather-than-holding.md).

**A stamped session whose revoke does not land resolves nothing in the engine process that asked
(BACKLOG #8289).** The revokes covered are at least these. First, the stamped ones
`AuthService._revoke_stamped_shielded` asks the store for: a stamp window's revoke of the hash a
ceremony stamped, the revoke by the rotation or its lapse check on an Unverifiable answer, and
`AuthService._revoke_rotated_shielded`'s revoke of a rotated session that is never handed back,
after `verify_mfa`'s refused success write (BACKLOG #5782) or a raise or cancel between the
rotation and its return in `AuthService._elevated_hash` or in `confirm_mfa_enrollment` (BACKLOG
#8156). Second, the revoke after a lapse-check read, a load or a re-key in the rotation that the
store or a Vault Transit Outage refused, when the ceremony's stamp window stamped that session's
hash. Before each such revoke the engine records the hash in memory. The record
stops refusing the token when that revoke, or the engine's own retry below, lands, or after one
absolute session lifetime (`[auth].session_absolute_hours`), whichever comes first, so a refusal,
any other exception and a cancel all leave it recorded. From then on that process resolves the
token to no session without reading its row, and asks the store to revoke it again each time the
token is presented, until that lands. This covers a re-auth whose stamp write committed and then
raised while every later write was refused, and a clean stamp followed by a refused rotation step
and a refused revoke; each otherwise left the old token live, stamped and unrotated.

A rotation that re-keys a recorded hash carries the record to the new hash and hands back no
token: it asks the store to revoke the new hash at once, and once more if that is refused, keeps
the record on it unless one lands, and the ceremony answers that the session was lost. Its
`auth.session_rotation_failed` row, of reason `revoke_owed`, says whether the revoke landed; it is
written best effort, and a cancel that lands during the revoke propagates with no row. A re-auth
then runs no BACKLOG #5900
clear, and its `auth.reauth` row has `session_lost` true; that row's `ok` is the password verdict,
so it is `true` there, and a reader counting granted elevations counts `ok` only where
`session_lost` is false. A ceremony that writes success rows
before its rotation has already written them, at least the passkey assertion's
`auth.webauthn_verified` row and its login-success record.

Other revokes are not covered, at least: the revoke after a refused rotation step on a session
whose ceremony had no stamp window, or whose window stamped no hash; a load or re-key in the
rotation that raises anything else, or is cancelled, after the lapse check, where the stamp window
has closed and the hash is not recorded; the re-auth's own revoke of a
rotated session it will not hand back after its clear or its `auth.reauth` row raises (BACKLOG
#5900); the revoke of a row that fails its seal; the post-commit revokes of vault BACKLOG
#3023; a revoke of a recorded hash that the store accepts after a rotation's re-key of that hash
has committed, which matches no row, since the row has moved to the new hash, but the store reports
no row count, so it can drop the record; when that drop runs before the rotation carries the record,
the rotation hands back the new token, live and stamped, as before BACKLOG #8289; and a session
minted before `[auth].session_absolute_hours` was lowered and the engine restarted, whose stored
expiry can outlast the record, so once the record lapses its row resolves again unless a store
revoke has landed. The record is
process-local: a restart forgets it, and another process serving the API never saw it, so until the
store revoke lands the row stays live there until at least its own timers end it. The store is
asked again only when the session's row is loaded by its hash to resolve it, at least when the
token is presented, and never by the session-list sign-out below, so in the process that holds the
record too the row stays live in the store until then. A token nobody presents, such as a rotated
session never handed back, is not asked again, though the account can still end its row by signing
it out from its list. A retry the store accepts, when it is the one that drops the
record, writes an `auth.session_owed_revoke_landed` row naming the session's first 12 characters,
with no actor; it is soft, and the store does not say whether the revoke matched a live row, so the
row records that the store accepted it. The account's own session list still shows such a session
as active. A sign-out of it from that list reads the row as it stands: when the sign-out ends the
row it answers that the session was revoked, writes `auth.session_revoked` and drops the record,
not the miss row and the "Nothing was revoked" notice; when it ends nothing it is a miss as for any
other id, asks no retry, and the record stays.

**A directory step-up or enrolment leg refuses a present account that lost a role in the directory
(BACKLOG #2240).** At least the code and passkey legs above, the two enrolment legs, the IdP
step-up leg and the password re-bind below make this test. Each judges the groups a directory
answer returns: the directory lookup's on the code, passkey, enrolment and IdP legs, and the
bind's on the re-bind. The engine maps those groups to
roles as the reconciliation pass does. If any role stored on the account is not among those, the
leg refuses. Without this, an operator demoted in the directory since sign-in would renew its
window, clear the MFA gate, or be minted an action-bound grant with the old roles until the
reconciliation pass revoked it. An added role is not refused, because the account then holds
fewer roles than the directory grants. The check compares the roles themselves, not the
permissions they grant. So a move from one role to another refuses, even when the new role grants
more. A lookup whose groups map to no role refuses every directory account that holds a role. The
refusal writes no roles; the next reconciliation pass, when it runs, or the next sign-in re-syncs
them. It is audited as `directory_roles_demoted`: as the `outcome` beside
`reason=directory_unconfirmed` on the code, passkey and enrolment legs, which otherwise behave as
the refusals above, and as the `auth.reauth` row's `reason` on the IdP and re-bind legs. Once the
roles pass, each of these legs also refuses an account whose channel scope the groups would narrow,
as `directory_scope_narrowed`, audited the same way (vault BACKLOG #3081 item 4). The question is
the reconciliation pass's scope re-diff, which revokes for exactly that. An account whose groups
grant Administrator is not asked, decided from the roles the groups grant, as sign-in and the
reconciliation pass decide it, and neither is a stored scope that grants nothing. Its fix is a
demotion's: a new sign-in writes the scope the groups grant now. When the AD group-to-role map
fails its seal, no role can be judged, so each of these legs refuses an account that holds a role
with `directory_role_map_unsealed` instead, whether or not a role was lost. An account with no
role passes that role test, and can still be refused on its channel scope, as
`directory_scope_narrowed` above or `directory_scope_map_unsealed` below. A
`directory_role_map_unsealed` refusal is not a demotion: nothing changed in the directory, a new
sign-in reads the same map, and the fix is an administrator saving the map again. So it is never
told to sign out. The AD group-to-channel map is handled the same way: when it fails its seal, an
account whose scope grants something is refused with `directory_scope_map_unsealed`, whether or not
its scope would narrow, and is never told to sign out. A new sign-in reads the same failing map. It
keeps a scope an administrator set, so that refusal stands. It withdraws a directory-set scope to
NULL, which grants no channel, so the step-up then passes, with no channels. Every one of these legs
calls one shared comparison rather than writing it out.

**The caller is told which fix clears the refusal, and not its cause (BACKLOG #3082).** The precise
cause stays on the audit row. A demotion is told to sign out and sign in again. A new sign-in clears
it at once, because it writes the roles the current groups grant. A later try on the same session
clears it only if the groups are restored in the directory, and once the reconciliation pass
re-syncs the roles it also revokes the account's sessions. Every other directory refusal, an outage
included, is told to try again later or ask an administrator, and never to sign out: a new sign-in
would fail the same way, and the working session would be gone. The engine carries the two cases as
`Elevation.directory_refusal`; the texts are `_DIRECTORY_DEMOTED_DETAIL` and
`_DIRECTORY_UNCONFIRMED_DETAIL` in `api/auth_routes.py`, and the console shows the same fixes. The
password re-bind makes the role test too (below), so it gives a demoted account the first. Neither
text names a group, a role or a directory detail.

**The IdP step-up leg makes the same role test (BACKLOG #2154).** `complete_oidc_step_up` already
looks the account up by its directory object id. It now judges the groups that lookup returns by
the test stated in the paragraph above that opens "A directory step-up or enrolment leg refuses a
present account that lost a role in the directory", and refuses an account that fails it. It
refuses only; the session stays as it was, with no window and no grant, and no roles are written.
For a lost role the `auth.reauth` row carries `reason=directory_roles_demoted`, and the refusal
tells the operator to sign in again, which takes the roles the current groups grant. The
failing-map case is the cited paragraph's.

**The password re-bind makes the same role test (BACKLOG #3081).** A good re-bind (`POST
/me/reauth` and the `/ui/reauth` password leg) returns the account's current groups with the bind,
so the test costs no extra directory read. The test is the one stated in the paragraph above that
opens "A directory step-up or enrolment leg refuses a present account that lost a role in the
directory", judged on those groups, reading the stored roles after the bind returns, as the other
legs read theirs. A row whose directory object id or provider moved during the bind is refused as
`directory_identity_conflict` instead, because the groups vouch only for the object the bind was
keyed on. The password was right, so the refusal is charged to neither the lockout nor the
session's re-proof budget, and clears neither. No window is renewed, no action-bound grant is
minted, and no roles are written. The `auth.reauth` row carries `reason=directory_roles_demoted`,
and the caller gets the demotion answer: 403 on `POST /me/reauth`, telling it to sign out and sign
in again (BACKLOG #3082); what else clears that refusal is in the paragraph on telling the caller
the fix, above. A role map that fails its seal is refused as `directory_role_map_unsealed` and
gets the answer for a directory that could not confirm the account, as on the other legs.

**The password re-bind gives the code and passkey legs' answer when the directory could not judge
the password (BACKLOG #2027).** That covers at least a row with no directory object id, no enabled entry for the row's
id (an entry that is not provably the row's own counts as none), an unreachable directory, and no
directory configured. None of these checks the password or counts toward the lockout.
`POST /me/reauth` answers **403** saying the directory could not confirm the account, rather than
`re-verification failed`, and the `/ui/reauth` password leg says it rather than "Incorrect
password." A password the directory refused still reads as wrong. The words name no directory
internals. The `auth.reauth` audit row carries the cause as `reason`: at least
`directory_object_id_missing`, `not_in_directory` (no entry for the row's id, or one not provably
its own), `directory_disabled`, `directory_undetermined` (the account state could not be read),
`directory_unavailable` or `not_configured`. Since BACKLOG #2434 the bind's own lookup tells a
disabled account from an absent one, with no second directory read.

An empty password is refused before the directory is asked, and is not counted either (BACKLOG
#2434): an empty simple bind is anonymous, so the directory never judges it. It reads as a refused
password rather than as a directory that could not confirm the account, and its `auth.reauth` row
carries `empty_password`. A local account's empty re-auth password is still checked against the
stored hash and counted like any wrong password.

Without this, an account disabled in the directory would keep renewing its window with a code
until the reconciliation pass revoked its sessions. The engine row's `disabled` flag would not stop
it sooner: the pass never writes that flag, which an administrator's edit of the account sets. The
pass ends the account's live sessions instead, and writes its roles only from an answer that reads
the account present, when its groups map to a different set.
[Directory session reconciliation](#directory-session-reconciliation--propagating-an-ad-disable-adr-0079-mechanism-2)
says how often it runs, when it revokes, and when a pass revokes nothing. An id-less row
with no binding used to be looked up by name here, as the reconciler did until BACKLOG #2434. Since the
rest of BACKLOG #2027 this check refuses it, as the Windows SSO sign-in and the password step-up do.

**This check fails closed, which is the opposite of the reconciler, and the cost is availability.**
The reconciler revokes, so it fails open on an unreachable directory and waits for repeated answers
before it acts. This check grants a window, so it follows the other directory step-up legs: the
password re-bind and the IdP step-up leg already refuse when the directory cannot be asked. On a
first deployment, a directory outage would stop every directory account from proving a TOTP or
recovery code. A session that still owes its factor could not clear it with a code, and one that met
it could not renew its window. The same outage blocks the password re-bind and the IdP step-up leg, so a
directory operator would have no way to open a window until the directory returned. The passkey leg
and both enrolment legs ask the directory as the paragraphs above state, so until the directory
returned such a session could not clear its factor with a passkey or by enrolling TOTP or a passkey
either, and no directory account could enrol one. Local accounts are not
refused, so a local administrator keeps step-up through the outage. Each attempt costs one directory
lookup: a service bind and a search, plus a group search. The route's rate limiter paces it while
`[auth].login_rate_limit_enabled` is on; with it off, nothing does. A directory that accepts connections but never answers
holds a worker thread per lookup until its timeouts expire, and local password checks share that
thread pool, so they could slow during such an outage.

**Whether a session steps up at the IdP depends on how the session was minted, not on the account.**
Each session records its mechanism (`sessions.auth_mechanism`, ADR 0184 item (iv)). An `oidc` session
steps up at the IdP. Any other session re-proves a password, and the account's provider picks which:

| Session minted by | Its step-up re-proof | Where |
|---|---|---|
| a local sign-in (`password`) | the **local** password (argon2) | `POST /me/reauth`, `POST /ui/reauth` |
| Kerberos (`kerberos`) | a **live Active Directory re-bind** as the user | `POST /me/reauth`, `POST /ui/reauth` |
| OIDC (`oidc`) | a fresh sign-in **at the IdP** (`max_age=0`, `prompt=login`); **never** a password | console only: `POST /ui/reauth/oidc`, then `GET /ui/oidc/callback` |

A session row written before the column existed reads NULL and takes the password or re-bind leg for
its account's provider. `POST /me/reauth` refuses an `oidc` session before any verify, with a 403
naming `/ui/reauth`, audited `reason=idp_step_up_required`. The JSON plane has no federated step-up
([Federated sign-in](#federated-sign-in-oidc-browser-only--adr-0142) has the whole leg). Both
password routes are rate-limited like the password change, and every verify, and every refusal of
an `oidc` session by `reauth()`, is audited (`auth.reauth`). A wrong password or a rejected re-bind **counts toward the engine's per-account
lockout**, on the **sign-in** counter, except while the sign-in lock is live, when it is charged to the session
only. A directory that cannot be reached, or that finds no such principal, counts nothing. Nor does a bind the DC
ends with an outage code or answers with a referral, among others ([Authentication pathways](#authentication-pathways--comparative-strength)
points to the list). Each session may fail `lockout_threshold` re-proofs before it is
revoked. Neither account lock refuses this password re-proof, so a live session that has
already met its second factor keeps step-up during a lock (BACKLOG #1138; see the
[protection set](#the-documented-protection-set-asvs-611)). The IdP leg checks no engine credential,
so a refused IdP step-up feeds neither the lockout nor the session's re-proof cap. Like the password
re-proofs, it is not refused by either account lock. Both its legs
draw the per-actor ceremony limiter: the start leg under the session's user, and the IdP's return
to the callback under a key of its own for the user the staged flow names. So a flood on the
sign-in window cannot refuse the IdP step-up, though a flood that fills the shared pending-flow
cache still can refuse its start (BACKLOG #3374; see the limiter split in the
[protection set](#the-documented-protection-set-asvs-611)).

**The JSON step-up refusal names the IdP leg for an `oidc` session** (BACKLOG #2158). A JSON
step-up gate's 403 for such a session names `/ui/reauth` instead of `POST /me/reauth`, and adds
`X-Step-Up-Via: idp`. `X-Step-Up-Required` and any `X-Step-Up-Action` stay as they are. At least these raise it:
`require_step_up`, `require_step_up_action`, `require_reauth_only`, `require_reauth_only_action`
and `refuse_from_new_address` (so `require_phi_read`, `require_paced` and the `reveal` reads too).
Every other session's detail and headers are unchanged. The hint never names
`POST /auth/mfa-verify`, because a code opens no window on an `oidc` session (BACKLOG #2142).
`POST /me/reauth`'s own
refusal of an `oidc` session carries `X-Step-Up-Via: idp` too, without `X-Step-Up-Required`. The
engine client raises `IdpStepUpRequired` on the header, from a gate or from `reauth()`, and does
not call its step-up handler. Before this, a bearer client holding an `oidc` session
would have followed the hint and met a second 403 on a first deployment. A bearer client still
cannot finish the IdP step-up. It runs in a browser and re-keys the session it steps up.
[Session inventory](#session-inventory--targeted-revocation-wp-10) says what that costs on the
action-bound terminate routes.

**Gated operations — 38 route objects** (21 `require_step_up` + 17 action-bound `require_step_up_action`).
The complete set, as enumerated in the [route map](#route--permission-map-engine-api) above:

- **User / role administration** — `POST /users`, `POST /users/directory` (BACKLOG #2021),
  `DELETE /users/{id}`, `DELETE /users/{id}/sessions`, `PUT /users/{id}/roles`,
  `PUT /users/{id}/channel-scope`, `POST /roles/custom`, and nine action-bound routes:
  `PATCH /users/{id}` (`admin_user_update`), `POST /users/{id}/reset-password`
  (`admin_reset_password`), `POST /users/{id}/reset-mfa` (`admin_reset_mfa`),
  `PUT` / `DELETE /users/{id}/federated-identity` (`admin_federated_identity`, BACKLOG #1143), and
  `PUT /ad-group-map`, `PUT /ad-group-scope-map`, `PUT` / `DELETE /roles/custom/{id}`
  (`save_ends_own_sessions`, BACKLOG #3401). Those four spend the bound proof only when the save
  would end the caller's own sessions, and otherwise check the session window in the route.
- **Self-service** — `DELETE /me/mfa` (action-bound `mfa_disable`).
- **Message / config operations** — `POST /dead-letters/replay`, `POST /messages/{id}/replay`,
  `POST /search/presets`, and four action-bound routes (vault BACKLOG #2625):
  `POST /messages/{id}/resend` (`message_resend`), `POST /messages/{id}/edit-resend`
  (`message_edit_resend`), `POST /connections/{name}/purge` (`connection_purge`) and
  `POST /config/reload` (`config_reload`).
- **Uploaded files** — `POST /uploads`, `DELETE /uploads/{id}`, and the action-bound
  `POST /uploads/{id}/resend` (`upload_resend`).
- **Cluster control** -- `POST /cluster/stepdown` (BACKLOG #1494).
- **Disaster recovery** -- `POST /dr/activate` and `POST /dr/release` (vault BACKLOG #2581). A promotion
  runs the operator's takeover hook and binds the priority listeners; a release runs the release
  hook and unbinds every inbound. A release on a box already passive never unbinds a listener
  or drains (BACKLOG #5965). A hand-back whose `dr.release` row is still owed writes that row
  and runs no hook, and a retry after a release that completed on this start runs no hook and
  writes no row.
  Otherwise, where its own newest activate or release record is an activation, or its start
  raised the `dr_restarted_passive` alert with no activation recorded since, it is a stay-passive
  release: it runs the release hook when one is set, writes a `dr.stay_passive` audit row and
  asks the alert to close, which is best effort, so read the alert list afterwards. A refused
  release, for example one whose audit write fails, writes no such row. In every other case, as on a box never activated or one whose activation aborted
  after a hand-back, the release changes nothing: it writes no row and closes no alert. So a
  `dr_restarted_passive` alert an earlier start left open, on a start that raised none, stays
  open until an operator resolves it by hand, with `POST /alerts/{alert_id}/resolve` or the web
  console's Resolve on the alert, or a later `POST /dr/activate` under the same box label, run
  only once the operator has confirmed the primary is not serving, closes it. The release's
  response does not reliably tell a stay-passive release from one that changed nothing, so read
  the alert list, or the audit log for a `dr.stay_passive` row matching the call's host, actor
  and time; only a stay-passive release writes one, but an earlier release's row reads the same.
  The two DR routes this bullet names, `POST /dr/activate` and `POST /dr/release`, each ask for the same fresh proof as the planned failover above.
  Under `serve` a DR box starts passive and no setting promotes it: `[dr].activate` is a removed
  key (BACKLOG #5965; the `[dr]` `activate` row of [CONFIGURATION.md](CONFIGURATION.md) says why).
  So `POST /dr/activate` is the only promotion, and a restart of an activated box needs it again, once
  the operator has confirmed the primary is not serving.
- **Dual control** -- `POST /approvals/{id}/resolve` (BACKLOG #1562). Approve and reject are not
  step-up gated; this one is, because it closes an approval record on the resolver's word alone.
  So is `POST /approvals/{id}/interrupt`, the step before a resolve for a release stranded in
  `executing`, which can rest on the operator's word that its owner is stopped (BACKLOG #1562).
- **Bulk-PHI reads** — `GET /messages/search`, `GET /messages/export`, `GET /search/layered`,
  `GET /uploads/{file_id}/messages`, and the body-carrying twins `POST /messages/search`,
  `POST /messages/export` and `POST /uploads/{file_id}/messages/search` (BACKLOG #1184). The two
  export routes are action-bound (`message_export`, vault BACKLOG #2625). These are **reads** and are step-up-gated deliberately, because
  they select PHI in bulk; the per-actor write pacing does not apply to them (it is non-GET only), so
  each charges the per-actor **PHI-read** budget explicitly instead.

Ordinary reads — listing users, the AD maps, the audit log, a single message — are **not** step-up
gated. Four routes take the *password-only* variant (`require_reauth_only[_action]`), **without**
the MFA gate: `POST /me/mfa/enroll`, `POST /me/mfa/confirm`, `DELETE /me/sessions/{session_id}`,
`DELETE /me/sessions`. On the two enrolment routes the skip is what lets a required-but-unenrolled
user reach enrolment, and it serves an account with no factor only: a pending session on an account
that has one gets `403` + `X-MFA-Required` there (BACKLOG #1951). On the two terminate routes it
serves no pending session: one on an account that has a factor gets the same `403`, and so does one
on an account with no factor that `[security].require_mfa` covers, whose detail names enrolment as
the next step (BACKLOG #1149). See the "Binding a NEW second factor, or ending sessions" row.

This re-proves a credential of the session's account (secondary verification): the local password,
the directory password by a live re-bind, or for an `oidc` session a fresh IdP sign-in. With **WP-14 native TOTP MFA** built, the step-up
gate **also** requires the session's second factor: an MFA-required caller is refused with `403` +
`X-MFA-Required` until `POST /auth/mfa-verify` succeeds (TOTP or a single-use recovery code), so these
routes need both a fresh step-up window **and** the MFA factor. The window is not always a password:
a code proved at the MFA gate stamps it too, except on an `oidc` session (see above). The step-up window composes with the
dual-control approval above: the requester re-verifies, and a second account releases the action.
That second account need not belong to a second person; see BACKLOG #315 under dual-control approval.

### Multi-factor authentication (TOTP, WP-14)

Local accounts can enroll a native **RFC 6238 TOTP** second factor (ASVS 6.3.3): `POST /me/mfa/enroll`
returns a setup key + `otpauth://` URI for an authenticator app, `POST /me/mfa/confirm` activates it and
returns the **single-use recovery codes** (shown once), and `POST /auth/mfa-verify` satisfies a session's
second factor with a TOTP code or a recovery code. `DELETE /me/mfa` disables it, except on a local
account `[security].require_mfa` covers that holds no passkey recorded as discoverable: TOTP is then
its only way past the sign-in lock, so it keeps it (ADR 0197 Amendment A). Such an account's first
factor must be TOTP or a discoverable passkey, too.
An administrator clears a lost authenticator via `POST /users/{id}/reset-mfa` (which also revokes
the user's sessions).
A confirm turns TOTP on only while the row still holds the staged secret the confirm verified, and
TOTP is still off (BACKLOG #2224, #3025): the enable is a compare-and-set on the stored
`totp_secret` cell the code was checked against. The compare is on the stored ciphertext, so at
least a store-key rotation that re-encrypts the column inside the window refuses too, and that
refusal reads as `secret_replaced` below although no second enrolment started. If a reset clears
the secret during the confirm, another confirm turns TOTP on first, or a second enrolment start
re-stages a different secret inside the same window, the confirm turns nothing on and returns no
recovery codes.

**A refused confirm.** It asks the store to end the session it just rotated, and is audited
`auth.mfa_enroll_refused`. It answers as a lost session, `401` on `POST /me/mfa/confirm` and the
sign-in page in the web console, unless an exception from the revoke or from the row's own write
propagates instead, as below. The `reason` values the row records include `account_gone`,
`already_enabled`, `secret_cleared`, `secret_replaced` and `write_lost`. Each is read from the row
after the refusal, so a `reason` points an operator at the likely cause rather than proving it. The
row's `session_ended` is false when no revoke of the rotated session landed, as far as the confirm
saw: a cancellation that lands after the store committed the revoke still reads false.
`AuthService.confirm_mfa_enrollment` tries a refused revoke once more (BACKLOG #3025), and writes
the row after both attempts, whatever either raised. It retries a raise in `audit_write_errors()`
(`messagefoundry/store/base.py`) that is not in `AUDIT_WRITE_DEFECTS`
(`messagefoundry/audit_write.py`), and nothing else; such a raise on either attempt is logged at
ERROR. Any other exception from an attempt, at least one in `AUDIT_WRITE_DEFECTS`, and a
cancellation, propagate once the row is written, with no second attempt after the first. The row's
own write is soft in the same way (vault BACKLOG #3113): a raise in `audit_write_errors()` that is
not in `AUDIT_WRITE_DEFECTS` is logged at ERROR, the row's write failed or could not be confirmed,
and the answer stands. Any other exception, at least one in `AUDIT_WRITE_DEFECTS`, and a
cancellation, at least the request deadline's, propagate with no ERROR line from the confirm, and
the row may or may not have been saved: a write cut off partway, or one whose result is not known,
may still have landed. A propagating exception
replaces the `401`. At least a `RowSealError` is answered `409` by its own handler; an exception
no handler takes reaches the API's catch-all, which answers a generic `500` and logs its class;
and a cancellation ends the request without the confirm's answer.

**A confirm that raises after its rotation** (BACKLOG #8156). The confirm stamps the session
MFA-verified before it rotates it, so the rotated session is stamped from the moment it exists, and
nobody holds its token until the confirm returns it. From the rotation's return to the confirm's,
an exception from the `auth.session_rotated` row or from `enable_totp`, and a cancellation there,
in the session-cap run (whose own exceptions are logged, never raised) or after a successful
enable, asks the store to end the rotated session and then propagates. The revoke is shielded from
a further cancellation, and tried once more if the first attempt did not land, unless a
cancellation lands during that first attempt. Then `auth.session_rotation_failed` is written with
`reason` `raised_after_rotation`, `revokes_landed` and `after_rotation`. No exception from that
write reaches the caller: a store refusal is logged at ERROR by the write itself, and any other
exception, a defect included, is logged at ERROR by class, as a write that failed or could not be
confirmed, and does not replace the error or the cancellation that is propagating. When a
cancellation lands during the revoke, the row is never attempted. When one lands during the row's
own write, or that write's result is not known, the row may or may not have been saved. That raise
writes no `auth.mfa_enroll_refused` row. Its
other signals can include the WARNING `auth: a stamped session's ceremony did not complete`, which
names the cause's class and says whether the revoke was refused too, and is logged only when the
revoke ran within the store errors it takes; an ERROR `auth: a stamped session's revoke failed`
where the revoke itself raised outside those errors, as aiosqlite's closed connection does; and
the exception itself, which reaches the API's catch-all, logged by class name, only when no other
handler takes it first. A bare `ValueError` there, at least aiosqlite's refusal of a closed
connection, propagates as `_AfterRotationFault`, a `RuntimeError` subclass, so the route answers a
generic `500` rather than a `400` that echoes the driver's text. That conversion applies only to a
`ValueError` that reaches the cleanup. After a successful enable a `ValueError` does not: from the
`auth.mfa_enrolled` row or the enrolment code's rows it is a store refusal of that step, logged,
and from any other step it is caught and logged by the step or the outer guard; either way the
confirm still returns its codes. Every other ceremony that rotates through
`AuthService._elevated` or `_elevated_hash`, the OIDC step-up included, gets the same treatment for
its `auth.session_rotated` row, and the factor ceremonies, which alone run the session cap, for
the cap run too. Their own steps after the rotation returns are not covered: at least the passkey
enrolment's `auth.webauthn_enrolled` row is not. A `ValueError` before the rotation
returns, at the stamp or inside the rotation, still reaches the route as a `ValueError`. A
cancellation inside the rotation, after the store committed the re-key, is not covered: that
session stays live. The refused enable above is not covered by this either: its own revoke is the
one the previous paragraph describes, and is not shielded.

**When the rotated session stays live.** At least when both revokes of a refused confirm do not
land, or its first meets a cancellation or a raise the helper does not answer False; when both
revokes after a raise are refused, or a cancellation lands during a refused first one; and in the
rotation case just named. It is never handed back, and counts as a full session under
`[auth].max_sessions_per_user` until something ends it. This list is not complete; at least these
can: its own timers, a later session-cap run that ranks it out, the account's owner signing out
other sessions (`DELETE /me/sessions`), an administrator's `DELETE /users/{user_id}/sessions`,
which ends the account's sessions without resetting its MFA, and an administrator's
`POST /users/{id}/reset-mfa`, which also revokes them.

**When TOTP is on with recovery codes nobody saw.** Once the confirm has learned from
`enable_totp` that TOTP is on, it attempts the `MFA_ENABLED` notice first, best effort, so a
fault in a later step does not stop that attempt. Each later step is separate, and an exception
from one does not cost the codes: a store refusal of the `auth.mfa_enrolled` row or the enrolment
code's rows is logged at ERROR, and any other exception a step lets escape is logged at ERROR
naming the step and the error's class. The codes and the token are returned. One step depends on
another: when the `auth.mfa_enrolled` write failed or could not be confirmed, the sign-in address
mark does not run, so no address is marked known; on Postgres or SQL Server the row may have been
saved all the same. The other steps still run. TOTP is still left on with
codes nobody saw in at least these cases. A cancellation after the enable: the notice and the
`auth.mfa_enrolled` row are not attempted if the cancellation comes before them, and may or may
not have been sent or saved if it stops them partway. And a raise or a
cancellation that reaches the confirm after the store committed the enable, which at least the
Postgres and SQL Server stores can do: the confirm never learns that TOTP is on, so neither the
notice nor the `auth.mfa_enrolled` row is attempted. A missing notice or row is therefore no
evidence that TOTP is off. The user then
signs in with the authenticator just proved. `GET /me/mfa` says whether TOTP is on; with no
recovery codes, a lost authenticator needs an administrator's `POST /users/{id}/reset-mfa`.

`write_lost` means the row still held the verified secret with TOTP off, so the enable lost to
some other concurrent write. After a `write_lost` or a store-key rotation the staged secret still
stands. The user signs in again, because the refused confirm hands no token back and asks the
store to end the session, and passes the
step-up `POST /me/mfa/confirm` asks of any confirm: a password proof bound to the confirm action
(ADR 0077), or a recent step-up window where `[auth].require_action_step_up` is off. The user then
confirms with a code from a later step, because the refused confirm spent
its code's step. With
`[security].require_mfa` on — **the default since BACKLOG #187 (secure-by-default, including the
loopback bind)** — **every account** must satisfy MFA under the default scope,
`every_local_account` (a value now wider than its name, BACKLOG #1144). Setting the scope to
`administrators` frees only a **local** account without the Administrator role from the access
gate. The Administrator role stays in scope under either value (`AuthService._mfa_required_for`),
and a directory session that proved no factor stays MFA-pending under both
(`AuthService._unverified_session_owes_factor`). A directory account without the Administrator
role does leave scope for the `required` flag of `GET /me/mfa` and for the last-factor removal
guard, so it may remove its only factor, and its next session that proves none is pending again.
An account that has enrolled a factor owes it under either value while the factor stays enrolled;
an OIDC sign-in meets it at mint while `[auth].oidc_require_mfa_claim` is on, the default. The
requirement is an **access gate, not
only a step-up gate** — the gate returns `403` + `X-MFA-Required: 1` on **every** authorized route
until verified (console twin: a 303 to `/ui/mfa`), with the account and factor-enrolment routes
exempt so an un-enrolled user is not stranded. A required-but-unenrolled
admin is never locked out — the enroll/confirm routes sit behind an action-bound **re-proof** step-up,
not the MFA gate, so a new administrator enrolls then satisfies it. The re-proof is the password or
directory re-bind, or the IdP leg for an `oidc` session in the console (see
[Step-up re-verification](#step-up-re-verification-on-sensitive-operations-wp-l3-16-asvs-753)). The documented org opt-out is
`[security].require_mfa = false` (the retired `[auth].require_mfa` spelling is refused at load).
**While `require_mfa` is on, a directory session that proved no factor owes one under either scope
value** (BACKLOG #1144). That is every Kerberos session, and an OIDC session minted while
`[auth].oidc_require_mfa_claim` is off. With the claim required, the default, the engine refuses a
token that carries no configured `amr`/`acr`, and one that carries it mints the session with its
factor met. A directory user enrols and satisfies an engine factor on the same routes a local user
does.
The TOTP secret is stored **encrypted at rest** (the store cipher) and recovery codes are
**argon2id-hashed**; verification uses the server clock and a constant-time compare over a **configurable
clock-skew window** (`[auth].totp_skew_steps`, **default `0` = the current 30 s step only** — strictest
replay window, ASVS 6.5.5; set `1`/`2` to restore RFC-6238 ±1 network-delay tolerance, the forward step
clamped to the current step to avoid a self-inflicted lockout). **WARNING: single-use (ASVS 6.5.1) holds
only at the default `0`.** At `totp_skew_steps >= 1` the clamp records a tolerated *future* code against the
current step, leaving that code's own step unspent — so the **same code verifies a second time** once the
clock reaches it. That is the cost of the opt-out, and it is why the default is `0`. TOTP is a
shared-secret factor — L3 *prefers*
phishing-resistant factors: **WebAuthn passkeys are the built WP-14b sibling** (next section), and TOTP
stays fully supported alongside them (a non-browser client — e.g. the test harness, or CLI/API
automation — has no `navigator.credentials`, so TOTP remains its usable second factor).

### Directory-account enrolment codes (ADR 0207)

A directory account (`auth_provider = "ad"`) holds no engine password, so before
[ADR 0207](adr/0207-a-single-use-enrolment-code-for-a-directory-account-s-first-engine-factor.md)
whoever held its directory password could sign in by Windows SSO and bind the account's first
engine factor, shutting the real holder out of it. Now **the step that binds a directory
account's first factor also asks a single-use enrolment code issued for that account** (*Who
issues it*, below), whenever
the session is not stamped MFA-verified. That is every Kerberos session, and a federated session
while `[auth].oidc_require_mfa_claim` is off. It holds with `[security].require_mfa` on or off,
and with Kerberos on or off. A federated session the identity provider stamped needs no code, nor
does a local account, nor an account that already holds a factor, which proves that factor.

- **Where it is checked.** In `confirm_mfa_enrollment` (TOTP: `POST /me/mfa/confirm` with
  `enrolment_code` in its body, and the console's confirm form) and in
  `finish_webauthn_registration` (passkeys: `enrolment_code` in the body the console's passkey
  page script sends to `/ui/account/webauthn/verify`). It is read after the directory lookup and
  the factor check, and before the TOTP step is consumed or the passkey challenge popped, so a
  refused code costs neither. Every code refused at that read, whether missing, malformed,
  never issued, wrong, expired or spent, gets the same reply, and its
  `auth.enrolment_code_refused` row says only `not_presented` or `code_refused`. A code that
  passed the read and is revoked, expires or is spent by another ceremony before the spend is
  the race ADR 0207 A3 names: on TOTP the confirm answers as a lost session
  (`auth.mfa_enroll_refused`), and on a passkey the refusal comes after the challenge pop.
- **Spent once, atomically.** On TOTP the spend is folded into the enable's own conditional
  write, so a confirm whose enable matches no row spends nothing. On a passkey it is one
  conditional write before the credential is written. Each write clears the code only while the
  row still holds that code's digest, so two ceremonies cannot both spend one code; it also
  needs the account to be an enabled directory account with no factor.
- **The code.** 160 bits from `secrets`, shown grouped as base32 and normalised for case,
  spaces and hyphens. Only its SHA-256 digest is stored, with its expiry and its issuer, in
  three `users` columns inside the account's integrity seal while set. It lives **24 hours**,
  fixed (not a setting), one per account; a new code replaces the old one, and disabling the
  account clears it. It is never in a log, a URL or the audit trail, and every reply carrying it
  is `no-store`.
- **Who issues it.** An Administrator, from `POST /users/{id}/enrolment-code` or the console's
  user page, behind its own single-use step-up action (`admin_enrolment_code_issue`) and
  `users:manage`; `DELETE` on the same path revokes one (`admin_enrolment_code_revoke`). Both
  refuse the caller's own account. The issue refuses a local account, a disabled one, an
  account with a factor and an unknown one. An Administrator's **MFA reset** of an enabled
  directory account issues one in the same reply. Where no Administrator can issue one, for
  example every enabled Administrator is a directory account with no factor,
  `messagefoundry issue-enrolment-code --username <name>` issues it from the host, on the gate
  `admin-unlock` uses. On SQLite it refuses while another connection holds the store, a file
  that is not a store, and a store its probe cannot check; on a server store it cannot check,
  so run it with the engine stopped. Keeping a local Administrator avoids needing it.
- **The handover is the control, and it is the operator's duty.** The code is worth what the
  handover checks. Whoever hands it over must confirm who is asking by something the directory
  password does not give: in person, a call-back to a number on file, or the site's own
  identity check. **Never send the code through the account's own mail or chat**, which the same
  password may open. The engine never sends it; the notice to the account's address names no
  code, and the console's pending-MFA notice tells a directory user to ask through the site's
  identity check, not by mail or chat.
- **Under `require_mfa`, a directory operator's first session waits for a code.** That lockout
  is deliberate: it is the onboarding step. When the issuing Administrator's code is spent, that
  Administrator gets the `auth.enrolment_code_spent_notice` row, and a notice naming the account
  only where that Administrator has a notification address and the site has a notifier
  configured; a code from the host command names no issuer, so neither is written. Both are
  written soft, so a store fault can lose them. On a passkey they are written at the spend,
  before the credential is written, so a credential write refused after the spend leaves them
  describing a code spent on an authenticator that was not added.
- **Not built here.** The removal of the directory re-bind under owner ruling A5, and the gate
  changes Amendment A, A1 ties to it, are their own build.

### WebAuthn passkeys (WP-14b, ADR 0068)

Local and directory accounts (BACKLOG #1144) can also enroll **WebAuthn/FIDO2 passkeys** as a phishing-resistant second factor at the
**two console places a second factor is asked for**, the MFA access gate (`/ui/mfa`) and the step-up (`/ui/reauth`)
— browser ceremonies on the `/ui` web console (requires the optional
**`[webauthn]` extra**; a non-browser client has no `navigator.credentials`, so keep TOTP enrolled for
step-up outside the browser). A passkey assertion marks the session's second factor. When that
completes a factor the session had not yet met, it also, as a TOTP or recovery code does,
re-anchors the session's client IP (WP-L3-13), and it stamps step-up
freshness only when the authenticator reports user verification (the UV flag, the authenticator's
own claim in its signed data; see the strength table's passkey row), on any session but an `oidc`
one; the combined password-and-passkey sign-in stamps it as before, because the password is present (vault
BACKLOG #2964 item 14, owner rulings 2026-11-14; see
[Step-up re-verification](#step-up-re-verification-on-sensitive-operations-wp-l3-16-asvs-753)). An
assertion on a session that had already met its factor, for example one staged while it was pending
and answered after another tab met the factor, neither re-anchors nor stamps. The store decides that
inside the factor write, from the session row that write reads in its own transaction
(`mark_session_mfa_verified` with an anchor; its docstring says what each store backend does
between that read and the write). A refused code at `POST /ui/mfa` on a session that had already met its factor lands on
`/ui`, as the page's GET does, and stages no assertion. It carries a notice that the session needed no code (vault BACKLOG #2964 item 21), except at least on an `oidc` session on an account with TOTP enrolled: a code there within the
form's length bound is refused unread and lands on a bare `/ui` without it
([ADR 0142](adr/0142-federated-sso-oidc-authorization-code-pkce-relying-party-hybrid-ad-backed.md) Amendment F). A must-change session that must change its
password first is sent to `/ui/account/password` before its code is read. An
action-bound grant still comes only from the credential leg: the password leg of `POST /ui/reauth`,
or for an `oidc` session the IdP leg, which shows no password field. Enrollment (`POST /ui/account/webauthn/enroll`) sits behind the **re-proof-only
step-up**, with no MFA gate: the password or directory re-bind, or the IdP leg for an `oidc`
session (WP-14: a stolen pre-MFA cookie can never bind an attacker's passkey). **Registration
requires a discoverable credential** (`residentKey` required, ADR 0197 Amendment A wave 2) and asks
for `credProps`; each passkey records `discoverable`, from the `credProps.rk` the client reports or
the requirement when it reports none. **A discoverable passkey is a way past the sign-in lock**,
through the combined passkey sign-in below, so it may be a covered local account's first factor.
While `[security].require_mfa` covers a local account with no way past, a registration whose client
reports it made no discoverable credential is refused at the finish, and nothing is stored. A
directory account may enrol a passkey first. Removal sits behind the
full step-up, and removing the **last remaining second factor while MFA is required is refused**
("enroll another factor first"). So is removing a covered local account's **last way past**: its
last discoverable passkey, while no TOTP remains (ADR 0197 Amendment A, AC-A3a).

**The combined passkey sign-in** (ADR 0197 Amendment A, wave 2, option N-G). The sign-in form
offers every caller a passkey button. `POST /ui/login/passkey` charges the sign-in limiter (control
2) first, then stages an assertion challenge with **no username and an empty `allowCredentials`
list**, so the options say nothing about any account. Its handle goes back as an HttpOnly,
`SameSite=Strict` cookie, never keyed by client address. `POST /ui/login` then carries the password
and the assertion together. **How control 2 counts that POST is stated here** (BACKLOG #3937);
at least control 2's row and the `POST /ui/login` and `POST /ui/login/passkey` rows of the [Route
→ limiter map](#route--limiter-map) in this document, and the `login_rate_limit_per_ip` and
`login_rate_limit_global` rows in CONFIGURATION.md, point here.
Once the route runs and its same-origin and configured-authentication checks pass, it pops the
challenge its handle cookie names, whatever the sign-in's outcome, before it consults the sign-in
limiter. The POST is **paid** when that pop finds the challenge still staged and the begin leg's
hit still in the window. `take_passkey_challenge` decides that from the staged challenge and the
limiter's own state alone, before the form is parsed or any account is read, so a POST whose handle
cookie names such a challenge is paid with or without an assertion in the form, and whatever
username it names. A paid POST passes control 2 without the limiter checking room in, or
charging, either dimension, per address or global, for it, so it passes even while the limiter is
refusing the POST's own address or the global ceiling is full, and the POST's own address is not
charged. Instead the begin leg's hit is re-stamped to now, counting no new attempt: in the begin
leg's per-address bucket where per-address buckets are kept, and in the global window where the
global budget is on. That bucket is the one the begin leg was charged under, keyed by its limiter
key, which folds some spellings of an address together: at least every loopback form, IPv4-mapped
ones included, is one key, any other IPv4-mapped address is its plain IPv4 form, and a request
with no address is `"unknown"`. So where the two legs' addresses fold to different keys, the hit
stays under the begin leg's key, not the POST's. With `login_rate_limit_per_ip = 0` no per-address
bucket exists to hold it, and with `login_rate_limit_global = 0` no global window does. The hit is
counted once, so a caller holding both addresses gains no attempt, and a caller holding only the
handle cookie spends the begin leg's hit instead of one of its own. It is held from the begin leg
until a full window after the POST, so a begin leg's hit cannot be spent in a later window, and the
begin leg's bucket and the global window carry it for up to almost two windows where a password
sign-in's hit is carried for one. The POSTs that are not paid are charged like any other request,
at least one whose begin leg's hit has aged out (a challenge outlives the window, 120 seconds
against 60 by default), one whose handle finds nothing staged, such as a forged, expired, evicted
or already taken one, or one staged before a restart or by another API process, and a POST with no
handle. A re-stamp moves a hit later, so the bucket or global window it lands in can still be full
when the whole-window `Retry-After` a refused caller was sent has passed. The POST also pops the
challenge, so a later POST of the begin leg's own ceremony finds none, and is charged like a
request with no staged challenge. The path
runs only when the account row read before any verify holds a discoverable passkey under the
request's `rp_id`, and the sign-in lock does not refuse it, as it does not refuse option E's
combined sign-in. The assertion must come from one of the named account's own passkeys under that
`rp_id` and verify under its stored key; that is what binds it to the account. Its `userHandle` must
also be the account's id, a consistency check only, since the client chooses it and the signature
does not cover it. Both factors are always checked. A right password with an invalid assertion is counted and audited exactly as a
wrong password with an invalid assertion, on the sign-in counter, so no record shows which password
was right; a wrong password with a valid assertion counts on the second-step counter. A passkey
registered before wave 2 is recorded as not discoverable and gives no such path, though an
assertion from it is accepted where the account also holds a discoverable one; a new registration
excludes only discoverable passkeys, so the same authenticator can be registered again as
discoverable. The JSON API has no passkey
sign-in. A covered must-change account may register its first passkey from the enrol-first
confinement (`ENROL_FIRST_UI_ROUTES`), and a sign-in lock notice on such an account names the
combined passkey sign-in. The two removal guards and the rotation write ask the way-past question
again inside their own store write, with the account row held, so two concurrent removals cannot
both pass. **TOTP stops counting as a way past only where the engine KNOWS this release refuses the
enrolment**: at least an enrolment whose marker this release refuses (BACKLOG #3422), one whose key
is shorter than 160 bits, the length RFC 4226 section 4 recommends (BACKLOG #5340), or an enabled
row with no secret matches no code, so its combined sign-in can never pass a lock. At least the
rotation gate, passkey removal, the store's own re-check of both, TOTP removal, the sign-in lock
notice and the census ask one rule for this; the
store refuses a conditional write that brings no rule. The way-past refusal does not keep such a
TOTP, so it may be removed where another factor remains; where it is the account's only factor the
last-factor rule still refuses, and an administrator's factor reset is the way out. That reset is
also the way out for a must-change account whose only factor is such a TOTP: it cannot rotate, and
the enrol-first confinement does not reach the TOTP removal. Nor does the last-factor rule count
such a TOTP as a factor beside the last passkey, and such a TOTP does not escalate the sign-in
lock; a discoverable passkey under the configured relying party beside it still does
(BACKLOG #3937).
The census names an account holding one beside a passkey that may still sign it in,
whatever the requirement covers, and says that a factor reset would remove that passkey (BACKLOG
#3948 finding 11). For a local account that is a passkey its combined passkey sign-in accepts; for
a directory account, a passkey its second factor accepts, discoverable or not. The next list says
which passkey each counts. A non-discoverable passkey a local account uses as its second factor
after its password is not counted, so the census does not warn that a reset would remove it. The
cure is the holder removing the authenticator app and enrolling it again. **Only a KNOWN refusal
changes a decision.** A TOTP the engine cannot judge, because its cell does not open (a wrong store
key, or a cipher service such as Transit that does not answer), it is still ciphertext that a
keyless open passed through, or its secret, after any marker this release accepts, is not base32, so
it holds no key to measure (a value holding a colon reads as a refused marker, a known refusal), is **unknown**: every gate then applies the plain enabled-TOTP rule, so
it still counts as a way past and as a factor, its removal is refused as before, and the sign-in
lock still escalates. For every cause but ciphertext a keyless open passed through, the census
names such an account as unknown, never as refused, and still says
when a factor reset would remove its passkey; its lock notice names the passkey sign-in beside the
code sign-in. A census run in a shell opened with no store key stops at the first enabled TOTP cell
that is still ciphertext and names no account (`CensusNeedsTheStoreKey`); one that meets no such
cell runs to the end. The lock escalation's own judgement of the TOTP, which under Transit is a
decrypt, runs only for the wrong password that sets a lock past the first of its cycle count, so a
wrong password below the threshold costs that path no cell open; the combined sign-in still opens
the cell per attempt.
Where that judgement is missing, the lock escalates by the plain enabled-TOTP rule, as it did
before BACKLOG #3422, even beside a refused enrolment. At least these races: TOTP enabled,
replaced or re-keyed between the failure's pre-lock read and its write; a parallel burst whose
crossing failure read a lower count, which needs only the username, or read a live lock that an
unlock lifted before the write; and, at a `lockout_threshold` of 1, an unlock or a password
rotation landing after a read that saw a live lock. So the fixed-length lock beside a refused enrolment holds only for serial failures that no
write races.

**Limits of the passkey way past, stated.** At least these:

- The factor-drop gates count a discoverable passkey as a way past only under the `rp_id` the
  configuration names, `[api].public_origin`'s host. At least these ask it: the TOTP removal, the
  passkey removal, the rotation gate, the store's conditional writes behind them, and the census's
  `no_way_past` (BACKLOG #3937). The sign-in accepts only a passkey minted under the request's
  `rp_id`, and outside a request the engine knows no other. **With `public_origin` unset the
  `rp_id` comes from each request, so no passkey counts as what remains at those gates**: a covered
  account keeps its TOTP, removing any discoverable passkey needs a TOTP that is a way past, and
  a passkey-only account must enrol TOTP before it rotates and is named in `no_way_past`. That is
  the shipped default on a loopback bind. The census's reset warning
  (`reset_would_remove_a_passkey`) counts a passkey under the configured `rp_id` too, and one
  under any `rp_id` when none is configured, since it asks whether a reset would remove one that
  may sign the holder in. It counts only a passkey stored under today's credential-id hash
  scheme, the only key the sign-in finds one by; for a local account the passkey must also be
  recorded as discoverable, and for a directory account it need not be, since its second factor
  names the credential itself. At least these are not counted for either: a passkey under
  another configured `rp_id`, and one the start-up rehash has not moved to today's scheme. After a change from one configured origin to another
  ([ADR 0068 section 7](adr/0068-browser-webauthn-passkeys-offloopback.md) makes such a passkey
  visibly unusable) a passkey under the old `rp_id` no longer counts at the gates, so the census
  names an account whose only way past it was.
- Without the `[webauthn]` extra no passkey is a way past: the gates and the census do not count
  one, and the sign-in treats an assertion as absent. `POST /users/{id}/reset-mfa` clears passkeys alongside TOTP — the
recovery for another user's account whose record passes its integrity seal (a failing one is
refused 423, and the caller's own account 400, as its table row says), because passkeys mint **no recovery codes by design** (codes are phishable
knowledge secrets that would undercut the phishing-resistant tier). A covered local account that has TOTP
keeps it beside its passkeys, since it cannot remove it, so TOTP is its fallback. On any other
account, enroll a second passkey or keep TOTP.

**A refused registration can leave a passkey on the authenticator (BACKLOG #3810 finding 4).** The
browser's `navigator.credentials.create` makes the credential before the finish request reaches the
engine, so any refusal or failure of the finish request comes after it. That includes at least the
factor-binding refusal, the login-to-MFA floor, an expired ceremony, a bad label, a lost session,
a failed verification, a duplicate, a directory account's directory and lock refusals, and the
route's own refusals (rate limit, stale step-up window, malformed request). **A failed finish does
not prove the passkey was not stored.** The store's conditional insert refuses a session that is
gone by the time it writes (BACKLOG #3690 item 1), but the re-key that follows the insert is what
refuses after it, so at least a session revoked after the insert commits and before the re-key
stores the passkey and then answers a lost session. So the passkey
page tells the user to check the account's Passkeys list first. A passkey listed there is
registered, and the user keeps it on the authenticator. Only a credential the authenticator shows
that is not in that list is a stray the user may delete from the browser's or security key's
passkey list, and a user who cannot tell which is which keeps it. Deleting a registered passkey
instead would remove a working factor, and on a passkey-only account recovering from that needs an
administrator's MFA reset.

Mechanics: ceremony challenges are **first-party 64-byte CSPRNG values**, single-use, 120 s TTL, staged
in a bounded process-local cache (multi-node LBs need session affinity — the failure message says so).
That cache is bounded on **two** dimensions, asymmetrically and deliberately: **16 pending ceremonies
per user**, which evicts that *same* principal's oldest so one user can never deny another's ceremonies,
and a **4096 engine-wide** safety bound that *refuses* with a cause-naming `ChallengeCacheFullError`
(the message points at `admin_reset_mfa` as the recovery path). Both are counted as control 8 of the
[6.1.1 protection set](#the-documented-protection-set-asvs-611). Continuing the mechanics:
COSE **public keys are stored plaintext by design** (verification material, not secrets — deliberately
outside the store cipher, documented in the crypto inventory); the authenticator **sign counter is
updated via a strict compare-and-set** — a regression or a concurrent same-counter assertion is treated
as a **clone signal** (rejected + audited `auth.webauthn_clone_suspected`; a permanent counter of 0 is
normal for synced passkeys). Every compare-and-set miss writes that row once, as soon as the
store answers and before any other read, and its detail names the store's answer as
`sign_count_answer`: `mismatch` (the passkey held another count) or `gone` (no passkey row was
left, whether its holder or an MFA reset deleted it, or it left outside the store's sealed write
path), decided under one locked
write on
every backend (BACKLOG #3068, #3774; [ADR 0068](adr/0068-browser-webauthn-passkeys-offloopback.md),
amendment of 2026-10-17). So at least these cannot suppress it: a holder ending their own session, a
disable, a lock, a passkey delete, or a store error landing after the write. The reasons a gone
passkey is then refused with, audited `auth.webauthn_failed`, include at least
`reason=factor_removed`, `reason=factor_unverified` when the passkey set read after the write fails
its seal, `reason=session_lost` when the session or the account went with it, and `reason=locked`;
an MFA reset gives `reason=session_lost` once its revocation has landed, and
`reason=factor_removed` before. In the passkey set read after the write, on any sign-count answer,
an exception of a class the read's catch refuses is refused as `store_error` with the factor
unmarked, after a row naming `reason=store_error` is tried; at least some faults in that row's own
write raise in place of the refusal. Every other exception raises out of the ceremony with the
factor unmarked, and for at least some of them a row naming `reason=read_raised` is tried first;
at least some faults in that row's own write raise in place of the read's exception. Either row can
be missing (BACKLOG #3775). Which classes the read's catch refuses, which raises try the
`read_raised` row, and when a row is missing or its write raises, are in [ADR 0068](adr/0068-browser-webauthn-passkeys-offloopback.md), amendment
of 2026-10-17.
Assertion failures are audited but deliberately do **not** feed the
account lockout (signatures aren't guessable secrets). Unless a setting turns it off or loosens it (at least
`[auth].login_rate_limit_enabled = false`; [SECURITY-LOOSENING.md](SECURITY-LOOSENING.md#authlogin_rate_limit_enabled--false-or-a-limit-looser-than-its-default--sign-in-attempts-go-less-paced)
lists them), abuse is bounded instead by the **per-actor
credential-ceremony limiter** — the sole route that finishes an assertion, `POST /ui/reauth/webauthn`,
charges `allow_reauth_attempt`, not the sign-in window — plus cookie-holder-only reachability. With it
off, only the pending-ceremony bound and cookie-holder-only reachability remain. The RP
identity (`rp_id`/origin) uses **`[security].web_console_public_address`**, stored internally as
`settings.api.public_origin`, when set; on a plain loopback deployment it derives from the request URL,
and behind a **declared or trusted reverse proxy it fails closed** until `web_console_public_address`
is configured (anchoring the RP to a proxy-forwardable Host header would defeat the origin binding
that makes WebAuthn phishing-resistant). The engine knows a proxy is there only from config: a
declared terminator (`tls_terminated_upstream`) or a set `[api].trusted_proxies`. The second covers a
loopback bind with an operator `tls_cert_file` and a re-encrypting proxy, which declares no
terminator (BACKLOG #2116). A proxy named in neither cannot be detected in-engine, so on a loopback
bind the engine treats its forwarded Host as the browser's own. So behind any proxy, set `web_console_public_address`
before anyone enrolls a passkey. Credentials are pinned to their mint-time `rp_id` — **changing
`web_console_public_address`'s host renders enrolled passkeys visibly
"unusable (origin changed)"** (re-enroll after an origin migration).

### Off-loopback browser console (L5b, ADR 0068 §8)

> The `/ui` browser console is now served by the separately released **`messagefoundry-webconsole`**
> package (Option B, [ADR 0065](adr/0065-web-ops-dashboard.md)), which the engine **mounts same-origin,
> in-process** — it was previously the in-engine `messagefoundry/api/webui/` tree. The **same-origin
> security model is unchanged by that move**: the whole security core (the console's
> `SameSite=Strict` session cookie, the `Origin`/`Sec-Fetch-Site` CSRF check on every `/ui` POST, the
> step-up + `reauth_next` unlock flow, the CSWSH `Origin` check on the `/ws/stats` handshake,
> and the WebAuthn
> ceremonies below) moved **verbatim** and reads `request(.websocket).app.state`, registering onto the
> same app object. See [WEBCONSOLE-PACKAGE.md](WEBCONSOLE-PACKAGE.md).

The console is **on by default** (`[security].serve_web_console`, [ADR 0143](adr/0143-web-console-on-by-default-disableable-with-loopback-secure-context-browser-hardening.md))
for **local loopback** binds — the local-operator convenience. Off-box it stays **opt-in**: a *default-on*
(not explicitly requested) console on an **exposed** instance (a non-loopback host, a declared
TLS-terminating proxy, a set `[api].trusted_proxies`, or a set `web_console_public_address`) **auto-degrades to JSON-only** with a
warning rather than tripping the exposure ladder, so a previously-working exposed JSON serve is never
turned into a start failure. An **explicit** `serve_web_console = true` off-box is left on and still runs
the full ladder (unchanged).

Exposing `/ui` off-box is a supported, **gated** posture. Beyond the existing exposure gate, which
refuses an off-loopback console without an operator certificate in every enforcement mode, even
under `--allow-insecure-bind` (the engine's self-signed placeholder does not count, and a
terminator alone is refused first, as [Plaintext proxy hop](#plaintext-proxy-hop) says), `serve` runs the **L5b exposure ladder** for an
explicitly-enabled console: with a **declared reverse proxy** (`tls_terminated_upstream`), `serve`
**refuses to start without `[security].web_console_public_address`** (behind a proxy the Host header
is client-forwardable — the exact origin anchors the same-origin CSRF check and the WebAuthn rp_id);
an `http://` `web_console_public_address` is refused under any declared TLS posture; a set
`web_console_public_address` on an *undeclared* posture warns loudly (HSTS stays off the
self-signed placeholder; the cookie still carries `Secure`, BACKLOG #2163); and an exposed console emits the ASVS 8.4.2 pointer to
`OFF-LOOPBACK-DEPLOYMENT.md` (managed-admin-host runbook +
reverse-proxy-mTLS reference configs) plus an advisory when `[auth].admin_new_ip_step_up` has been
turned off on a PHI instance (it defaults **on** since BACKLOG #288, and turning it off is a named
loosening. The signal never changes an RBAC allow or deny. Since vault BACKLOG #2620 at least the
PHI reads and paced writes refuse a new address until it re-verifies; item 6 of
[Administrative-interface defense-in-depth](#administrative-interface-defense-in-depth-wp-l3-13-asvs-842)
names the gates). At runtime, **`exposure_protected` forces the session cookie's
`Secure` flag and HSTS regardless of the per-request scheme** — the scheme is computed once at
login, and a proxy that omits `X-Forwarded-Proto` would otherwise poison the whole session — and a
one-shot tripwire warns if a `/ui` request ever arrives `scheme=http` while a terminator is
declared (proxy not sending `X-Forwarded-Proto`, or its peer IP not matched by `trusted_proxies`).
Settings validation refuses `trusted_proxies` without either posture (BACKLOG #2055), so no
forwarded scheme can reach the cookie decision while `exposure_protected` is false.

**Known gap: a planted session cookie would lock a browser out (BACKLOG #2454).** The console
refuses a request that carries its session cookie twice with `400`, and the default
`__Host-mf_session` name cannot be planted from another host. The opt-out names can be. Under
`MEFOR_WEBCONSOLE_DISABLE_BROWSER_HARDENING` the cookie is `__Secure-mf_session`, and on a cleartext
origin it is `mf_session`. Either way a sibling host could set a copy for the parent domain. The
browser would then send two copies once the console had set its own cookie, and the console
would answer `400` on every page, sign-in included, until the planted cookie is cleared. No mitigation is built; the cookie names are
listed in [BROWSER-SUPPORT.md](BROWSER-SUPPORT.md#two-configurations-turn-the-warnings-off).

**Browser AD login (L5b).** The browser AD **password** sign-in is **retired** (BACKLOG #1137).
`/ui/login` has no provider selector. Its only form is local username and password, and Windows SSO
and OIDC appear as links when available (`kerberos_available`, `oidc_available`). A POST that still carries `provider=ad` is charged to the
sign-in window first (a paid passkey sign-in POST is counted as [WebAuthn
passkeys](#webauthn-passkeys-wp-14b-adr-0068), *The combined passkey sign-in*, states). Once admitted, one whose username, password and
authenticator code are within the JSON `LoginRequest`'s length bounds reaches the **same**
`auth.login` seam as the JSON surface, and the engine refuses it and audits the attempt. One past
those bounds is refused by the console first, as the JSON route's 422 refuses it, and is logged
with no value but **not audited** (BACKLOG #5397). The console measures the authenticator code with
surrounding space stripped, by length only, and sends `auth.login` that stripped code, or none when
it is blank, so the code the engine receives is the one measured. A code past the bound refuses the
whole sign-in, a passkey sign-in or one on an account with no factor included, as a `LoginRequest`
carrying it is refused whole; that refusal is intended. Directory
accounts sign in by **Windows SSO** (`GET /ui/sso`) or **OIDC** (`/ui/oidc/start`), and each such
sign-in mints one session, so the AD role-resync and revocation side effect fires once at login,
never per navigation. The directory bind **as the user** survives only as the step-up re-bind at
`POST /ui/reauth` and `POST /me/reauth`, where it re-proves a session **Kerberos** minted, or a session
row written before `sessions.auth_mechanism` existed. An OIDC session never reaches it: it steps up at the IdP instead (`POST /ui/reauth/oidc`; see
[Federated sign-in](#federated-sign-in-oidc-browser-only--adr-0142)). A directory account's second
factor follows the rule in [Multi-factor authentication](#multi-factor-authentication-totp-wp-14).
It shares the local account's rule, with at least two differences. First, while `[security].require_mfa` is
on, a directory session that proved no factor at sign-in owes an engine factor under either
`require_mfa_scope` value. That includes at least every Kerberos session and an OIDC session minted
while `[auth].oidc_require_mfa_claim` is off. Second, an OIDC sign-in meets its factor at mint on the
identity provider's `amr` or `acr` claim, while `[auth].oidc_require_mfa_claim` is on, the default
(BACKLOG #1144).

`require_mfa` defaults **on** (BACKLOG #187 — secure-by-default, including the loopback bind; the
documented org opt-out is `[security].require_mfa = false` — the `[auth]` spelling of this key is
**rejected at load** and `serve` exits 2 naming the replacement). The exposure gate now guards the **explicit
opt-out**: when the instance is **exposed** (an off-loopback bind, a declared TLS-terminating
proxy (`[api].tls_terminated_upstream`), or a set `[api].trusted_proxies`; vault BACKLOG #2251)
with `require_mfa` *turned off*, `serve` makes the
posture explicit at startup — it **refuses to start** under `[security].enforcement = enforce`, the
default in every environment, and **warns** otherwise or where
`[security].allow_single_factor_admin_when_exposed` is set, mirroring the keyless-store and
open-egress startup gates. So an exposed PHI deployment can't silently run the Administrator interface
single-factor. **`require_mfa` now binds an AD-only deployment's *directory* users too** (BACKLOG
#1144): directory identities used to be exempt under either `require_mfa_scope` value, their factor
delegated to the directory, and they are not any more — a Kerberos session mints MFA-pending and its
holder enrols an engine factor to get past the gate. An earlier revision of this sentence said it
"gates only **local** Administrator accounts"; that was wrong.
Under the shipped `[security] require_mfa_scope = "every_local_account"` it covers **every** account
— the value's name is narrower than its behaviour — every local administrator, any service account, and every
directory principal. A non-interactive bearer-token account becomes MFA-pending and cannot enrol
unattended. **That is a decision a deploying site must make before first start**, and two settings
answer it, each with a limit. Setting the scope to `administrators` frees only a **local** account
that does not hold the Administrator role. The Administrator role stays in scope under either value
(`AuthService._mfa_required_for`), and a directory session that proved no factor stays MFA-pending
under both (`AuthService._unverified_session_owes_factor`). Setting `[security].require_mfa = false`
frees any account that has not enrolled a factor, whatever its role, at the cost of the exposure
gate named earlier in this paragraph: on an exposed instance `serve` refuses to start under
`enforce` unless `allow_single_factor_admin_when_exposed` is set. An account that has enrolled a
factor owes it while it keeps one, under either setting, and an OIDC sign-in meets it while
`[auth].oidc_require_mfa_claim` is on, the default. With `require_mfa` off, or for an account
`require_mfa_scope` leaves out (under `administrators`, any account without the Administrator role,
directory ones included), the holder may remove its last factor. Under `administrators` with
`require_mfa` on, a directory account that does so is still not single-factor: its next Kerberos session stays MFA-pending until it enrols again. Making the account an AD principal is **no
longer** an escape. Nor is the mTLS service-identity plane: a certificate identity is admitted on one route only,
`GET /service/identity`, so it cannot carry a working service account (the mTLS row of the pathway
table below). An operator who opts out at exposure re-enables `[security].require_mfa = true`, or
keeps the instance unexposed: a loopback bind with no proxy declared or trusted (`trusted_proxies`
empty, vault BACKLOG #2251).
[CONFIGURATION.md](CONFIGURATION.md) `[security].require_mfa_scope` is the authority on both
remedies and on why neither AD nor mTLS is a third.

### Administrative-interface defense-in-depth (WP-L3-13, ASVS 8.4.2)

The administrative interface is defended by **multiple independent layers**, not network-location trust
alone:

1. **Source-network allow-list** — `[security].allowed_client_networks` (default `[]` = no
   restriction). When set, a request whose client address falls outside every listed CIDR/host is
   refused **403** (`X-MessageFoundry-Denied: client-network`) — or WebSocket close `1008` — in the
   **outermost** ASGI middleware, before routing, dependencies, the body cap and every auth check, and
   covering `/ui`, the `/ui/static` mount and `/ws/stats`. **Loopback is always allowed**,
   unconditionally, so restricting the console can never lock the box out of its own console.
   `GET /health` is the sole exempt path, and it echoes `observed_client` when the allow-list is in use
   — the one self-service diagnostic a locked-out operator has. Once this list is in use, every
   `[api].trusted_proxies` entry must be a **single host** (bare address, `/32` or `/128`) or the
   config is **refused at load**: any host inside a trusted range could forge its own
   `X-Forwarded-For` and reduce the allow-list to decoration. **Honest limit:** behind an
   **undeclared** proxy or NAT every request in the world resolves to the intermediary and this
   control is **inert**. It does not close that case and must never be documented as if it does — a
   one-shot monoculture tripwire (≥50 observations, all the same loopback address, no proxy declared)
   only *detects* it, surfacing as `client_address_monoculture` on `GET /security/posture`.
2. **Network-location / exposed-gate** — the API binds `127.0.0.1` by default, and a non-loopback
   bind must pass the exposure gate stated once under [Enforcement model](#enforcement-model) (ADR 0002 §0). One layer,
   not the sole factor.
3. **Deny-by-default per-route RBAC** — every admin route asserts an explicit permission over an opaque
   Bearer token; a denial is audited (`require()`, ASVS 8.2.x).
4. **Step-up re-verification** within a short window on every sensitive admin route (`require_step_up`,
   above; ASVS 7.5.3).
5. **A genuine second authentication factor** at that step-up boundary — native TOTP MFA (WP-14) or a
   passkey, so an MFA-enrolled/required admin must have met a second factor, not only re-entered the
   same password. The step-up gate refuses a session that has not. [Step-up re-verification](#step-up-re-verification-on-sensitive-operations-wp-l3-16-asvs-753)
   says what stamps a window, and what an action-bound route still asks inside one.
6. **A contextual-risk signal** — while `[auth].admin_new_ip_step_up` is on (the default), a sensitive admin action
   arriving from a **client IP the session has not verified from** emits an `auth.new_address_reverify_required`
   audit event + an out-of-band notice and **forces a fresh step-up**; a successful `POST /me/reauth`
   from that address re-anchors the session and clears the signal. At least these other legs
   re-anchor too: the password leg of the console's `POST /ui/reauth`, the IdP step-up, next, a
   passkey assertion that completes a factor the session had not yet met, on any session but an
   `oidc` one (vault BACKLOG #2964 item 14), and a
   code at the MFA gate, under *A code at `POST /auth/mfa-verify` re-anchors too*, below, which
   says on which sessions and what budget it draws.
   `POST /me/reauth` refuses an `oidc` session, so the gate's refusal names the IdP leg instead
   (BACKLOG #2158; [Step-up re-verification](#step-up-re-verification-on-sensitive-operations-wp-l3-16-asvs-753) has the rule). Such a session re-anchors only through the IdP step-up:
   a code at `POST /auth/mfa-verify` or `POST /ui/mfa` moves neither its anchor nor its window
   (BACKLOG #2142, ADR 0142 Amendment F).
   The operator's browser starts it at `POST /ui/reauth/oidc`. When the browser's return to
   `GET /ui/oidc/callback` succeeds, that request's address becomes the anchor. The
   audit event + notice fire **once per (session, new address)** between re-verifications, in
   each engine process. A re-verification starts the count over, so an address flagged before it
   is reported again. Between re-verifications one session reports at most **eight** addresses
   (`_NEW_IP_PER_SESSION_MAX` in `auth/service.py`), plus one row carrying `cap_reached` for the
   first address past that, because the check runs on every sensitive request. So a replayed
   token, retrying from one address or alternating between several, is force-stepped-up each time
   but cannot inflate the audit log / notifications (BACKLOG #2159).
   **That bound is per process, and the owner accepted it as one (vault BACKLOG #2951, owner
   ruling 2026-10-16, "Accept, doc only").** The record that enforces it is `_new_ip_seen` on
   `AuthService`. It maps each session's token hash to the addresses already flagged, and it lives
   in one process's memory. Each process that serves the API keeps its own. So with N such
   processes over one store, one session can write **N x 9** rows and notices between
   re-verifications (nine is `_NEW_IP_PER_SESSION_MAX` plus the cap row). A restart empties the record, and each address can be reported again.
   **N x 9 is not a hard ceiling either.** At least two more paths add rows. A token rotation
   without a re-verification moves the record only in the rotating process. The other processes
   start the new token at zero. And past `_NEW_IP_DEDUP_MAX` sessions a process drops
   its oldest entry, whose addresses can then be reported again.
   **Each engine shard serves the API.** `messagefoundry supervise` starts one `serve --shard <id>`
   process per engine shard. `build_shard_specs` in `pipeline/supervisor.py` gives each one its own
   API port, `base_port + i`. `_serve` in `__main__.py` builds the API app with or without
   `--shard`. A cluster node is a plain `serve`, so it serves its own API too.
   The forced step-up never reads the record, so only the rows and notices grow. Every caller of
   `flag_new_client_ip` shares one record per process. At least these call it: the step-up gates
   in `api/security.py`, `refuse_from_new_address` there, and the web console's gates in
   `messagefoundry_webconsole/_auth.py`. So the gates below sit under the same bound.
   Each time `flag_new_client_ip` returns True without writing an
   `auth.new_address_reverify_required` row, it writes one WARNING line: `_first_new_ip_flag`
   answers `repeat` for an address already in the session's flagged set, or `over_cap` for another
   once that set is past the cap. **A per-session throttle on that line was proposed and
   declined:** a per-session WARNING throttle loses records an operator would rely on (vault
   BACKLOG #3773), and log volume is the logging layer's job. That layer does not keep every line:
   at least, a full off-box hand-off queue drops the newest record, and a UDP forward can lose
   datagrams. The decline covers only the WARNING half of vault BACKLOG #3052 item 16. The other
   half, the session read `flag_new_client_ip` makes before each True it returns, stays open.
   **Since vault BACKLOG #2620 the message reads and the paced writes ask too.** Before it, only the
   step-up gates asked. In that shipped code a bearer token replayed from a second address could
   list messages, read a raw body and start or stop connections with no signal, and would have
   done so on a first deployment. Now at least these refuse a request from a new address with the
   step-up answer, 403 + `X-Step-Up-Required: 1`, cleared by `POST /me/reauth` from that address
   (an `oidc` session is pointed at the IdP step-up instead, as item 6 says):
   every `require_phi_read` route (the message list, a message, its raw body, attachments,
   responses and outbound payloads, the dead-letter list, the log tail), the `reveal` reads on the
   monitoring lists, and every `require_paced` write (connection control, approvals, the alert and
   statistics writes, among others). On the console, the `phi=True` arm of `require_ui` and its
   write gate (every non-GET) send the browser to `/ui/reauth`. A PHI page comes back to itself
   afterwards, query included, so a filtered list does not return as a broader read. Its path
   comes back as the browser sent it, still percent-encoded, so an encoded `?` in an id stays in
   the id (vault BACKLOG #3052). At least these GETs land as a write does, below. A path the
   browser would rewrite before it follows the redirect: an encoded `/`, `.` or `\`, a literal
   `\`, a `.` or `..` segment once decoded, or a byte outside ASCII. A query with a byte outside
   ASCII, because the redirect quotes the target as UTF-8 and the byte would come back changed.
   A target that is not a registered page or is too long for `/ui/reauth`. A write lands
   on `/ui`, or on `/ui/account` for a session without `monitoring:read`, because its body cannot
   ride the re-auth. A must-change session is not asked: `/ui/reauth` sends it back to its
   confinement page, so a refusal would loop. These checks run **before** the
   budget their gate charges, so a refusal by them spends none of the holder's PHI-read or
   admin-write quota. The step-up gates still charge the write budget before they ask, so a refusal
   there does. Each check costs one session read per request while the knob is on.
   **An operator whose address changes during a session re-authenticates at the next PHI read or
   write.** A dual-stack client that alternates between its IPv4 and IPv6 addresses, or an IPv6
   privacy address that rotates, asks again at each change. Each re-anchor starts the dedupe over,
   so each change also writes a row and sends a notice.
   **Re-verification is paced, and a correct password is charged like a wrong one.**
   `POST /me/reauth` and the console's `POST /ui/reauth` draw the per-actor ceremony budget
   ([the route-to-limiter map](#route--limiter-map)): by default 10 ceremonies per user in a
   rolling 60 s, sized by `[auth].login_rate_limit_per_ip` and `login_rate_limit_window_seconds`.
   So on a first deployment a client that must re-verify more often than that would spend it.
   While it is spent, a password re-verification through either route would be refused with 429.
   **A code at `POST /auth/mfa-verify` re-anchors too, and it draws a different budget.** On any
   session but an `oidc` one, a correct TOTP or recovery code from the new address re-anchors the
   session there and clears the refusal. That route draws the sign-in window, not the per-actor
   ceremony budget ([the route-to-limiter map](#route--limiter-map) has its row), and it carries the
   sign-in route's other conditions, such as the second-step lock. That window is per address and
   also engine-wide, so moving frequent re-verification onto this route would spend the sign-in
   budget every user shares. The console refusal sends the
   browser to `/ui/reauth` instead, which draws the ceremony budget.
   Until the session re-verifies, its requests from the new address would still get the refusals
   above, so it would read no message and make none of those writes. Where the changing address
   belongs to a reverse proxy, declare that proxy in `[api].trusted_proxies`, so the engine
   compares the address the proxy forwards. Failing that, turning the signal off is the
   [named loosening](SECURITY-LOOSENING.md#authadmin_new_ip_step_up--false--a-new-client-address-mid-session-goes-unchallenged).
   **The base gate (`require`) and `require_monitoring_read` still never ask, deliberately.** The
   JSON monitoring reads ride them, and
   an operator whose address changes behind a NAT pool, or behind a proxy not listed in
   `[api].trusted_proxies`, would otherwise be refused on every poll until a step-up. So a token
   replayed from a new address still reads the non-PHI monitoring routes. It is
   **step-up-forcing only** — it never changes an RBAC allow/deny. **On by default** since BACKLOG #288, and a no-op on a single-host
   loopback bind (loopback addresses `127.0.0.1` and `::1` are treated as the same host, so a
   dual-stack box never spuriously fires). An IPv4-mapped form such as `::ffff:10.0.0.5` compares
   as its IPv4 address, as the sign-in signal's does. The two signals share that folding and no
   baseline. This one compares a request with the address its session was last anchored at; the
   sign-in signal compares a sign-in with the account's known-address record. A factor enrolment
   adds its address when the address is already known or the account has no baseline yet, and
   does not move the anchor: an enrolment proves a new authenticator, not a credential already
   held. A TOTP or recovery code or a passkey on an `oidc` session records its address and leaves
   the anchor where it was (BACKLOG #2142), and so does a passkey on a session that had already
   met its factor (vault BACKLOG #2964 item 14). So an address can be known to the sign-in signal and still new to
   this one, which then asks for a step-up there. Turning it off is a named loosening
   ([SECURITY-LOOSENING.md](SECURITY-LOOSENING.md)).

**Continuous identity verification** underpins all of the above: every HTTP request re-resolves the user
and roles from server-side state. It does not reach every path.
[A revoked privilege reaches the next request](#a-revoked-privilege-reaches-the-next-request-with-exceptions-asvs-832) names where it stops.

**Device security-posture assessment is deployment-delegated**, not built in-process: an attested/managed
admin host and an **mTLS client certificate terminated at the reverse proxy** (WP-15) are the posture
control, consistent with the on-prem, loopback-first deployment model — Python's stdlib `ssl` performs no in-process
device attestation. This is the documented residual for 8.4.2's device-posture clause.

### Field-level (property) authorization (WP-9)

Beyond gating whole *endpoints*, the API gates individual **PHI-bearing properties** within a response,
so a caller can see an object without seeing its patient-identifying fields. The policy is declared in
one place — [`api/field_authz.py`](../messagefoundry/api/field_authz.py) — and enforced by a single
`redact_unauthorized()` helper applied to every returned row, rather than re-implemented inline per
endpoint (where a new endpoint or field could silently leak PHI — the BOPLA risk, ASVS 8.1.2 / 8.2.3).

**The default for a mapped model denies.** Each of the ten response models below is a `PhiGatedModel`
([`api/phi_gate.py`](../messagefoundry/api/phi_gate.py)) that withholds every gated property from JSON
until an authorization decision is recorded on the instance; `redact_unauthorized()` is what records
one, releasing exactly the properties the caller's permissions unlock. A route that never calls it
therefore returns `null` — a functional defect its author sees — rather than the whole model in the
clear. The gate is on JSON serialization, which is every path by which one of these models reaches a
client; a python-mode `model_dump()` stays ungated by design, because the engine composes
`MessageDetail` from a `MessageSummary` dump before any authorization decision exists.

**Read rules — one row per (response object, property).** This table is 1:1 with `PHI_FIELDS`: fifteen
entries over ten response models. Keying on the *object* (not just the property name) is what makes it
mechanically comparable to the map — a CI guard asserts set equality in **both** directions, so the
table can neither omit a row nor invent one.

| Response object | Property | Carries | Unlocked by |
|---|---|---|---|
| `MessageSummary` | `summary` | patient identifiers (MRN / name; order / accession for ORM/ORU) | `messages:view_summary` |
| `MessageSummary` | `error` | handler exception text that can quote field values | `messages:view_summary` |
| `MessageSummary` | `metadata` | the operator/handler-attached user bag (ADR 0081), an EF-3 cipher-encrypted PHI-classified column | `messages:view_summary` |
| `MessageDetail` | `summary` | as above | `messages:view_summary` |
| `MessageDetail` | `error` | as above | `messages:view_summary` |
| `MessageDetail` | `metadata` | as above | `messages:view_summary` |
| `DeadLetterRow` | `summary` | as above | `messages:view_summary` |
| `DeadLetterRow` | `last_error` | disposition/exception text | `messages:view_summary` |
| `OutboxInfo` | `last_error` | disposition/exception text | `messages:view_summary` |
| `EventInfo` | `detail` | per-event disposition text | `messages:view_summary` |
| `CapturedResponseInfo` | `detail` | captured-reply disposition text | `messages:view_summary` |
| `ConnectionEventInfo` | `reason` | scrubbed transport error text, the same `safe_exc` text as `last_error` on a `connection_lost` event | `messages:view_summary` |
| `AlertInstanceInfo` | `reason` | scrubbed alert detail, the same text on a `connection_error` alert | `messages:view_summary` |
| `ConnectionRow` | `error` | why a connection failed to start or was DR-parked; the start failure is `safe_exc` text | `messages:view_summary` |
| `ConnectionMetadata` | `error` | as above, for the one connection the route names | `messages:view_summary` |

`DeadLetterRow` has no `metadata` field, so its absence from the map is correct, not an omission.

**Default and resource attributes.** These are the rules ASVS 8.1.2 asks to be stated outright:

- **An object with no row is returned in full.** `gated_properties()` returns `{}` for an unmapped
  model, `redact_unauthorized()` then returns the object un-copied, and `count_exposed()` contributes
  0 — so an unmapped model is both un-redacted **and invisible to the exposure census**. This
  fail-open default is the single most load-bearing rule in the model, which is why the CI guard below
  detects a new response model rather than only re-checking mapped ones.
- **Matching is on the exact runtime type** (`type(model)`), with **no MRO walk**. That is why
  `MessageDetail` is listed separately even though it subclasses `MessageSummary`: without its own
  rows, its inherited PHI would be returned un-gated.
- **Withholding is whole-value nulling** (`model_copy(update={prop: None})`) — never partial or
  character-level masking.
- `count_exposed()` must be called **after** redaction, so the census reflects what was actually
  returned.

**Whole-body / route-level gates (deliberately not per-property).** These five surfaces are governed by
a coarse route gate instead, and their permission requirements differ:

| Surface | What it returns | Required | Enforced by |
|---|---|---|---|
| `GET /messages/{id}/raw` → `MessageBody.raw` | the full stored body (BACKLOG #2345; the open `GET /messages/{id}` no longer carries it) | `messages:view_raw` | the route's `require_phi_read` gate |
| `GET /messages/{id}/attachments/{id}` | raw attachment bytes | `messages:view_raw` | the route's `require_phi_read` gate |
| `GET /messages/{id}/outbound` → payload | the transformed outbound payload | `messages:view_raw` **+** `messages:view_summary` | the route's `require_phi_read` gate |
| `CapturedResponseInfo.body` | the captured reply body | `messages:view_raw` **+** `messages:view_summary` | an **inline** per-property check at `GET /messages/{id}/responses`, *not* via `PHI_FIELDS` |
| `GET /messages/export` | bulk NDJSON bodies | `messages:export` **+** `messages:view_raw` | `require_step_up` — a second, dedicated bulk capability |

`GET /messages/export` bypasses the response models entirely (a hand-built NDJSON stream), so it never
calls `redact_unauthorized`. It is safe because its line emits only
`id`/`channel_id`/`received_at`/`message_type`/`control_id`/`status`/`raw` — **no map-gated property may
ever be added to that line** without a `PHI_FIELDS`-equivalent gate.

**Where redaction actually runs.** At least eleven read surfaces construct a mapped model, and all of
these redact:
`GET /dead-letters`, `GET /messages`, `GET /messages/search`, `GET /messages/{id}` (the wrapper **and**
each nested `OutboxInfo` / `EventInfo` individually, because the redactor keys on the exact type),
`GET /messages/{id}/responses` (#120), `GET /search/layered`, and the three monitoring reads
`GET /events`, `GET /connections/{name}/events` and `GET /alerts/active`, the connections
dashboard `GET /connections`, and `GET /connections/{name}/metadata` (all BACKLOG #2443). Its `/ws/stats` push redacts the same rows. The four
alert-mutation replies (`ack`, `resolve`, `suspend`, `resume`) redact their `AlertInstanceInfo` too.

**Audit.** At least five of those additionally feed the **coalesced per-actor/hour PHI-summary exposure
census** (`/dead-letters`, `/messages`, `/messages/search`, `/messages/{id}`, and
`/search/layered` since BACKLOG #5523), so a scripted bulk read cannot harvest the patient census
unaudited. At least these do **not** call the coalescer — they write their own dedicated audit rows
instead (`response.read` for `GET /messages/{id}/responses`, a `connection_event_reveal` or `alert_reveal`
row for each per-item reveal on the three monitoring reads, and a `connection_error_reveal` row for
each per-connection reveal on `GET /connections` and `GET /connections/{name}/metadata`; those
five write nothing on a masked load). The census surfaces are audited **only when a
gated property is actually returned** — `count_exposed()` and `count_masked()` are computed
*post*-redaction and the coalescer counts nothing when both are zero, so a display-masked row
counts (vault BACKLOG #1187) — so a fully-redacted list read by a caller without
`messages:view_summary` (a Viewer paging `GET /messages` or `GET /dead-letters`) writes **no audit row
at all**. That is accepted: those reads carry no PHI, and auditing them would let an unprivileged
caller amplify into unbounded `audit_log` growth. `GET /messages/{id}` and `GET /messages/search` write
unconditional dedicated rows (`message_view`, `message_search`) regardless, and so does the body fetch
`GET /messages/{id}/raw` (`message_body_view`, whose detail names the `surface` that asked), as do
`GET /messages/{id}/responses` (`response.read`) and `GET /search/layered` (`preset.layered_search`).
`GET /search/layered` also tries to write its `preset.layered_search` row when it refuses a
stored preset while loading it, naming at least the number of presets layered, the preset id, the
status and the refusal cause, an error class name or `malformed` (BACKLOG #5523). The write is
best effort: a failed write does not change the answer, and it is logged at ERROR. A refusal of
the composed layers writes no such row. A refusal row has `refused` in its detail, which tells it
from a search that ran. A NULL, empty or non-text criteria cell, and a sealed one that opens to an
empty string, are refused by the store itself, which logs a WARNING and writes the
`integrity.preset_tag_failed` row on every store, and on a keyed store raises the
`integrity_drift` alert, as for a moved preset. A sealed criteria cell that a store opened with no
key reads is refused too, as a cell the store's keys cannot open: a 423, with no store row or
alert. The route tries to write its refusal row, and it is written only where the audit chain
accepts it, for example on a store that was always keyless. On a store a key wrote and that is
reopened with no key, the keyed audit chain refuses that row, so the engine's only records of the
cause are the route's rate-limited ERROR lines: the refusal and that it could not audit it. The
API server's access log, where it is kept, also records the 423, without the cause. The store
rate-limits its WARNING, alert and `integrity.preset_tag_failed` row for a repeated refusal, and
the route rate-limits some of its refusal logs, including the failed-write ERROR. These limits are
best effort and held in memory per engine process, and the AlertSink's per-subject re-alert
cooldown applies on top, so the operator may see fewer notifications than refusals.

Once every preset has opened, `GET /search/layered` scans the messages, and a cipher error the
store raises there is a refusal, not a 500 (BACKLOG #5523). On a keyed store the scan leaves out,
rather than raising, at least a message with a cell that fails its tag, is unmarked or is not text,
one corrupt under an in-process key the store holds, and one refused only for a key or key version
the store does not hold. So a 200 does not mean every scanned message opened. With
`[store].allow_unmarked_ciphertext` set, an unmarked cell is scanned instead, with no audit row or
alert. Without that setting,
an unmarked cell is audited as `integrity.message_tag_failed` and raises the cipher's own alert. A
failed tag and a non-text cell are audited so either way, as on any scan, and also raise the
`integrity_drift` alert. A keyless store does not refuse a sealed message cell; it scans the
ciphertext as text.

A cipher error on which the key service gave no verdict answers 503 with `Retry-After`, logged at
WARNING. Its causes include at least a `CipherUnavailableError`, a key-service outage, and a plain
cipher error raised from an `OSError`, such as a TLS failure, or from an `hvac` error other than
Vault's 400, such as a 403. Not every one clears on a retry: a refused certificate or a revoked
policy stays until the key service is fixed. Any other cipher error
answers 423, logged at ERROR; its causes include at least a Vault Transit 400 that is neither the
value's tag nor a key version the store does not hold, which a value written outside the store can
raise. Both log lines give the error's class and its cause's class only, never the error's text,
and each is rate-limited to about one an hour per pair of those classes. The refusal itself writes
no integrity row and raises no alert. The route tries to write its `preset.layered_search` refusal
row for each, best effort as above, with `scan` where a preset id would be and the channel the
presets named. Neither log line names the message. To find the cause, check the key service first,
then run `messagefoundry cipher-audit` with the service's own key settings: it reads back,
read-only, at least the sealed values its login can see in the store's cipher-covered tables, the
messages table's among them, and reports the first failing row of each table column, never a
value. That row may be one the scan leaves out. A key-service failure, or a 413 for an oversize
cell, stops it without naming the row.

**Roles and visibility.** `messages:view_raw` is **not** a superset of `messages:view_summary` —
`Identity.has()` is a flat membership check. The built-in roles happen to grant them nested
(Administrator and Operator hold both; Viewer holds neither, so a Viewer sees the **nine** rows it can
reach — `MessageSummary` × 3, `DeadLetterRow` × 2, `CapturedResponseInfo.detail`,
`ConnectionEventInfo.reason`, `ConnectionRow.error`, `ConnectionMetadata.error` — as `null`, and is
refused `GET /messages/{id}` outright, since that route gates on `messages:view_raw`, which a Viewer
does not hold. The other five rows (`MessageDetail` × 3, `OutboxInfo.last_error`, `EventInfo.detail`)
are reached only by a role holding `view_raw`. A custom role granted `view_raw` **without**
`view_summary` was the reason those rows sit on the `view_summary` tier; minting refuses that role
since vault BACKLOG #1187 (see [Custom roles](#custom-roles-adr-0045)), and the tier stays as a
second line. The fifteenth row,
`AlertInstanceInfo.reason`, is reached only by a role holding `monitoring:diagnose`: of the built-in
roles only Operator and Administrator hold it, and both also hold `view_summary`, so the row is
withheld only from a custom role granted `monitoring:diagnose` without `view_summary`. Deployment,
Coding and Auditor hold neither `view_raw` nor `view_summary`, and reach the `ConnectionEventInfo.reason`,
`ConnectionRow.error` and `ConnectionMetadata.error` rows through `monitoring:read`) — but that is a
**role-policy** convention, not a permission-model guarantee. Since vault BACKLOG #1187 minting
refuses a custom role holding `view_raw` without `view_summary`, and decoding drops `view_raw` from
a stored one, so the split is no longer reachable through a role. The disposition fields still sit
on the `view_summary` tier, so an identity of that shape could not reach exception text even if
both of those lines were bypassed; `tests/test_field_authz_enforcement_sites.py` pins that.

**Not part of this control.** Connection-credential scrubbing (`redacted_settings()` on
`GET /connections/{name}/metadata`) is applied **unconditionally, identically for every role including
Administrator** — a universal secret-scrub, not an authorization tier. `GET /uploads/{file_id}/messages`
returns `index`/`message_type`/`control_id`/`size` only, never a body or a summary, so it is correctly
outside the map.

`ConnectionEventInfo.reason` (`GET /events`, `GET /connections/{name}/events`) and
`AlertInstanceInfo.reason` (`GET /alerts/active`) are free text that [PHI.md](PHI.md) §2 classifies as
***possibly*** PHI-bearing. **Since BACKLOG #2443 both are in the per-property map**, on the
`messages:view_summary` tier, because their routes gate only on a monitoring permission.
`monitoring:read` (the event routes) is held by every built-in role, and the Viewer, Deployment, Coding
and Auditor roles hold it with no PHI permission. `monitoring:diagnose` (the alert route) is held only
by the built-in Operator and Administrator, which both hold `messages:view_summary` too; a custom role
may hold `monitoring:diagnose` without it, and that role is the one the alert gate masks. A holder gets each reason as a fixed `****` until a per-item `reveal=<id>` act, which
needs `messages:view_summary`, charges the PHI-read budget, and is audited. The store also passes
both through `safe_text(reason, limit=200)`, then cipher-encrypts them (PHI.md §2/§7).
`connection_event.reason` is scrubbed by `safe_exc()` at the emit site as well. PHI.md §3's PL-2
block states the bound. The scrubber is not de-identification, which is why the gate exists.
Every other field of the two models stays readable under the route's monitoring permission, and CI
asserts each is on a reviewed non-PHI list.

`ConnectionRow.error` (`GET /connections`) joined the map on the same tier, for the same reason
(BACKLOG #2443, step 4). It says why a connection failed to start or why the DR run-profile parked
it, and the start failure is `safe_exc()` text. A holder of `messages:view_summary` gets `****`
until the `reveal=<connection name>` act, which lifts the error on every row of that name. A name
can be both an inbound and an outbound, so that act can lift two rows. It needs
`messages:view_summary`, charges the PHI-read budget, and writes a `connection_error_reveal` audit
row. A channel-scoped caller that names a connection outside its scope gets 403 and an
`auth.channel_denied` row, as on `GET /connections/{name}/events`, before any PHI-read budget is
spent. The `status` word and the `errored` count stay readable, so an operator can still tell that a
connection failed.

`ConnectionMetadata.error` (`GET /connections/{name}/metadata`) is the same string for the one
connection the path names, gated and masked the same way. Its reveal is `reveal=true`, a flag,
because the path already names the item, as `reveal_errors` does on `GET /messages/{id}`. The scope
check runs first, then the reveal is admitted, charged and audited as `connection_error_reveal`.
Its ungated `fault` field (`failed` or `filtered`) still tells a role without
`messages:view_summary` that the connection is down, as `status` does on the dashboard.
*Corrected 2026-10-01 (BACKLOG #2443 step 4):* this paragraph called that field a known gap. It
said any `monitoring:read` holder got the text whole. The cause was the gate's one shared field
serializer, which typed every field named `metadata` as a string. This model's `metadata` is a
dict. Each model now gets a serializer over its own gated properties only
([`api/phi_gate.py`](../messagefoundry/api/phi_gate.py)). So the dict is untouched and the gap is
closed. The published schema of every other gated model is unchanged.

**Caveat, for embedders only.** An app built in code with `allow_no_auth=True` resolves a caller
reaching a bearer-token gate to the built-in system identity, which holds every role and therefore
every permission, so the per-property gate withholds nothing there. A route that needs a service
still answers 503, at least `/users` and `/audit`. `serve` never builds that app (vault BACKLOG
#2719).

**Assurance — what CI actually asserts.** Three guards, deliberately covering the three distinct ways
this gate can be forgotten (the previous claim here was overstated: the old pinning tests iterate the
*map*, so a new model and a new field on a mapped model both passed them silently):

- **The policy is documented** — `tests/test_security_doc_drift.py` asserts the fifteen-row table above
  equals `PHI_FIELDS` exactly, in **both** directions, permission literal included, plus a
  planted-omission self-test so a reformatted table cannot make the parser silently no-op.
- **The policy is complete** — the same module asserts every response model reachable on a
  message-family route is either mapped or on an explicit, reviewed no-PHI allow-list, and that every
  field of a mapped model is either gated or on a reviewed non-PHI list. So a **new PHI-bearing model**
  *and* a **new PHI field on an already-mapped model** both red CI.
- **The policy is applied** — `tests/test_field_authz_enforcement_sites.py` hits the redaction
  surfaces over HTTP as a caller lacking `messages:view_summary` (a Viewer, plus a `custom:` role
  holding `view_raw` **without** `view_summary` for the detail route, and one holding
  `monitoring:diagnose` without it for the alert list). Minting now refuses that `view_raw` role
  (see [Custom roles](#custom-roles-adr-0045)). So this test lifts the pairing rule alone to reach
  the route tier, as `tests/_role_pairing.py` describes. The test asserts every gated property
  comes back `null`. It also reads each surface as an administrator, and checks two things there
  (vault BACKLOG #2727). The administrator sees a gated value on that surface. And for each
  model, the restricted response holds at least as many objects as the administrator saw carrying
  one. So a surface that returns the restricted caller fewer objects of a model than that now
  fails, where before it passed with nothing checked. That is a count per model. It does not
  match object to object, so a surface that swaps the carrying rows for as many others of the
  same model still passes. A companion assertion checks that an administrator sees all fifteen
  across the surfaces, matched **per model, not per property name**. That distinction is
  load-bearing: keyed on names, `last_error` looked covered by `DeadLetterRow.last_error` on
  `/dead-letters` while `OutboxInfo.last_error` had **zero** coverage, because the only message
  whose outbox row carries a non-null `last_error` is the dead-lettered one and its detail route
  was not in the surface list. It is now, and the coverage assertion is keyed on
  `(model, property)` pairs.
- **The default is fail-closed** — `tests/test_field_authz_fail_closed.py` mounts a PHI-returning
  route that *omits* the `redact_unauthorized` call and asserts the response carries `null` for every
  gated property, each assertion paired with a released positive control. It also pins `PHI_FIELDS`
  against each model's own `phi_gated_properties` in both directions. Class creation refuses a
  gated name outside the reviewed vocabulary, a name that is not a field, a gated field that is
  not `str | None`, and a subclass that ungates a parent's property. It also reads back the
  serializers pydantic collected and refuses a gated name none of them covers. *Corrected
  2026-10-01 (BACKLOG #2443 step 4):* this said class creation refuses a gated name the ONE
  shared serializer does not cover; that serializer is now per model. The enumeration of call sites above keeps the
  *shipped* surfaces honest; this is what makes the route nobody has written yet safe.

**Write side (engine → store).** Exception/disposition text is also scrubbed *before* it is stored: a
Router/Handler is user code that can `raise ValueError(f"...{raw}")`, so every value written to
`messages.error` / `queue.last_error` / `message_events.detail` (and a connector's captured-reply
`detail`) goes through the `safe_exc` / `safe_text` chokepoint
([`redaction.py`](../messagefoundry/redaction.py)) at the wiring runner, the connectors, **and** the store
write methods — so an HL7-shaped fragment can't land in those columns. HL7-shaped content (segment dumps,
≥2-delimiter field runs) is cut while the exception **type** / field **name** is kept; the residual control
for free-text PHI a script invents (e.g. a bare `"DOE^JANE"`) remains the read-side gate above + the "never
put PHI in an exception" convention. That convention binds neither a remote peer, whose captured
reply lands here, nor a library or the runtime, whose exception text can quote a received value
(`int()` does); for what the scrub misses in that text, only the read-side gate and the encryption
below remain
([PHI.md](PHI.md) section 7, *Who the exception-message convention binds*). These columns are also **encrypted at rest on every backend** —
SQLite, Postgres, **and SQL Server** (H4 brought SQL Server to parity; `docs/PHI.md` §3) — as
defense-in-depth around the scrub.

**Write side — N/A by design.** The API exposes **no client-writable PHI properties**: every mutation is
a coarse, separately permission-gated action (`messages:replay` / `messages:resend` / `messages:edit` /
`messages:purge` / `config:deploy` / `connections:control`), not a per-field write. `messages:edit`
(`POST /messages/{id}/edit-resend`) **does** accept a client-supplied body — but it is submitted
**whole** and re-ingressed as a new correlated message, the original staying byte-identical, so it is a
coarse, step-up-gated action *on a message*, not a per-property write *on a stored object*. So there is
no per-property *write* authorization surface today. **Trigger to revisit:** the first endpoint that lets a client write a PHI property (e.g. an
edit/annotation API) — at which point add a writable-property→permission whitelist to `field_authz`
alongside the read map.

### Contextual and environmental security inputs (ASVS 8.1.3 / 8.1.4)

The two sections above define *what* a caller may reach (route → permission) and *which properties*
they see. This one defines the **environmental and contextual attributes** that additionally shape an
access decision — every one consumed at this release, on the control plane **and** the data plane.

**Scope frame.** There are **two independent source-address allow-lists** with the same syntax and the
same matcher, but deliberately different carve-outs. `[security].allowed_client_networks` restricts the
**operator surface** (JSON API + `/ui` + `/ws/stats`) and **never** restricts an ingest listener;
loopback is always allowed there. The per-connection `source_ip_allowlist` restricts **one ingest
listener** and deliberately does **not** inherit the loopback carve-out — an allow-list naming a partner
must not also admit anything running on the local box. **NOTE:** that one is an **`inbound(...)` keyword** (or
the top-level key in a `connections.toml` `[[inbound]]` table); there is **no**
`[inbound].source_ip_allowlist` service setting. `[inbound]` carries only the keys its catalog in
[CONFIGURATION.md](CONFIGURATION.md) lists, and an unrecognized key in a known section is **refused at load** — so
that spelling in `messagefoundry.toml` **fails the start** (`serve` exit 2), naming the section and the
key. It used to be accepted and silently discarded, which left the listener ungated with nothing
reporting a problem; that is the failure mode the refusal exists to remove.

**Action vocabulary (closed set).** Every row below **opens its Action cell** with exactly one of:
**ALLOW** (pass through), **DENY** (403 / 401 / 400 / 409 / refused connection / DIMSE status /
`serve` exit 2), **CONFINE** (identity kept, but the reachable surface is narrowed to one set of
routes), **CHALLENGE** (force a fresh step-up), **THROTTLE** (429), **LOG** (record only, no decision
change). Where one attribute produced two different outcomes, the row is **split** so the mapping stays
one-to-one — that is why the bind/exposure posture occupies two rows and the AD reconciliation four.

**Knob cells are floors.** Table A's **Knob** column names the settings that shape each decision.
Read every cell as *at least these*: the code is the authority, and a knob missing from a cell is a
gap in this document rather than proof the knob does not exist. The floor runs one way. Every
setting a cell does name must really be read by that decision, so a stale entry is a defect and not
slack.

#### Table A — control plane (operator API + web console)

| Attribute | Source of the value | Predicate / threshold | Action | Default | Knob |
|---|---|---|---|---|---|
| Client source network | ASGI `scope["client"][0]` (uvicorn's `ProxyHeadersMiddleware` is the API's single `X-Forwarded-For` trust point; the inbound HTTP listener's own `trusted_proxies`, BACKLOG #5525, keys only that listener's failed-attempt budget) | outside every listed CIDR/host; loopback always allowed; unresolvable address → fail closed | **DENY** 403 (`X-MessageFoundry-Denied: client-network`) / WS close `1008`, pre-routing; rate-limited WARNING; counted on `GET /security/posture`. `GET /health` is the sole exempt path and echoes `observed_client` when the allow-list is in use, so a locked-out operator can self-diagnose the address the engine actually sees | `[]` = no restriction | `[security].allowed_client_networks` |
| Client-address monoculture | the set of distinct observed client addresses | allow-list in use **and** no trusted proxy declared **and** ≥ 50 observations **and** all resolved to the same loopback address | **LOG** — one-shot WARNING + `client_address_monoculture` on `GET /security/posture` | n/a | (derived; no knob) |
| Login attempt rate, per client IP **and** globally | `api.security.client_ip`, which returns the ASGI `scope["client"][0]` the *Client source network* row evaluates; an attempt with no address is counted under the literal `"unknown"` | > 10 attempts per IP (`login_rate_limit_per_ip`), or > 60 across all clients (`login_rate_limit_global`), in a rolling 60 s window (`login_rate_limit_window_seconds`); a refused attempt is not itself counted. How a paid passkey sign-in `POST /ui/login` is counted is stated once, under [WebAuthn passkeys](#webauthn-passkeys-wp-14b-adr-0068), *The combined passkey sign-in* | **THROTTLE** — 429 `too many attempts` with **no** `Retry-After` on the three JSON routes; 429 + a `Retry-After` of the whole sign-in window on `POST /ui/login` and on `POST /ui/login/passkey`, the passkey sign-in's begin leg; a **303** redirect to `/ui/login?e=rate_limited` (no 429, no `Retry-After`) on `GET /ui/sso`, `POST /ui/oidc/start` and `GET /ui/oidc/callback` (a sign-in return; a step-up return draws the ceremony budget, BACKLOG #3374), and on `GET /ui/oidc/start` only when its interstitial is skipped (see the [Route → limiter map](#route--limiter-map)). WARNING-logged, deliberately **not** audited | on, 10 / 60 / 60 s | `[auth].login_rate_limit_enabled` |
| Credential-ceremony rate, per **actor** | `identity.user_id` (**not** an IP); on an IdP step-up's return, which has no session, the user id its staged flow names | > `login_rate_limit_per_ip` (10) ceremonies per actor per 60 s, on each of the actor's keys (the *Credential ceremonies* row of [Business-logic limits](#business-logic-limits-asvs-213) names them); **no** global dimension (`glob=0`, deliberately) | **THROTTLE** 429, logged | on with the row above | *gated by the same* `[auth].login_rate_limit_enabled` |
| Consecutive credential failures on one account | the account's two failure counters (ADR 0197): the **sign-in** counter and the **second-step** counter | ≥ 5 consecutive failures on one counter locks for 15 minutes, with one exception: while the credential in force is engine-generated (set by an administrator's account creation, `POST /users`, and by both resets), sign-in failures are counted and audited but arm no sign-in lock (`lockout_arms`, ADR 0197 Amendment A); a lapsed window restarts the counter; the second-step lock on a local account, and the sign-in lock on a local account holding a discoverable passkey under the configured relying party (BACKLOG #3937), and the sign-in lock on a local account with a TOTP enrolled, unless the engine KNOWS this release refuses that enrolment (at least a marker it refuses, a key under 160 bits, BACKLOG #5340, or no secret; a TOTP it cannot judge still escalates, and a known-refused one escalates too in the races listed under [WebAuthn passkeys](#webauthn-passkeys-wp-14b-adr-0068), BACKLOG #3422), double per cycle up to 24 hours | **DENY** before any verify on the password and second-factor legs, plus an audit row whose name is leg-specific — on the password path the uniform `auth.login_failed` (`bad_credentials`) row every refused sign-in that reaches the engine writes and then `auth.login_locked`, which only `users:manage` reads ([Audit](#audit-1)), `auth.mfa_failed` / `auth.webauthn_failed` with `reason=locked` on at least the TOTP/recovery and assertion legs, and on a directory account's two enrolment legs (the sign-in password path still runs a dummy argon2 verify to keep timing flat). The second-step lock refuses every one of those legs. The sign-in lock has **two** exceptions: it does **not** refuse a combined sign-in, either the password and a TOTP code in one request on a local account with TOTP enrolled, or the password and a passkey assertion in one request on a local account holding a discoverable passkey under the request's relying party ([WebAuthn passkeys](#webauthn-passkeys-wp-14b-adr-0068), ADR 0197 Amendment A wave 2); and it refuses **no** second-factor leg. The Kerberos and OIDC sign-ins also refuse a row under either lock, but only **after** the ticket or token has verified, audited `auth.directory_login_locked` with `reason=locked` (`_directory_login_refusal`, BACKLOG #1638, its own action since #3726); neither leg feeds the counter. The password legs of the post-session re-proofs, `POST /me/reauth` and `POST /me/password` and their console twins `POST /ui/reauth` and `POST /ui/account/password`, **feed** the sign-in counter but are **not** refused by either lock; the IdP step-up of an `oidc` session checks no engine credential and feeds neither counter; each **session** may fail `lockout_threshold` re-proofs (5 by default), and the failure that reaches it revokes that session, audited as `auth.reauth` with `session_revoked=true` or `auth.password_change_failed` with `reason=session_revoked`. A password or code the console refuses at the JSON models' length bounds, at least at `POST /ui/reauth`, `POST /ui/mfa` and the TOTP enrolment confirm `POST /ui/account/mfa/verify`, reaches the service on no leg, so it is not audited and feeds neither counter nor the session's re-proof count, as the JSON route's 422 feeds none (BACKLOG #5398, #5399). Each of those routes measures its code with surrounding space stripped, by length only, and sends that stripped code, so a correct code padded with space still reaches the service | 5 / 15 min | `[auth].lockout_threshold`, `lockout_minutes`, `lockout_max_minutes` |
| New client IP during a session | this request's address vs `session.client` | knob on **and** a session exists, is unrevoked, has an anchor, and the two are not the same host (as [Administrative-interface defense-in-depth](#administrative-interface-defense-in-depth-wp-l3-13-asvs-842) defines it) | **CHALLENGE** — force a fresh step-up on a step-up route, a PHI read (`require_phi_read`, a monitoring `reveal`, the console's `phi=True` pages) or a paced write (`require_paced`, the console's writes), since vault BACKLOG #2620 for the last two; the base gate (`require`) and `require_monitoring_read` never ask, so the JSON monitoring polls are not refused. A first sighting also writes `auth.new_address_reverify_required` + an out-of-band notice, debounced and capped per session as that section states; repeats WARNING-log only. **Never** an RBAC deny | **on**; `false` is a named loosening | `[auth].admin_new_ip_step_up` |
| First-seen sign-in address — sign-in owes no second factor (local leg) | the sign-in's client address vs the account's known-address record (the `known_login_addresses` table, vault BACKLOG #2145): one row per host from which the account finished a sign-in, passed a step-up, or confirmed a factor enrolment, keyed on the account id and deleted with the account. An administrator's password reset or MFA reset, or a `provision-admin` takeover, deletes every address in it (vault BACKLOG #2946, #3849). In the same transaction it writes one marker row stamped at the epoch. No lookback read returns that row, it still counts as a row of any age, and no prune deletes it. Revoking every session clears nothing. These events write a row: a local sign-in that owed no factor, from a known address or with no baseline yet; a directory sign-in that owes nothing more, whatever the verdict except a failed read, so a first-seen address and an account's first sign-in both write (no directory session is seeded, so there is no challenge to skip); a combined sign-in; a second factor proved (a TOTP or recovery code at the MFA gate, or a passkey assertion), whether it finishes a sign-in or is a step-up on a session that has already met its factor; a factor enrolment confirmed, TOTP or passkey, first or later, from a known address or by an account with no baseline yet (not from a first-seen address, because a holder of the password alone may enrol an authenticator, ADR 0197 Amendment A; this only delays such a holder until a code from that authenticator is proved, and the enrolment sends its own notice); and a step-up, by password or at the IdP, by an account that owes no second factor. That test is asked of the account, not of this session. Under `require_mfa` every directory account owes a factor, so no directory step-up by password or at the IdP writes, even one that re-proved the MFA claim. At the sign-in itself a failed record read writes nothing, on either leg. A combined sign-in is the exception, because it proved its second factor from that address. A factor proved afterwards still writes. Nothing is written for a request with no client address. A host compares as one key: an IPv4-mapped form is its IPv4 address, and every loopback form is one host. Only a row seen within the lookback (`_LOGIN_ADDRESS_LOOKBACK_SECONDS` in `auth/service.py`, 90 days) counts as a match, and each write prunes the account's older rows. The no-baseline test reads rows of any age, so an account whose only row came from an enrolment and has aged out is still judged, not failed open. Read through the record's primary key at session mint on the local, Kerberos and OIDC legs, after the first credential verified | no known address seen within the lookback is the same host **and** the account has a baseline: it has finished a sign-in before, or holds a row of any age. With neither, no client address, or a failed read, the signal fails open and writes `auth.login_address_unevaluated` with `reason` `no_baseline`, `unknown_address` or `read_failed` | **CHALLENGE** — `auth.login_new_ip` + an out-of-band `login_new_ip` notice (at most one per account and address per 15 minutes; the audit row is written every time), and the session is minted **without** step-up freshness (`seed_reauth=False`), except a combined sign-in (password and a TOTP code or a passkey assertion in one request, under the conditions of [Step-up re-verification](#step-up-re-verification-on-sensitive-operations-wp-l3-16-asvs-753); ADR 0197 and its Amendment A), which proved the second factor in the same request and is seeded as `verify_mfa` seeds it. **Never** refuses the login. The challenged sign-in does not make its address known, so a second sign-in from it is challenged again; a step-up from that address passes the challenge and records it (vault BACKLOG #2145) | on | (no knob) |
| First-seen sign-in address — sign-in owes a second factor, or any directory sign-in | as the row above | as the row above | **LOG** — the same audit row and notice. A directory sign-in that owes nothing more also records the address, so the next one from it is not reported again; nothing else changes. **Under the shipped `require_mfa` a Kerberos sign-in always owes a factor**, and so does an OIDC one while `oidc_require_mfa_claim` is off. Such a sign-in records nothing; the factor leg that finishes it records the address instead: a TOTP or recovery code, a passkey, or a factor enrolment, under the conditions in the row above. So on this leg, as on the local one, every sign-in is unjudged (`no_baseline`) until one finishes, and a sign-in abandoned at the factor prompt records nothing. Under the same default no directory step-up records an address (see the row above). Such a session is born without step-up freshness anyway. [Step-up re-verification](#step-up-re-verification-on-sensitive-operations-wp-l3-16-asvs-753) says what stamps a window, and what an action-bound route still asks inside one. CORRECTED 2026-11-26 (vault BACKLOG #2964 item 28): this named a user-verified passkey with no condition; the list is replaced by the pointer. A Kerberos or password session steps up with the account password; an `oidc` session steps up at the IdP. Under the shipped `require_mfa` scope (`every_local_account`) this is the path every password-only local sign-in takes. A combined sign-in (password and a TOTP code or a passkey assertion in one request) owes nothing more, so it takes the row above instead and is seeded from any address. **Never** refuses the login (BACKLOG #288) | on | (no knob) |
| Credential recency | age of `session.reauth_at` | `now − reauth_at > step_up_max_age_seconds`, or `reauth_at is None` | **DENY** 403 + `X-Step-Up-Required: 1` (console: 303 → `/ui/reauth`; an `oidc` session's JSON refusal names the IdP leg, see [Step-up re-verification](#step-up-re-verification-on-sensitive-operations-wp-l3-16-asvs-753)) | 300 s | `[auth].step_up_max_age_seconds` |
| Action-bound step-up grant | a single-use grant minted only by a successful step-up, on the **monotonic** clock: `reauth(purpose=…)` for the password or re-bind leg (`POST /me/reauth`, `POST /ui/reauth`), and `complete_oidc_step_up` for an `oidc` session's IdP leg, for the action the operator started from. Never by a sign-in or by `verify_mfa` | no unconsumed grant for this route's action | **DENY** 403 + `X-Step-Up-Required` + `X-Step-Up-Action: <action>`; opting out falls back to the session window, on factor binds and session terminates too ([CONFIGURATION.md](CONFIGURATION.md#auth--authentication--rbac)); what survives the opt-out there is the pending-session refusal in the row below. CORRECTED 2026-11-26 (vault BACKLOG #8391): this read "except on a factor bind or a session terminate" | on | `[auth].require_action_step_up` |
| Binding a NEW second factor, ending sessions, or changing the password | the session's MFA state × the account's existing factors | the action binds a factor (`mfa_enroll`, `mfa_confirm`, `webauthn_enroll`), ends sessions (`session_terminate`, BACKLOG #1951) or changes the password (`POST /me/password` and `/ui/account/password`, BACKLOG #1954) **and** the session has not satisfied its second factor **and**, except for the session-ending actions, the account already holds one of either kind. The session-ending actions (`session_terminate`, `save_ends_own_sessions`, `revoke_all_sessions`) are refused to every pending session, including one with no factor under `[security].require_mfa` (BACKLOG #1149) | **DENY** — the existing factor must be proven first (`POST /auth/mfa-verify`, `/ui/mfa`, or the code/passkey leg of `/ui/reauth`); the password routes answer 403 + `X-MFA-Required` (console: 303 → `/ui/mfa`, except a covered local account whose passkeys are not discoverable and which has no TOTP, which the console sends to the enrolment page). The factor-binding and password refusals do not reach an account with **no** factor, which has nothing to prove: it enrols its first factor from a password-only session, which is what the MFA gate's exemptions are for. Ending sessions is different (BACKLOG #1149, ASVS 7.5.2): `session_terminate`, `save_ends_own_sessions` and `revoke_all_sessions` are refused to a pending session on an account with no factor too, which under `[security].require_mfa` is MFA-pending. No step-up mints it those grants, the JSON terminate routes answer 403 + `X-MFA-Required` with a detail naming enrolment, and the console sends it to the enrolment page. The enrolment that binds its first factor satisfies the session, and the terminate then works. Two other rules still bind such an account. Under `[security].require_mfa` a covered local account's first factor must be TOTP or a discoverable passkey: a passkey whose client reports it is not discoverable is refused at the registration finish, and the password change is refused with `enrol an authenticator app first` until such a factor exists (`FactorEnrolmentRequired`, ADR 0197 Amendment A; console: a 303 to the enrolment page). And a must-change session cannot end its sessions at all, because the must-change confinement does not admit those routes. With the requirement off, such an account changes its password as before. The passkey registration **finish** asks the same rule again (`finish_webauthn_registration`, BACKLOG #3014), because its console route rides the action-less gate: a ceremony staged before the account gained a factor is refused with **400** `this account already has a second factor`, its ceremony ended, audited `auth.mfa_denied`. Both enrolment legs, this finish and the TOTP confirm (`confirm_mfa_enrollment`, whose first ask is its route's gate), ask it once more after the login-to-MFA floor and a directory account's directory lookup. A factor bound on another session during either is refused with a 400 `this account already has a second factor`, audited `auth.mfa_denied`. The TOTP confirm refuses this way only for a passkey, before it spends a step or mints a recovery code; a TOTP enabled meanwhile is left to its enable's compare-and-set, after which the confirm asks the store to end the session and answers it as lost (BACKLOG #2224; when the session can stay live is under "Multi-factor authentication"). On the passkey finish the insert is conditional too: the store asks the same rule inside the insert's own transaction, so a factor bound on another session after that second ask is refused there, with the same 400 and the same `auth.mfa_denied` row, no passkey stored and the session not stamped (BACKLOG #3690 item 1). The server backends lock the account row for that check, as every factor write there does, and the session row after it. SQLite holds its one writer lock instead, which no other writer in the process passes; a write from another process that commits between the check and the insert fails the finish with an error, storing nothing, rather than the 400. The rule is the same one: a session already stamped MFA-verified, including one a sign-in that owed nothing minted stamped, is not refused. The TOTP confirm is still read-then-act: a factor bound after its second ask, for example while it hashes its recovery codes, is not caught (BACKLOG #3061) | on | **no knob** — `require_action_step_up` does not reach it, deliberately |
| MFA state | `session.mfa_verified_at` × factor enrollment × account roles | the rule is **provider-blind** (BACKLOG #1144 — an AD account used to be exempt here, on a delegation the directory never asserted): enrolled → always required, whatever the scope says; un-enrolled → required when the knob is on **and** the scope covers the account — **`every_local_account` by default**, i.e. every account despite the value's narrower name, or the Administrator role only under `administrators`. A directory session that was minted without an engine-verified factor stays MFA-pending while the knob is on, whatever the scope (`AuthService._unverified_session_owes_factor`, the one provider-keyed step) | **DENY** 403 + `X-MFA-Required: 1` on **every** authorized route — an **access gate**, not only a step-up gate; the console twin is a 303 to `/ui/mfa`, with the account and factor-enrolment routes exempt so an un-enrolled user is not stranded. An earlier revision of this row said Administrator-only and step-up-boundary-only; both were wrong | on; scope `every_local_account` | `[security].require_mfa`, `[security].require_mfa_scope` (the `[auth]` spellings are rejected at load) |
| Identity provider — local credential rotation | `identity.auth_provider` | the provider is AD (the credential is the directory's, not the engine's) | **DENY** `POST /me/password` with **400**. Whether the step-up goes to the IdP depends on how the **session** was minted (see [Step-up re-verification](#step-up-re-verification-on-sensitive-operations-wp-l3-16-asvs-753)): an `oidc` session steps up at the IdP and is never asked for a password. Otherwise this attribute picks the leg: for an AD identity, a **live directory re-bind** instead of a local hash compare. Both legs refuse a disabled AD account, because the directory lookup each one runs finds no enabled entry. So a disabled AD account cannot refresh its window **by a step-up**. Nor can it with an engine TOTP or recovery code once the directory reports it disabled: `verify_mfa` asks the directory first, by the row's directory id, and refuses an account the directory does not confirm (BACKLOG #2023) or a row with no directory id (BACKLOG #2027). Its passkey cannot clear the MFA gate either, because the passkey leg asks the same (BACKLOG #2239); see [Step-up re-verification](#step-up-re-verification-on-sensitive-operations-wp-l3-16-asvs-753). The provider does **not** exempt the identity from the engine MFA gate (see the MFA state row): a directory session minted without an engine-verified factor (every Kerberos session, and an OIDC one while `oidc_require_mfa_claim` is off) is refused while `[security].require_mfa` is on, whatever the scope, and with it off is refused only once the account has enrolled a factor. The gate does not fire once the session is MFA-verified: at mint, for an OIDC sign-in whose signed `amr`/`acr` passed the claim gate, or later, once the holder proves the engine factor | n/a | `[auth].ad_enabled` |
| Authentication ambience | how the session was minted | every directory sign-in -- Kerberos by `GET /ui/sso` or `POST /auth/negotiate`, and the OIDC callback -- mints with `seed_reauth=False`, decided inside `_complete_ad_login` rather than by the caller (BACKLOG #1144 step 5) | **CHALLENGE** — the session is born **without** step-up freshness, so a sensitive action forces an explicit credential step-up while the session holds no live window. [Step-up re-verification](#step-up-re-verification-on-sensitive-operations-wp-l3-16-asvs-753) says what stamps a window, and what an action-bound route still asks inside one. CORRECTED 2026-11-26 (vault BACKLOG #2964 item 28): this cell listed the proofs at the MFA gate that let a Kerberos session skip the step-up, naming a user-verified passkey with no condition; the list is replaced by the pointer. An OIDC session's step-up is always the IdP leg (BACKLOG #2142, ADR 0142 Amendment F, a seat decision under owner delegation 2026-10-08, not an owner ruling). This is one of the three signals in this table whose action is a challenge rather than a hard decision. CORRECTED 2026-11-26 (vault BACKLOG #2964 (review of items 19, 26, 28)): this called it the *second* such signal; the table and the honest limits below count three | n/a | (by design) |
| Session age | `created_at` / `last_used_at` / `expires_at` vs wall clock, on **every** request | idle > 30 min; past the absolute expiry (12 h, or a tighter federated cap: the signature-verified `id_token.exp`, or `auth_time + oidc_max_age_seconds`); or a **backward** wall-clock step (NTP step-back, VM snapshot revert) | **DENY** — the session is revoked in the store, then 401. The idle clock is refreshed only by user-driven requests, so a background poll cannot keep a session alive | 30 min / 12 h | `[security].sign_out_after_idle_minutes`, `max_session_hours` (the ADR 0118 homes; `[auth].session_idle_timeout_minutes` / `session_absolute_hours` are the retired aliases), plus `[auth].oidc_session_max_hours` for a tighter federated cap and `[auth].oidc_max_age_seconds` for the IdP-authentication recency cap |
| Account state — disabled | `user.disabled` | the account is disabled | **DENY** — no identity is built on **any** plane | n/a | (no knob — an admin action) |
| Account state — credential rotation pending | `user.must_change_password` | the flag is set | **CONFINE** — every route but the rotation routes, the second-factor step and, for an account that must enrol first, the TOTP enrolment routes is refused (403 JSON / 303 console / hard WS reject). The JSON plane admits `_MUST_CHANGE_EXEMPT_PATHS` (`/auth/logout`, `/auth/me`, `/auth/mfa-verify`, `/me/password`), plus `_ENROL_FIRST_ROUTES` (`POST /me/reauth`, `GET /me/mfa`, `POST /me/mfa/enroll`, `POST /me/mfa/confirm`) while `[security].require_mfa` covers the local account and it has no TOTP; that 403 ends `; enrol an authenticator app first`, or `; verify your second factor first` while the session owes a factor the account already holds (the `X-Password-Change-Next` rule under the `require*()` ladder). The order: an account that owes a factor it has enrolled proves it first. Then a covered account with no TOTP enrols TOTP, because `change_password` refuses it until TOTP is on (ADR 0197 Amendment A). Only then does it rotate. With the requirement off, an account with no factor rotates first | n/a | (no knob — set by an administrator's account creation, the password reset and the factor reset) |
| Account state — temporary credential lapsed | `user.must_change_password` × `user.password_changed_at` | the flag is set **and** more than `[auth].initial_password_expiry_hours` have passed since the credential was set (strictly after the deadline), checked on every presentation of the session | **DENY** — the session is revoked and the request gets the generic refusal of an ended session (401 JSON / 303 to the sign-in page / WS reject), without naming the reason; audited `auth.temp_password_expired` with `"at": "session"`. The sign-in itself is refused at the same deadline, as a wrong password is. See [Admin password reset](#admin-password-reset-wp-l3-12-asvs-646) (BACKLOG #2298) | 72 h | `[auth].initial_password_expiry_hours` |
| Concurrent session count | the user's live session count at login and when a session completes its second factor | count would exceed the cap | **DENY** — this login proceeds; the user's **oldest** session is revoked, ranked by its latest second-factor proof or else its sign-in. While a sign-in still owes a factor it is counted apart, so it never evicts a full session and the user holds at most twice the cap | 5 sessions, `0` = unlimited | `[auth].max_sessions_per_user` |
| Live directory resolvability — probe strikes | a periodic AD probe of principals that still hold sessions | interval floored at 60 s; **2 consecutive** failed passes (`ad_session_recheck_strikes`); ≤ 200 users (`ad_session_recheck_max_users`) probed per pass, least-recently-probed first. Fail-**open** on DC unavailability (an unreachable DC revokes nothing) | **DENY** by revocation, `auth.ad_session_revoked` audited | **300 s** (the shipped default); `0` disables the loop entirely and is a named loosening | `[auth].ad_session_recheck_seconds`, `ad_session_recheck_strikes`, `ad_session_recheck_max_users` |
| Live directory group membership vs. the session's granted roles | the AD groups returned by that same reconciliation probe, mapped through the AD-group→role map | on a **successful (PRESENT)** probe, the mapped role set differs from the account's current roles — a **single** pass, **no** strike accrual (unlike the row above) | **DENY** by revocation of every session for that account (the new roles are persisted first), `auth.ad_session_revoked` with `reason = roles_changed`; charged against the same mass-revoke breaker as an absence | **300 s** (same loop; `0` disables it) | `[auth].ad_session_recheck_seconds` |
| Live directory group membership vs. the session's channel scope | the AD groups returned by that same reconciliation probe, mapped through the AD-group→channel-scope map, decided by `decide_ad_channel_scope` (the function login applies) | on a **successful (PRESENT)** probe, the directory would withdraw the stored scope or drop a channel from it — a **single** pass, **no** strike accrual. A widened scope, an administrator's scope with no mapped group, and an Administrator do not fire. A group ADD can fire: a matching group replaces an administrator's scope, so it narrows one the group does not cover | **DENY** by revocation of every session for that account, `auth.ad_session_revoked` with `reason = scope_changed`. The pass never writes the scope; the next login does (ADR 0198). A principal whose roles also changed is revoked once, under the row above, so it is one count against the mass-revoke breaker | **300 s** (same loop; `0` disables it) | `[auth].ad_session_recheck_seconds` |
| Live directory mass-revoke breaker | the size of one pass's revocation set vs the probed population | the set exceeds **both** `ad_session_revoke_max` (**5**) **and** `ad_session_revoke_max_fraction` (**0.34**) — a second **binary** predicate layered on the three rows above, never a score (see "Directory session reconciliation") | **LOG** — the pass aborts revoking **nothing**, logs at ERROR and writes an `auth.ad_reconcile_aborted` audit row + loud alert | 5 / 0.34 | `[auth].ad_session_revoke_max`, `ad_session_revoke_max_fraction` |
| PHI-read volume, per actor | `identity.user_id` | > 120 reads (`phi_read_rate_limit_per_actor`) per 60 s (`phi_read_rate_limit_window_seconds`); the global dimension `phi_read_rate_limit_global` defaults to `0` = **off** | **THROTTLE** 429 + a `Retry-After` naming the actor's wait (the whole window while `phi_read_rate_limit_global` is spent), charged at **admission** before any store work. WARNING-logged on the JSON API; the `/ui` `phi=True` arm is not (see *The console's refusal differs from the JSON floor's*) | on, 120 / 60 s | `[auth].phi_read_rate_limit_enabled` |
| Monitoring-read volume, per actor | `identity.user_id` | > 600 reads (`monitoring_read_rate_limit_per_actor`) per 60 s (`monitoring_read_rate_limit_window_seconds`) across the six routes *Monitoring-read pacing* names; the global dimension `monitoring_read_rate_limit_global` defaults to `0` = **off** | **THROTTLE** 429 + a `Retry-After` naming the actor's wait (the whole window while `monitoring_read_rate_limit_global` is spent), charged at **admission**. WARNING-logged | on, 600 / 60 s | `[auth].monitoring_read_rate_limit_enabled` |
| Admin-write rate, per actor | `identity.user_id` × request method | **non-GET only**, plus the one read `GET /me/step-up`; > 12 writes (`admin_write_rate_limit_per_actor`) per 15 s (`admin_write_rate_limit_window_seconds`), or a write less than 0.15 s after the actor's last admitted one (`admin_write_min_interval_seconds`, BACKLOG #2301), both provisional human-timing defaults; no global dimension (`glob=0`) | **THROTTLE** 429 + a `Retry-After` naming the actor's wait, the same on the JSON API and on `/ui`. Charged on the JSON API and on `/ui`, which re-applies it. WARNING-logged on the JSON API; the `/ui` refusal is not (see *The console's refusal differs from the JSON floor's*) | on, 12 writes / 15 s | `[auth].admin_write_rate_limit_enabled` |
| Time from sign-in to the second factor | `session.created_at` vs the service's wall clock, while `session.mfa_verified_at` is unset | a TOTP or recovery code (`verify_mfa`), a passkey assertion, or an enrolment (`confirm_mfa_enrollment`, `finish_webauthn_registration`, BACKLOG #2389) that completes an MFA-pending session less than 1 s after the session was minted (`mfa_verify_min_elapsed_seconds`, BACKLOG #2301), a provisional human-timing default; a session whose factor is already satisfied, or that owes none, is not floored | **DENY** with the leg's ordinary failure, which says nothing about timing, though a caller that knows its proof is good, or resubmits it, can tell the floor fired (the answers per leg, and the tells, are under *Two second steps have a time floor too*); audited `auth.mfa_failed` or `auth.webauthn_failed` with `reason=too_early`, and `phase=enroll` on an enrolment, except a code the console refuses at the JSON model's length bound first, at least on `POST /ui/mfa`, `POST /ui/reauth` and `POST /ui/account/mfa/verify`, which never reaches the floor and writes no row, though on `POST /ui/account/mfa/verify` the route's gate runs first, so a pending session on an account that already holds a factor still gets the factor-binding refusal and its `auth.mfa_denied` row (BACKLOG #5398, #5399); no lockout count, no code or challenge spent, though under the default `require_action_step_up` a TOTP enrolment confirm's route has already spent its password step-up | on, 1 s | `[auth].mfa_verify_min_elapsed_seconds` (`0` = off) |
| Time from a federated start to its callback | at least the flow cache's monotonic clock when the flow was staged vs at the callback, and the verified ID token's `auth_time` (sign-in) and `amr` | a step-up callback less than 1 s after its `POST /ui/reauth/oidc` start (`oidc_callback_min_elapsed_seconds`, BACKLOG #2301), a provisional human-timing default; a sign-in callback likewise, **only** when the verified `auth_time` is at or after the flow's start rounded down to the whole second, because an IdP holding a live single sign-on session answers with no human step; on either leg the floor does not apply when a verified `amr` value is in `oidc_callback_floor_exempt_amr` (what an exempted pass records is under *What these floors do not do*) | **DENY** with the leg's ordinary failure: `federated sign-in failed`, audited `auth.login_failed` with `reason=too_early`, or the generic step-up refusal, audited `auth.reauth` with `reason=too_early`. The callback's age runs to the instant the flow cache consumes its flow, so at least the code exchange and the store reads after that consume do not count toward it; work the callback route does before the consume still does (BACKLOG #3221). The step-up is refused before its code is redeemed while `oidc_callback_floor_exempt_amr` is empty. On the sign-in leg, and on the step-up leg with the list set, the refusal waits for the code exchange, so a too-early callback whose exchange fails is refused and audited as that failure, not as `too_early`; on the step-up leg that row carries `callback_floor_deferred` (BACKLOG #3728) | on, 1 s; `oidc_callback_floor_exempt_amr` empty | `[auth].oidc_callback_min_elapsed_seconds` (`0` = off), `[auth].oidc_callback_floor_exempt_amr` |
| Serve-hop security posture | `[security].enforcement` × (`api.is_loopback` **or** `exposure_protected`), via `phi_read_hop_disposition` | disposition is REFUSE — an instance under `enforcement = enforce` whose serve hop is neither loopback, nor on an operator `[api].tls_cert_file`, nor behind a declared TLS-terminating proxy (`exposure_protected`; the minted placeholder does not count). CORRECTED 2026-11-04 (BACKLOG #4636): this read "nor in-process TLS", which the minted placeholder also is. Setting `[security].enforcement = warn` turns the refusal into WARN-and-serve. **No data-class value switches it off**: BACKLOG #1279 deleted that axis | **DENY** 403 (PHI-free message) on every **JSON-API** PHI-read route (`require_phi_read`, plus the step-up bulk routes), **before** any identity work — and on the `/ui` PHI routes through `require_ui`'s `phi=True` arm, **after** identity work, so an unauthenticated visit still gets its login redirect instead of a 403 disclosing the posture (BACKLOG #1738). Two tests, and they pin different things: `test_ui_plane_states_the_phi_read_hop_gap` pins the DISCLOSURE both ways, by comparing this document against the console's call sites — it issues no request and cannot see ordering; the ORDER is pinned by the console suite's `test_the_refusal_lands_after_identity_so_a_visitor_still_gets_the_login_page` | ALLOW on loopback | `[security].enforcement`, `[api].tls_cert_file`, `tls_terminated_upstream` + `trusted_proxies` |
| Bind / exposure posture — refusing arms | `settings.api.host` loopback-ness, `tls_terminated_upstream`, `trusted_proxies`, `settings.api.public_origin`; derived `instance_exposed` (an off-loopback bind, a declared terminator, **or** a set `trusted_proxies`, vault BACKLOG #2251) and `admin_exposed`, plus `ui_exposed` for the `/ui` arms only; `[security].enforcement` | at least: `/ui` exposed without the required origin/TLS declarations; a non-loopback bind with no `[api].tls_cert_file` and no declared terminator, where `enforce` clamps both `--allow-insecure-bind` and `[security].require_encryption_for_remote = false` shut; `admin_exposed` + `enforcing` + `require_mfa` explicitly opted out; a declared terminator with no `[api].tls_cert_file`, as [Plaintext proxy hop](#plaintext-proxy-hop) states; a non-loopback `[api].tls_cert_file` bind without the attestation, as [API revocation gate](#api-revocation-gate) states. CORRECTED 2026-11-04 (BACKLOG #4636): this cell read "neither in-process TLS nor a declared terminator", which counted the minted placeholder as in-process TLS and read as if a terminator could stand in for a certificate off loopback. `serve` has no arm for sign-in off: the settings loader and the settings model refuse `[auth].enabled`, and nothing reads that key (vault BACKLOG #2719, #2825) | **DENY at startup** — `serve` prints an error and exits **2**. The refuse/warn dial is `[security].enforcement` (default `enforce`), **not** `production`: the `/ui`-exposure, plaintext-hop and API revocation arms refuse **unconditionally** (BACKLOG #4636: this read "plaintext-hop-acknowledgement arms" and named no revocation arm), and the `require_mfa` arm refuses on enforcement `enforce` alone — no data-class term narrows it, so `dev` and `staging` are gated exactly as `prod` is — and warns otherwise. `[security].allow_single_factor_admin_when_exposed = true` downgrades that one arm to permitted-but-audited. **`admin_exposed` is `instance_exposed`, and reads no console flag** (BACKLOG #326): the ADR 0143 degrade arms rewrite `settings.api.serve_ui` in place earlier in the same startup, so deriving an exposure decision from it made this arm and the dual-control arm below miss a declared-proxy instance whose console had been degraded or disabled — while the ASVS 11.7.1 arm called that same boot exposed. The same attributes force the session cookie's `Secure` flag + HSTS, and permit WebAuthn `rp_id` derivation from the request URL **only** on a loopback bind with no proxy declared or trusted (`trusted_proxies` empty, BACKLOG #2116) | loopback, nothing declared | `[security].local_access_only`, `listen_address`, `serve_web_console`, `web_console_public_address`, `require_mfa`, `require_encryption_for_remote`, `[api].tls_cert_file`, `tls_terminated_upstream`, `plaintext_upstream_hop_acknowledged`, `trusted_proxies`, `[security].enforcement`, `[security].allow_single_factor_admin_when_exposed`, the `MEFOR_TLS_REVOCATION_ATTESTED` environment variable (API revocation arm) |
| Bind / exposure posture — dual-control arm | `admin_exposed` (= `instance_exposed`: an off-loopback bind, a declared TLS terminator, **or** a set `trusted_proxies` (vault BACKLOG #2251) — never the console flag, BACKLOG #326) × `[approvals].enabled` and `[approvals].operations` | `admin_exposed` **and** either `[approvals].enabled` off, or on with an `[approvals].operations` list that leaves out a default operation or holds none, which `_approvals_loosenings` reads (vault BACKLOG #3474) — high-value actions complete on one caller's authority | **LOG** — a startup **WARNING only, on every instance including production**; `serve` does **not** refuse. The refuse arm is an explicit unresolved owner fork recorded in `__main__.py`, not a shipped control | approvals off | `[approvals].enabled`, `[approvals].operations` |
| Pending federated-login flows, per client IP | the `client_ip` recorded on each staged flow | ≥ **16** pending flows from this address (`DEFAULT_PER_IP_CAP`, no knob), or ≥ `oidc_flow_cache_max` (**512**) engine-wide; 300 s TTL; **reject-when-full, never evict** (evict-oldest would turn a start-leg flood into a login DoS) | **DENY** the start leg — `FlowCacheFullError` → **303** to `/ui/login?e=rate_limited` on the sign-in start, or a **429** that re-renders the step-up page on `POST /ui/reauth/oidc`, whose `begin_oidc_step_up` stages into the same cache; WARNING-logged, deliberately **never** audited so a flood cannot amplify into `audit_log` growth | 16 / 512 / 300 s | `[auth].oidc_flow_cache_max`, `oidc_flow_ttl_seconds` |
| `Sec-Fetch-Mode` on the federated sign-in legs | the browser fetch-metadata header on `GET /ui/sso`, `POST /ui/oidc/start`, `GET /ui/oidc/callback`, and `GET /ui/oidc/start` when its interstitial is skipped, because that GET then runs the POST leg | header **present** and not `navigate` (absent = allowed by this check. On `POST /ui/oidc/start` the `Sec-Fetch-Site` row below runs first and refuses a POST with neither `Sec-Fetch-Site` nor `Origin`, with a 403 and no audit row, BACKLOG #1116, #1124. The skipped-interstitial GET runs that row too, but as a GET: a request with neither header is **not** refused there, under owner rulings R4 and R4b of 2026-09-28). Distinct from the `Sec-Fetch-Site` row below: a different header, a different surface, and `assert_same_origin` deliberately does **not** run on the callback leg, whose `Sec-Fetch-Site` is legitimately cross-site, or same-site when the identity provider is on the console's site, where the `/ui` fetch-metadata row's `Sec-Fetch-User: ?1` demand applies to it (`docs/BROWSER-SUPPORT.md`, *Federated sign-in and form-action*) | **DENY** — 303 → `/ui/login?e=sso_failed`\|`oidc_failed`, plus an **audited** `auth.login_failed` row carrying the closed-set slug `non_navigation_fetch`. Evaluated **after** each leg's limiter, so the audit write is itself rate-bounded: the login limiter, or on a step-up return to the callback the per-user ceremony key (BACKLOG #3374) and, for the row alone, the step-up return audit budget, whose rules control 11 of the [6.1.1 protection set](#the-documented-protection-set-asvs-611) states (BACKLOG #3965) | on | (no knob) |
| Instance environment posture × claimed AI data scope | `[ai].derived_posture()` (from `[ai].environment` and `[security].production_instance`; an unresolved posture defaults to the **strictest** ceiling) re-resolved server-side through `resolve_effective_policy` on every `POST /ai/chat` | the effective mode is not `managed_endpoint`, or the request's `data_scope` exceeds the server-enforced ceiling (the engine-broker MVP enforces `code_only` regardless of what the caller claims) | **DENY** — **409** on the mode mismatch, **403** on scope excess; each audited `ai.assist` with PHI-safe metadata only | `mode = byo`, `data_scope = code_only` | `[ai].mode`, `[ai].data_scope`, `[ai].environment`, `[security].production_instance` |
| Gated operation × requester-vs-approver identity × hold age | the pending-approval record: the operation name, the requesting identity, and the hold's creation time | `[approvals].enabled` **and** the operation is in `[approvals].operations` and has no approved unexpired release; the approver is the requester; the hold is older than `expiry_hours`; the hold is younger than `min_dwell_seconds` | **DENY** the immediate execution — **202** hold + `approval.requested` audit; the same **202** and id + `approval.request_repeated` audit for the same requester's repeat of an open hold; **403** on self-approval; **409** once expired or already decided; **409** + `approval.too_early` audit while younger than the floor (the hold stays pending); **409** + `approval.no_longer_gated` audit once dual control no longer gates the operation (the hold stays pending); **503** + `approval.node_refused` audit for a config reload approved on a cluster node that lost its lease (the hold stays pending, for the leader) | off; `['connection_purge','dead_letter_replay']`; 72 h; 2 s | `[approvals].enabled`, `operations`, `expiry_hours`, `min_dwell_seconds` |
| mTLS client-certificate subject | the subject DN of the loaded CA certificate whose key directly signed the peer certificate, and the peer's qualified subject-RDN / SAN names | exact match of the name under the map entry for that verifying CA's DN (BACKLOG #2237), in a deny-by-default map (empty map = feature off). The same subject from another CA matches nothing. A client-sent intermediate, and two loaded CAs sharing one DN with different keys, name no issuer | **ALLOW** — resolve the mapped account **id** (BACKLOG #2238; never a username, which a rename can hand to another account) to its Identity (RBAC then authorizes); an unknown or disabled account grants none. A directory account is also asked about in the directory on every request and fails closed: anything short of a present, enabled account grants none, and the Identity keeps only the stored roles and channels its current groups still map to. One exception: when none of its groups is in the scope map, a scope an administrator set stays as stored (BACKLOG #2316) | `{}` = off | `[api].tls_client_cert_identities` (requires `tls_client_ca_file`) |
| Operator-listener peer client certificate | the TLS peer certificate presented at the API / `/ui` handshake | `[api].tls_client_ca_file` set (requires `tls_cert_file`) → `ssl.CERT_REQUIRED` plus strict RFC 5280 verify flags (`build_api_ssl_context` in `api/tls.py`); no client certificate, or one not issued by that CA | **DENY** — the TLS handshake fails, so the request never reaches the ASGI stack at all: no middleware runs, no route matches, no identity is resolved, and no 403 body is produced. The failure is logged as a throttled WARNING that names no peer, as [PHI.md section 7, row 7](PHI.md#7-logging--phi-redaction) states (vault BACKLOG #3302) | unset = off (server-only TLS, no peer-certificate decision on the control plane) | `[api].tls_client_ca_file` |
| Declared token class of a federated assertion | the `typ` JOSE header, read from the **unverified** protected header at the key-selection rung, before the signature is checked; and the presence of an `events` claim in the **signature-verified** claim set | `typ` present and — normalised `.strip().lower()` then `application/`-stripped — not `jwt`, so `at+jwt` (RFC 9068 access token), `logout+jwt` and `secevent+jwt` are refused while an **absent** `typ` is allowed (RFC 7519 §5.1 makes the header advisory); or the claim set carries `events`, i.e. an RFC 8417 security event token. Every such token is minted by the **same issuer under the same key**, so no signature or key rung distinguishes it | **DENY** the sign-in — `ClaimsError("wrong_token_type")` at the key-selection rung, `ClaimsError("unexpected_events_claim")` ahead of the nonce compare (a logout token carries no nonce, so a later check would misreport it as a browser-binding failure) | on | (no knob) |
| Critical JOSE header extensions of a federated assertion | the `crit` JOSE header of the `id_token` (RFC 7515 section 4.1.11) | `crit` present in any form, well-formed or malformed: the engine implements no JWS header extension, so no `crit` can name one it processes | **DENY** the sign-in -- `ClaimsError("unsupported_crit")` at the key-selection rung, before the `kid` lookup, so the token spends no JWKS fetch; `verify_compact_jws` and `verify_detached_jws` refuse it too (BACKLOG #6065) | on | (no knob) |
| Federated authentication-context claims (`amr` / `acr`) | the `amr` list / `acr` string of a **signature-verified** `id_token` | `oidc_require_mfa_claim` on **and** neither an `amr` value in `[auth].oidc_mfa_amr_values` (default `["mfa"]`) nor an `acr` in `oidc_required_acr_values` (default `[]`, so the `amr` arm alone decides) | **DENY** the sign-in — `ClaimsError("mfa_claim_missing")`. An IdP **assertion**, never a proof | on, `["mfa"]` / `[]` | `[auth].oidc_require_mfa_claim`, `oidc_mfa_amr_values`, `oidc_required_acr_values` |
| Time since the IdP authentication event | the `auth_time` of a **signature-verified** `id_token`, requested by the `max_age` the engine sends on **every** authorization request (OIDC Core makes `auth_time` REQUIRED once `max_age` is sent) | `auth_time` absent or null; or older than `[auth].oidc_max_age_seconds` (no clock-skew grace on this side, so no session is minted already dead); or further in the future than the clock skew. A conforming IdP re-authenticates only when its own sign-in is older than `max_age`, so single sign-on is untouched for every user inside the window | **DENY** the sign-in — `ClaimsError("auth_time_missing")` / `("auth_time_stale")` (a future value is `issued_in_future`). An accepted sign-in is also capped: the session ends at `auth_time + oidc_max_age_seconds` if that is sooner than `id_token.exp` and the absolute cap. There is **no off switch**: `0` and any value outside the documented range ([CONFIGURATION.md](CONFIGURATION.md)) are refused at load, and omitting the key gives the default. An IdP that does not return `auth_time` refuses **every** federated sign-in. `auth_time` is IdP wall clock, so the bound is only as good as the IdP's clock | 43200 s (12 h) | `[auth].oidc_max_age_seconds` |
| UPN suffix of the federated username claim | the suffix after the FIRST `@` of the username claim | `oidc_username_strip_domain` on (default) **and** the suffix is not in `oidc_allowed_username_domains` (or `[auth].ad_domain`). With stripping **off** the claim is used verbatim and no suffix check runs. Either way the claim selects no account: the bound (issuer, sub) pair does (ADR 0184) | **DENY** the sign-in — `ClaimsError("username_domain_not_allowed")` | on | `[auth].oidc_allowed_username_domains`, `oidc_username_strip_domain` |
| Browser `Origin` at the WebSocket handshake | the `Origin` header on the `/ws/stats` upgrade | absent (a native client) → allowed onto the header-token path. Present, with the web console mounted → an `Origin` matching ours goes to the session-cookie path (the match rule is in the WebSocket note under the gate table). Any other `Origin` goes to the header-token path. So does a matching one whose cookie yields no identity. There it must be an exact member of `ws_allowed_origins`, whose default `[]` rejects **every** browser Origin | **DENY** before `accept()`, so the route never runs | `[]` | `[api].ws_allowed_origins`, `[security].web_console_public_address` |
| Cross-site request signal on a `/ui` state change | `Sec-Fetch-Site` (preferred) else `Origin` vs our own origin (`settings.api.public_origin` is authoritative when set; `Host` is the fallback, except on a loopback bind with `trusted_proxies` set, where there is none and no `Origin` matches, BACKLOG #2217) | `Sec-Fetch-Site` ∈ {cross-site, same-site}, on any method. Or a non-matching `Origin`, on any method, where no `Sec-Fetch-Site` line has settled the request. A **write** that names no provenance the check recognises also fails closed (BACKLOG #1116, #1124). That is at least a write with **neither header present**, and a write whose `Sec-Fetch-Site` is a non-empty value other than the four the Fetch Metadata standard defines. A GET is not held to that fail-closed part. The rule for one line of each header, by method, is the table in the `assert_same_origin` docstring (`messagefoundry_webconsole/_auth.py`), which also names what the table does not cover. A test drives the function over every row of that table, on the `Host`-fallback posture, and the rule is not restated here | **DENY** 403 — defence-in-depth over the `SameSite=Strict` cookie, deliberately token-free. The CSP report sink `POST /ui/csp-report` reads `Sec-Fetch-Site` only and still accepts a request with neither. The neither-header refusal is for writes. The sign-in GETs deliberately not blocked for missing fetch metadata, under owner rulings R4 and R4b of 2026-09-28, are listed once, in the `Origin` row of `docs/BROWSER-SUPPORT.md`, which a test holds to the GET routes that `routes/sso.py` and `routes/oidc.py` register | on | `[security].web_console_public_address` |
| Fetch metadata on **every** `/ui` request, including the `/ui/static` mount | `Sec-Fetch-Site` / `-Mode` / `-Dest` / `-User`, read as ASGI middleware (`_security.UiFetchMetadataMiddleware`) rather than as a route dependency — a Starlette `Mount` runs no dependencies, so the asset tier is the one surface the row above cannot reach | `Sec-Fetch-Site` ∈ {cross-site, same-site}, **unless** the request is a safe top-level navigation: `Sec-Fetch-Mode: navigate` **and** method GET/HEAD **and** `Sec-Fetch-Dest: document` (an **allowlist** — `iframe`/`frame`/`object`/`embed` and an omitted destination are all framing or evasion) **and**, for `same-site` only, `Sec-Fetch-User: ?1`. Only the `same-site` half demands user activation, because `SameSite` keys on the site and a site ignores the port: on the loopback default `http://127.0.0.1:9999` is same-site, so its scripted `window.open` arrives **with the session cookie**, which a cross-site page cannot manage. Cross-site is deliberately **not** asked for `?1` — the IdP's redirect back to the OIDC callback is a server-driven 302 with no user activation once the IdP session is established. An **absent** `Sec-Fetch-Site` is ALLOWED and every rule here is reached only after it has arrived, so a non-browser client (the shipped Windows tray's own liveness `GET /ui` sends no headers at all) is wholly unaffected; failing closed there is a browser-support decision rather than a hardening pass, and is tracked with its measured cost on **BACKLOG #1122**. Also refused, before any of the above, on every method and path: `Sec-Fetch-Site` lines that carry different values, which the route-level check refuses too (vault BACKLOG #3316) | **DENY** 403, **never 404** (`tray/probe.py` reads 404 as console-DISABLED and every other status as ENABLED) | on | (no knob) |

#### Table B — data plane (ingest listeners)

**One cleartext off-loopback listener fails the whole build check, and only itself at start (vault
BACKLOG #2622 item 1).** The MLLP, DICOM, raw TCP and HTTP listener exposure gates run in two places. At
listener start, a refusal isolates that one listener and the rest of the graph comes up (ADR 0031).
At build check, the same refusal fails the whole config. That covers `messagefoundry check`, a
reload or dry-run reload, promote, a connection edit, a DR activation
and a cluster follower's convergence reload. A follower whose own settings refuse the graph would
keep its old graph, log the refusal and retry each interval. It would also write a
`config_reload_failed` audit row under `system:cluster-convergence` (vault BACKLOG #3109).
The build check runs the gates only on a listener the engine would bind: deployed and `auto_start`.
On a running engine it also skips one the DR run-profile parks, and it gates one an operator
started. It gates an `auto_start` listener outside its schedule window, because the scheduler binds
it when the window opens. It does not gate an operator-started `auto_start = false` listener outside
its window: the reload leaves it unbound and the scheduler never starts it. So `deployed = false`, or `auto_start = false` with the listener stopped, lets those
paths through while the listener stays unbound. An operator start of an `auto_start = false`
listener meets the same refusal. A `deployed = false` listener cannot be started: that start
raises `NotDeployedError`. The reload that deploys it meets the refusal if the engine would then
bind it. Otherwise its first start does. The refusal text names the listener and both settings.
The HTTP intake-authentication start gate (ADR 0154 D7) is not filtered this way: it still runs
at build check on every deployed HTTP listener.

The per-connection `source_ip_allowlist` is enforced on **five** listener types, all at **accept**: the four
stream listeners (MLLP, TCP, X12, HTTP) and the DICOM C-STORE SCP. The SCP closes a non-allowlisted
peer's connection before any TLS handshake and before any association forms, so that peer sends no
object. Its C-STORE handler checks the list a second time, before any durable commit, as a backstop.
**CORRECTED 2026-10-03:** this said the SCP checked the list only inside the C-STORE handler, after the
association and the object, so such a peer could still associate and send. That stopped being true
with vault BACKLOG #2583.
`None`/empty
permits everyone; when set, the peer's IP must fall inside one listed IP or CIDR entry, a peer with **no
resolvable IP is denied** (fail closed), and an IPv4-mapped IPv6 peer on a dual-stack socket also
matches a plain IPv4 entry. Entries are validated at wiring time and the setting is legal only on a
listen source. The refusal action differs materially per listener, so each has its own row.

| Listener | Attribute | Predicate | Action |
|---|---|---|---|
| **MLLP** | peer socket address (`writer.get_extra_info('peername')`) | not in `source_ip_allowlist` | **DENY** — connection refused + WARNING log + a `peer_not_allowlisted` connection event; the refusal does **not** consume a `max_connections` slot |
| **TCP** | peer socket address | not in `source_ip_allowlist` | **DENY** — as MLLP (refuse, log, `peer_not_allowlisted` event) |
| **X12** | peer socket address | not in `source_ip_allowlist` | **DENY** — as MLLP (refuse, log, `peer_not_allowlisted` event); BACKLOG #1665 |
| **HTTP** | peer socket address | not in `source_ip_allowlist` | **DENY** — a real `403 {"error":"forbidden"}` is written to the peer, then close; WARNING log + `peer_not_allowlisted` event. With `tls = true`, on every event loop, the check runs before the handshake, so the socket is closed with no answer and no TLS byte (BACKLOG #2479) |
| **DICOM C-STORE SCP** | peer socket address at accept; `event.assoc.requestor.address` in the C-STORE backstop | not in `source_ip_allowlist` | **DENY** — the connection is closed at accept, before any TLS handshake or association; WARNING log naming the peer IP, at most one line per address per 60 s and at most 20 addresses per 60 s in all; **no connection event**. The backstop answers DIMSE status **`0x0124` (Not Authorized)** **before any durable commit** and logs each refusal with the calling AE; [DICOM.md](DICOM.md) section 3 says why a sender should not see it |
| **MLLP / HTTP / DICOM** — peer client certificate | the TLS peer certificate presented at handshake | `tls = true` **and** `tls_ca_file` set → `ssl.CERT_REQUIRED` plus strict RFC 5280 verify flags; no client certificate, or one not issued by that CA | **DENY** — the TLS handshake fails. On MLLP and HTTP, on every loop, the allow-list and both connection caps run BEFORE the handshake (BACKLOG #1606, #2479), and on HTTP so does the per-address handshake budget `max_handshakes_per_host`, which counts the socket until its handshake ends (vault BACKLOG #4888). MLLP has no handshake budget. The failed handshake opens no session, so the only connection event is a throttled `tls_handshake_failed`, which [PHI.md section 7, row 7](PHI.md#7-logging--phi-redaction) describes (vault BACKLOG #2613, #3302). The DICOM SCP accepts the connection first, checks its allow-list, and only then runs the handshake, so a peer outside the list is refused before any handshake; a failed handshake writes **no** connection event there either. The SCP counts it and logs a throttled WARNING naming the peer instead, as [PHI.md section 7, row 7](PHI.md#7-logging--phi-redaction) states (vault BACKLOG #3784). `tls_ca_file` unset → server-only TLS and no peer-certificate decision. TCP and X12 have no inbound TLS at this release |
| **MLLP** — expected sender (`tls_client_subjects`, BACKLOG #4907) | the verified client certificate's qualified `SAN:<type>:` / `CN:` names, read after the handshake | `tls_client_subjects` is set and none of the certificate's names is listed under the loaded `tls_ca_file` CA whose key signed the leaf; matched exactly and case-sensitively, through the matcher the HTTP row below uses, so a second CA in `tls_ca_file` issuing a listed name is refused. With `tls_client_subjects` set, the issuer map's start checks in the HTTP intake row below apply to `tls_ca_file`, so the start is refused when the CA certificates the map reads are not the ones the TLS library loaded, which that row matches by identity, while certificates that are not CAs are compared only by count. That row's rules for a loaded certificate that is not a CA apply too. Unset by default, and then a verified certificate from any loaded CA is admitted as any sender | **DENY** — each message the connection's first read completes is recorded as an `ERROR` row, then answered `AR` with MSA-3 `sender not permitted` on an HL7 v2 inbound that acknowledges, and the connection closes; on any other inbound it closes with nothing written. If a row cannot be written no `AR` is sent: an HL7 inbound that replies sends the handler-fault `AE`, and any other inbound closes with nothing written and no row. The row's reason, the reply and the WARNING log line (throttled per address) carry no certificate field. Each refusal is audited `intake.auth_subject_denied` with an `auth_subject_denied` connection event, and charged to the HTTP listener's failed-attempt budget at the `Http()` defaults, with no setting of its own; an address that has spent its own budget is closed unread before its certificate is compared, and the global budget closes only a sender whose certificate the compare has refused, never a listed one; each close is audited `intake.auth_rate_limited`. TLS renegotiation is refused on this listener. [CONNECTIONS.md](CONNECTIONS.md#expected-senders-tls_client_subjects) states the design |
| **HTTP** — intake authentication (`intake_auth`, ADR 0154 D6) | the credential a peer presents: the `intake_api_key_header` header (default `x-api-key`) under `api_key`, `Authorization: Bearer` under `bearer`, or the verified client certificate's `CN:` / `SAN:` names under `mtls_subject` | `intake_auth` is not `none` and the key or token is missing or wrong, or the certificate's names are not in `intake_client_subjects` under the loaded `tls_ca_file` CA whose key signed it (vault BACKLOG #2287; the refusals include at least these, and the list is not complete: a listed name is refused when the loaded CA that signed the leaf is not the one the name is listed under, and a leaf signed by an intermediate the client sends is refused unless that intermediate is itself loaded in `tls_ca_file` and the name is listed under it; no certificate is admitted under a DN that `tls_ca_file` holds under two different keys, each on a CA or on a self-signed certificate that is not a CA, as during a key rollover, and the listener warns about that at start. **The issuer map's start checks.** They run only where an identity map is configured, at least here under `intake_auth = "mtls_subject"`, on an MLLP inbound with `tls_client_subjects`, and on the API with `[api].tls_client_ca_file` and `[api].tls_client_cert_identities` both set. A certificate block that cannot be parsed refuses the start. The CA certificates the map reads are compared, by identity, with the set the TLS library loaded, and any mismatch refuses the start. Every other certificate the map reads must load as no CA in a scratch context holding only those, or the start is refused. Those are compared with what the TLS library loaded only by count, which must lie between the distinct ones read and every copy read, or the start is refused. A certificate that is not a CA names as issuer only a leaf identical to it, and only when it signs itself. One that does not sign itself is named for no leaf and makes no DN ambiguous; the start warns when any certificate the map reads that is not a CA has a loaded CA's subject, ASCII case and white space folded, since OpenSSL may take it as the issuer of a client that CA issued and then refuse that client. When that certificate has no key identifier, or the CA's own, the warning says every client of that CA may be refused. It says the same when `cryptography` cannot read the CA's extensions, and adds that the map then cannot tell whether the CA itself is the cause, as a CA strict verification refuses would be, and, for a certificate with a key identifier, which clients carry an authority key identifier that rules it out, and says to check the CA too. When the CA's own version and extensions show a fault for which strict verification refuses it as a CA, the warning names the CA and each fault found as the cause instead, whatever key identifier the namesake has, in one warning per CA. The faults it reads include at least a version-1 CA, with or without extensions, and a version-3 CA with no basic constraints, basic constraints that are not critical, no key usage, no subject key identifier, a critical subject or authority key identifier, or, when it is not self-signed, no authority key identifier or one carrying no key identifier, which strict verification requires once the CA's issuer is loaded; whether it is self-signed is read by name, by a model of OpenSSL's name comparison: ASCII case and ASCII white space folded, a one-byte text type such as a T61String read as Latin-1, and the string type ignored only for text types. Each of those was measured against OpenSSL 3.5.7 for at least one pair of names, at least including a T61String holding UTF-8 bytes against a UTF8String of the same letters, which OpenSSL reads as two names (error 2). It is a model, not OpenSSL's own comparison, so it may still differ from OpenSSL in ways not measured. It reads names only, and OpenSSL's own self-signed read does not stop there: at least a root whose names match but whose authority key identifier names another serial number reads as self-signed here, with no fault named, while strict verification refuses a version-3 and a version-1 client through it (measured on OpenSSL 3.5.7, `test_a_root_whose_authority_key_identifier_names_another_serial_is_measured` in `tests/test_inbound_http_intake_issuer.py`). For a CA whose issuer name `cryptography` cannot read, only those two authority key identifier faults go unread; when no other fault is found, the warning, in whichever wording the namesake's key identifier gives, adds that the issuer name cannot be read, so the map cannot tell whether the CA is self-signed, that strict verification refuses every client through it if it is not, with its issuer loaded or not (without it no chain is found, and with it the CA needs an authority key identifier carrying a key identifier, which it lacks), and to check the CA too (measured on OpenSSL 3.5.7, for a version-3 and a version-1 client; the cases measured are listed once, in `test_what_a_ca_whose_issuer_cannot_be_read_does_to_its_clients_is_measured` in `tests/test_inbound_http_intake_issuer.py`). Where an engine defect, such as an installed `cryptography` that no longer exposes a name's string types, stops the names being compared, it says the engine cannot compare them instead. With no basic constraints it names only that fault, since OpenSSL then refuses the CA as invalid before its other checks. The list is not complete, and the warning says "at least". At least the API, HTTP and MLLP contexts that build the map verify strictly, and strict verification refuses every client whose chain runs through such a CA, with or without the namesake (each fault measured on OpenSSL 3.5.7, for a version-3 and a version-1 client, with the CA alone or, for one that is not self-signed, beside its issuer; the warning says it was measured there). So the warning says to re-issue the CA with the same subject and key as a version-3 CA with at least critical basic constraints `CA:TRUE`, key usage `keyCertSign`, and `cRLSign` too where the hop checks a CRL that CA signs, a subject key identifier equal to the key identifier its client certificates' authority key identifiers carry and, unless it is self-signed, an authority key identifier carrying its issuer's subject key identifier, neither critical, and that a client certificate whose authority key identifier names the CA's issuer and serial number, or another key identifier, must then be re-issued too; or to remove the CA if it is not needed; and, while the CA stays loaded, to remove the namesake or re-issue it under another subject. A CA strict verification refuses for a reason the check does not read, such as a missing issuer, gets the namesake wording instead. Where none of those faults is found, one with a key identifier other than the CA's is ruled out for a client whose authority key identifier names the CA's key, but not for a client with no authority key identifier, and strict verification accepts such a client when it is version 1, which has no extensions: on OpenSSL 3.5.7 a listener refused one in at least one listing order. Its warning names those clients. A warning changes no allow, deny or refusal). **The default is `intake_auth = "none"`, which checks no credential: a default HTTP inbound admits any peer the rows above admit.** Under `api_key` / `bearer`, `GET`/`HEAD` probes are inside the check unless `intake_auth_health = "allow"`. Under `mtls_subject` the certificate is checked at accept, before the method is known, so no probe is exempt. A peer with no certificate from `tls_ca_file` never reaches this row: it fails the handshake in the peer-client-certificate row above | **DENY** — `401` for a missing or wrong key or token (read before any body byte), `400` for a credential header sent more than once, even with identical copies, and with `_` read as `-` in the header name, since the engine would keep the last copy while a front end may read the first (BACKLOG #2051; refused before any comparison, charged to the failed-attempt budget and audited `intake.auth_failed`), `403` for a verified certificate whose subject is not listed under the loaded CA that signed it, or that the TLS library cannot render or decode, such as a SAN whose bytes are not valid text (BACKLOG #6627 item 2); nothing is committed. Audited `intake.auth_failed` / `intake.auth_subject_denied`, plus a connection event. Under `mtls_subject` TLS renegotiation is refused on the listener, so a TLS 1.2 client cannot present another certificate after the check at accept |
| **HTTP** — intake failed-attempt budget (ADR 0154 D6) | the peer address (an IPv6 peer by its `/64`, with the exceptions [CONNECTIONS.md](CONNECTIONS.md) names), or under `api_key` and `bearer` behind a proxy listed in `trusted_proxies` the client address that proxy forwards (BACKLOG #5525; [CONNECTIONS.md](CONNECTIONS.md) has the walk), and the listener's failed-attempt count across all peers | the peer has spent `intake_auth_rate_limit` failed attempts in the window, or all peers together have spent `intake_auth_rate_limit_global` (defaults and the `0`/`None` off switch in [CONNECTIONS.md](CONNECTIONS.md)). Under `api_key` and `bearer`, a peer that authenticated inside the window is exempt from the global budget, so a flood cannot lock out a working partner, with one limit: the record of authenticated peers holds at most 10,000 entries, and while it is full of peers still inside their window the oldest is evicted to record a peer that authenticates, so the evicted peer can get a 429 while the global budget stays spent, because that budget is read before its credential; it is recorded again on its next successful authentication (BACKLOG #6774). Under `mtls_subject` the listener reads the peer's own budget before the certificate and the global budget only once the certificate is refused, as the MLLP row above does, so the global budget never refuses a listed certificate, and a listed partner is not recorded (BACKLOG #6627 item 3). Counted in-process, so each engine shard keeps its own count | **THROTTLE** — `429` + `Retry-After: 60`; audited `intake.auth_rate_limited`. Under `api_key` and `bearer` it comes before any credential is compared; under `mtls_subject` the peer's own budget comes before the certificate is read and the global budget after it is refused. A successful authentication never spends budget |
| **HTTP** — peer-control start gate (ADR 0154 D7) | the listener's bind host × the presence of an **effective** peer control | non-loopback bind, `[security].enforcement = enforce` (the default), and **no** effective peer control: `intake_auth` is `none`, and `source_ip_allowlist` is unset or fails the allow-list rule, which judges each entry against a prefix floor, an IPv6 entry also by the IPv4 addresses it can carry, and the whole list against a cap that caps the IPv4 address count that `ALLOWLIST_RULE_TEXT` in netaddr.py defines, which is not every address the list admits, and which counts one host more than once when the list names it under more than one range it counts apart, at least both as IPv4 and under NAT64 or 6to4, so the cap refuses more than the hosts admitted alone would. Under that rule `0.0.0.0/0` does not count, as it is wider than the floor. The rule is stated once, as `ALLOWLIST_RULE_TEXT` in [netaddr.py](../messagefoundry/netaddr.py) (vault BACKLOG #2622, #5393). `tls` + `tls_ca_file` alone does not count either, because it binds no subject | **DENY at start** (`WiringError`); the connection degrades per ADR 0031 startup fault isolation. Loopback binds are exempt |
| **HTTP** — peer-control start gate, not enforcing | as the row above | the same listener shape, with `[security].enforcement` at any level other than `enforce` | **LOG** — the listener starts and a WARNING names the missing control |
| **DICOM** — calling AE | the requesting AE's Calling AE Title, at **association negotiation** | `calling_ae_allowlist` set and the title is not in it | **DENY** — the association is rejected by pynetdicom before any C-STORE callback runs (`ae.require_calling_aet`). `None` = any AE the peer-IP allow-list admits |
| **DICOM** — called AE | the AE Title the peer addressed the association to | not this engine's own `ae_title` | **DENY** at negotiation (`ae.require_called_aet`); **default `require_called_ae_title = true`** |
| **DICOM** — peer-control construction gate | the SCP's bind host × the presence of a **verifiable** peer control | non-loopback bind with **neither** `source_ip_allowlist` (an `inbound(...)` keyword — for a DICOM SCP the ONLY surface, since `DICOM()` is not authorable in `connections.toml`) **nor** mTLS (`tls` + `tls_ca_file` → `CERT_REQUIRED`). **NOTE:** `calling_ae_allowlist` does **not** satisfy this gate alone (BACKLOG #316): an AE Title is caller-asserted with no cryptographic binding, so it is still enforced as a filter but must be **paired** with one of the two above. `source_ip_allowlist` counts only when it meets the allow-list rule the HTTP row above links to, applied by the same function, so `0.0.0.0/0` does not count (vault BACKLOG #2622, #5393). mTLS still counts by presence, with no client-subject binding | **DENY at construction** (ValueError). The connection degrades per ADR 0031 startup fault isolation and the fault surfaces under `messagefoundry check` / dry-run. Loopback hosts are exempt |

> **Telemetry honesty.** The `peer_not_allowlisted` connection event is durable when the connection's
> `capture_connection_errors` is `true`, **or is unset (`None`, the default) and the
> `[diagnostics].connection_events` master switch is on — which it is by default**. So on a default
> deployment MLLP, TCP, X12 and HTTP allow-list refusals **do** write a `connection_event` store row
> (never an audit row); DICOM emits no connection event at any setting and is log-only. The emit is
> fail-soft: a capture failure can never raise into the accept path.

> **Adjacent, and deliberately not a row above.** `[egress].allowed_db` / `allowed_http` / `allowed_tcp`
> gate where the **engine may connect out** (an inbound DATABASE source's server, a Handler's read-only
> `db_lookup` / `fhir_lookup`, an outbound destination's host), keyed on the **target** host — not on any
> consumer characteristic. `[security].block_unlisted_outbound` makes an empty list a refusal rather than
> "unrestricted". They are authorization decisions, but not *consumer* authorization, so they are named
> here rather than tabulated. **An unset switch is not the permissive case**: the `[security]` and
> `[egress]` sections of [CONFIGURATION.md](CONFIGURATION.md) are the authority on what an
> unconfigured instance does.

#### How factors are graded (ASVS 8.1.4)

**This is the design, stated explicitly rather than left implied: every contextual signal above is a
binary predicate mapped to exactly one fixed action from the six-value vocabulary.** There is **no
composite risk score, no attribute weighting, and no graduated threshold ladder** anywhere in the
product. A signal either fires or it does not; when it fires, its action is the one named in its row —
and each row's Action cell opens with its one vocabulary word, so "the action" is never a judgement
call. Where a mechanism produces N outcomes it is **N rows**, each with its own predicate: the AD
reconciliation splits into a probe-strike DENY, a role-drift DENY and a mass-revoke-breaker LOG (the
role-drift arm revokes on a **single** pass, with no strike accrual), and the startup bind
posture splits into the arms that refuse (exit 2) and the dual-control arm that only warns. The
breaker's second predicate is itself binary (a threshold **pair**, both of which must be exceeded) —
still not a score.

The honest limits of that model, one sentence each:

- **Three** contextual signals are a CHALLENGE rather than a hard decision: the new-client-IP signal,
  the first-seen sign-in address on a sign-in that owes no factor, and the authentication ambience of an SSO/OIDC-minted
  session (born without step-up freshness, so a sensitive action forces one while the session holds
  no live window; [Step-up re-verification](#step-up-re-verification-on-sensitive-operations-wp-l3-16-asvs-753) says what
  stamps a window, and what an action-bound route still asks inside one). CORRECTED 2026-11-26
  (vault BACKLOG #2964 item 28): this bullet listed the proofs at the MFA gate that let a Kerberos
  session skip the step-up, naming a user-verified passkey with no condition; the list is
  replaced by the pointer.
- The new-client-IP signal is **on by default** (BACKLOG #288), but it cannot fire on a single-host
  loopback session, because `127.0.0.1` and `::1` are folded into one host.
- The first-seen sign-in address has **one** input, the source address. It fails open on an
  account's first sign-in and on a missing address, and on a directory login it adds only the audit
  row, the notice and, once nothing more is owed, the address to the record, because that session
  is already born without freshness. Under the shipped `require_mfa` a Kerberos sign-in always
  owes a factor, so it is the factor leg that records its address. On either leg every sign-in is
  unjudged until one finishes, so an account whose sign-ins all stop at the factor prompt is never
  judged. Its baseline is a per-account record of hosts (vault BACKLOG #2145). A host enters it
  when a sign-in from there finishes every factor it owes, a second factor is proved there, an
  enrolment passes there, or a step-up passes there on an account that owes no second factor.
  Table A gives the conditions. An address compares as an exact host, so a rotating IPv6 privacy
  address reads as new.
  On a local sign-in that owes no factor, an address stays first-seen until a step-up from it
  passes the challenge, so a user who never steps up gets the notice again at most once per 15
  minutes per engine process for as long as they keep signing in from it. The
  `auth.login_new_ip` audit row is not debounced, so each of those sign-ins writes one.
  ASVS 8.2.4 asks for more than one meaningful signal, and a second, non-address signal is not
  built.
- The known-address record carries these costs, accepted as they stand (vault BACKLOG #2964).
  None of them lets an address become known before its factor.
  - Every finished sign-in from a known address writes the record again: an upsert, then a
    prune, two commits that each take the SQLite writer lock.
  - The record has no row cap per account, and its read has no limit. Only the 90-day prune
    bounds it, so an account that signs in from many hosts inside 90 days grows both. A cap
    would be a change to all three store backends.
  - The write rule sits in one hand-placed call per leg, and is not tied to one change of
    session state, so a new leg that forgets the call records nothing.
  - A step-up does extra store reads before it writes: the account, and whether it owes a factor.
  - A factor enrolment records the address without moving the session's anchor, and so does a
    passkey or a code at the MFA gate on a session the OIDC sign-in minted, and a passkey on a
    session that had already met its factor. Until a later proof moves the anchor, at least a
    password or IdP step-up, a code at the MFA gate on a session the OIDC sign-in did not mint, or
    a passkey that completes a pending factor on such a session, the record and the
    new-client-IP signal can disagree about that address.
- An administrator's password reset or MFA reset deletes every address in the account's
  known-address record (vault BACKLOG #2946, owner ruling 2026-10-16). So the next sign-in from any
  address seen before the reset is judged first-seen, the holder's usual one included. What that
  verdict does on each leg is in the *First-seen sign-in address* rows of Table A: a sign-in that
  still owes a factor, such as enrolment after an MFA reset under `require_mfa`, and every
  directory sign-in only log it, and the notice is debounced.
  - The reset leaves one marker row that no client matches. It keeps a baseline for an account
    that never stamped `last_login_at`, so that sign-in is judged first-seen rather than failed
    open as `no_baseline`. That includes an account reset before its first sign-in, whose first
    sign-in then sends a `login_new_ip` notice.
  - Those two resets clear it, and so does the first-administrator repair, when `provision-admin`
    takes over a roleless local account (vault BACKLOG #3849). Revoking every session does not,
    because revoking is routine. At least these do not either: the host-side `admin-reset-totp`
    seed replacement, a self-service password change or factor removal, and `admin-unlock`.
    **CORRECTED 2026-10-29:** this read "Only those two resets clear it", and listed the
    first-administrator repair among those that do not.
  - The clear runs straight after the reset's session revoke, before its audit row. The delete
    and the marker write are one store transaction (vault BACKLOG #3849). A failed clear is logged
    at ERROR with the username, leaves the record unchanged, and does not refuse the reset; an
    address seen before the reset may then still read as known. The prune each later write runs
    never deletes the marker, so the record is never left empty by a sign-in that raced the
    reset. The marker stays until the account is deleted or reset again. Any record write still in
    flight for the account can land after the reset: at least a sign-in, a step-up, a factor proof
    or an enrolment confirm. **CORRECTED 2026-10-29:** this said the clear was two store calls in
    separate transactions, and that a failed marker write left the record empty.
  - A client whose text equals the marker is never written to the record, so a forged forwarded
    header cannot move the marker into the lookback.
- The operator-surface network gate is **inert** behind an undeclared proxy or NAT (see layer 1 of
  [Administrative-interface defense-in-depth](#administrative-interface-defense-in-depth-wp-l3-13-asvs-842)).
- The per-actor admin-write floor does not reach every write: see *The `/ui` write path is paced*
  and the Route → limiter map's "No limiter of any kind" row for the routes that charge none.

**Attributes not consumed at this release** — stated so the inventory cannot be read as claiming more
than it does: time-of-day / hour-of-day, geolocation, device security posture or attestation,
user-agent / device fingerprint, and behavioural baselines other than the sign-in address. A
per-account typical-hours signal was considered and **declined** (BACKLOG #288): on a 24-hour
clinical service it would challenge legitimate night staff by design. Device posture specifically is deployment-delegated, not built in-process — see the residual note above.

Cross-links: function-level rules are the
[route → permission map](#route--permission-map-engine-api) (8.1.1); property-level rules are
[Field-level authorization](#field-level-property-authorization-wp-9) (8.1.2).

---

## Sign-in and the permission check

These two diagrams answer one question: how does a request get from a person to a permitted
action. The first shows sign-in. The second shows the check the JSON API then runs on a request
that carries a session token. Both show the default, `[security].require_mfa = true`. They are a
summary. The linked sections are the source of record.

```mermaid
sequenceDiagram
  autonumber
  participant P as Person
  participant E as Engine
  participant D as Active Directory
  participant S as Store
  participant A as Audit trail

  alt Local account
    P->>E: Username and password, HTTPS
    Note over E: Rate limit and lockout check,<br/>then argon2id verify
    E->>S: Save SHA-256 of a new token
    E-->>P: Session token, factor still owed
    P->>E: TOTP or recovery code,<br/>or passkey in the browser
    E->>S: Mark factor met, replace token
    E-->>P: New session token
  else Directory account, off by default
    P->>E: Kerberos ticket,<br/>or OIDC sign-in
    Note over E: For OIDC, trade the code at the provider<br/>over HTTPS and verify the ID token
    E->>D: Look up user and groups, LDAPS
    E->>S: Set roles from the group map,<br/>save SHA-256 of a new token
    E-->>P: Session token
    P->>E: Second factor, when the<br/>sign-in path leaves one owed
    E-->>P: New session token
  end
  E->>A: Rows for sign-in success and refusal
```

- A person signs in from a browser at the web console, or from an API client.
- A local account proves a password, which the engine checks against an argon2id hash. Its second
  factor is a TOTP code, a single-use recovery code, or a WebAuthn passkey in the web console. A
  local account that has TOTP may also send the password and the code in one request. See
  [Multi-factor authentication](#multi-factor-authentication-totp-wp-14) and
  [WebAuthn passkeys](#webauthn-passkeys-wp-14b-adr-0068).
- A directory account signs in with Windows SSO (Kerberos) or, in the browser, with OIDC. Both are
  off by default. The engine looks the user up in Active Directory over LDAPS and sets roles from
  the [AD-group to role map](#ad-group--role-mapping) at each sign-in.
  [Local vs Active Directory](#local-vs-active-directory) states the rules for each path.
- What a directory session owes as a second factor depends on the sign-in path.
  [Multi-factor authentication](#multi-factor-authentication-totp-wp-14) states the rule for each.
- The session is opaque. The client holds a random token, and the store keeps only its SHA-256.
  The engine replaces the token when the second factor is proven. The web console keeps the token
  in a cookie, and an API client sends it as a bearer header. See [Sessions](#sessions).

```mermaid
flowchart TB
  classDef client fill:#e3f2fd,stroke:#1565c0,color:#0d2b45;
  classDef api fill:#ede7f6,stroke:#5e35b1,color:#22103f;
  classDef engine fill:#e8f5e9,stroke:#2e7d32,color:#10240f;
  classDef ext fill:#eceff1,stroke:#546e7a,color:#1c2429;

  REQ["Request with a session token"]:::client
  SESS{{"Live session?"}}:::api
  PWD{{"Password change owed?"}}:::api
  MFA{{"Second factor owed?"}}:::api
  ADDR{{"Notice address owed?"}}:::api
  PERM{{"Holds the permission?"}}:::api
  RUN["The route runs<br/>audit row, see the notes"]:::engine
  R401["401"]:::ext
  R403P["403, change the password"]:::ext
  R403M["403 and X-MFA-Required<br/>audit row auth.mfa_denied"]:::ext
  R403A["403, set a notice address"]:::ext
  R403D["403, missing permission<br/>audit row auth.permission_denied"]:::ext

  REQ --> SESS
  SESS -->|"no"| R401
  SESS -->|"yes"| PWD
  PWD -->|"yes"| R403P
  PWD -->|"no"| MFA
  MFA -->|"yes"| R403M
  MFA -->|"no"| ADDR
  ADDR -->|"yes"| R403A
  ADDR -->|"no"| PERM
  PERM -->|"no"| R403D
  PERM -->|"yes"| RUN
```

- The diagram draws the JSON API's `require*()` ladder from the session check on.
  [Authorization design](#authorization-design-asvs-811) is the source of record. It lists the
  steps that come before the ladder and the conditions on each rung.
- Not every route takes this path. [Enforcement model](#enforcement-model) lists the routes that
  need no session, and the one route that authenticates by client certificate.
- On a route that declares a body, the session check runs before the body is read and again
  after it. The checks below it run after.
- The six-sided boxes are checks, and they run from top to bottom. Each account check lets a short
  list of self-service routes through. That lets a person change the password, prove the factor or
  set the address.
- A live session is one that is not revoked and is inside both its idle limit and its absolute
  limit. Its user must still be enabled. The engine looks the session up by the hash of the token.
- The permission check denies by default. An identity's permissions are the union of what its
  roles grant, and a role the engine does not know grants nothing. The built-in roles are fixed,
  and a custom role can only bundle permissions from the same catalogue. See
  [Roles & permissions](#roles--permissions).
- A permitted request writes an `auth.permission_granted` row. Two cases differ. A route gated
  only by a PHI-view permission records the read in its own row. A route that names no permission
  writes no grant row.
- A gate that adds checks of its own, at least `require_paced`, `require_phi_read` and the four
  step-up gates, writes that row only once those checks pass (BACKLOG #1197). When a pacing limit,
  the new-address question or a step-up refuses the request instead, it writes
  `auth.gate_refused`, naming the same permission and a `reason` of `throttled` or `step_up`. It
  writes that row only where it would have written the grant row, so a gate that writes no grant
  row writes no refusal row either. A refused second factor writes `auth.mfa_denied`, as the base
  gate's does. For the step-up refusals of `spend_step_up_action` and
  `refuse_unless_step_up_window_live`, which a route body makes after its gate has passed,
  `_record_route_refusal` in `messagefoundry/api/security.py` says what it records. The
  monitoring-read 429 that `require_monitoring_read` holds on a `GET /connections` reveal with a
  valid value is raised
  by the route body after at least its scope, permission, serve-hop and new-address checks; its
  gate wrote no grant row, and
  `raise_deferred_monitoring_refusal` writes the `auth.gate_refused` row the gate would have. On
  that route, a serve-hop or new-address refusal that comes first also writes that throttled row,
  through `record_deferred_monitoring_refusal`. Other refusals a route body makes after its gate
  has passed write no `auth.gate_refused` row.
- Routes that act on a Connection also check the identity's connection scope. That scope starts
  empty for every role except Administrator.
- Sensitive routes add a step-up re-check on top of this flow. See
  [Step-up re-verification](#step-up-re-verification-on-sensitive-operations-wp-l3-16-asvs-753).
- The web console has its own gate for its cookie session. It runs the account checks in the same
  order. Where the API answers 401, the console sends the browser to the sign-in page, and it has
  its own change-password and second-factor pages.

---

## Local vs Active Directory

Both kinds of user share one identity model (`users.auth_provider` is `local` or `ad`).

- **Local users** authenticate with an argon2id-hashed password and are assigned roles explicitly
  (`PUT /users/{id}/roles` or the web console Users page).
- **AD users** sign in through **Windows SSO or OIDC**, not with a directory password: the LDAP
  simple-bind sign-in is **retired**, and `POST /auth/login` with `provider=ad` is refused and
  audited. The engine still binds with a service account to find the user and resolve group
  membership (including **nested** groups via `LDAP_MATCHING_RULE_IN_CHAIN`), and their roles are
  still **re-synced from AD groups on every login** through the **AD-group→role map**, so manual
  role assignment doesn't apply to AD users. Binding **as the user** survives in one place only
  — step-up re-authentication at `POST /me/reauth` and the console's `POST /ui/reauth`, for a
  session Kerberos minted (or a row older than `sessions.auth_mechanism`). An OIDC session steps up at the IdP instead and is never re-bound.
- **Windows SSO (Kerberos)** — optional, experimental. `POST /auth/negotiate` completes a SPNEGO
  exchange (`pyspnego`) for passwordless login on a domain-joined client; the resulting principal's
  groups are resolved the same way. Requires a server keytab/SPN. **Single-leg only:** the negotiate
  endpoint performs one SPNEGO step and does not return a `WWW-Authenticate` continuation token, so
  there is no mutual authentication and no NTLM-fallback / multi-leg exchange (those fail to
  authenticate). Every reject inside the acceptor (`authenticate_kerberos`) is audited
  (AUTH-K-AUDIT). A token the acceptor refuses is an `auth.login_failed` row with the reason
  `token_refused` and the error's type. The row never holds the error's message, because the
  message can quote the token (BACKLOG #3196). A fault in the acceptor's own key also fails this
  way on any host, for example a missing keytab entry or a rotated service password. So the
  engine log names the error's class and its numeric GSSAPI or SSPI status at WARNING, never its
  text. The status helps tell a key fault from a bad token but does not prove either, because the
  caller names the ticket's principal. Only a DEBUG traceback carries the text. Each such row
  counts toward `signin_failure_burst`, which counts refused sign-ins per client address. So a
  key fault can raise that alert, sooner where many users reach the engine from one address.
  If the step accepts the token but the principal cannot be read, the row is `auth.login_error`,
  and the sign-in fails as a directory outage; the WARNING log line names the error's class and
  status. At least the `auth.login_error` rows a directory error writes at a Kerberos and at a
  federated sign-in hold the closed reason `directory_error` and fields such as the error's type
  and an unanswered operation's integer result code, never the error's text, which can
  carry what the caller or the directory chose (BACKLOG #3196, #3727). While
  browser SSO is available, a 400
  for a token that is not base64 writes the `malformed_token` row `GET /ui/sso` writes. A 400 for
  a missing `Negotiate` header writes no row. A 429 from the sign-in window is throttle-logged,
  never audited.
  **Browser SSO (L5c, ADR 0068 §9):** `GET /ui/sso` adds the RFC 4559 browser flow over the same
  single-leg acceptor — a 401 + `WWW-Authenticate: Negotiate` challenge (deliberately
  unthrottled; the token-bearing leg is rate-limited **first** — an exhausted limiter is
  throttle-logged, never audited, so a flood can't amplify into unbounded audit rows — then
  Sec-Fetch-Mode-hygiene-checked, with every reject beyond the throttle audited), minting ONE
  cookie session on success with **`seed_reauth=False`** (the SSO
  proof is ambient, so the session is born with no step-up window: a sensitive action forces the
  directory-password step-up at `/ui/reauth`, unless the holder has already proved a TOTP or
  recovery code at `/ui/mfa`, which stamps one; the JSON `/auth/negotiate` is born the same way,
  as [Step-up re-verification](#step-up-re-verification-on-sensitive-operations-wp-l3-16-asvs-753) records). A **boot-once acceptor preflight** (app lifespan)
  degrades browser SSO legibly on a missing keytab/SPN — providers `kerberos=false`, the login
  link hidden, `/ui/sso` → `e=sso_unavailable` — instead of failing per-request; the JSON
  endpoint is unchanged (per-request attempt). Channel binding stays un-enforced
  (`channel_bindings=None` — EPA is structurally broken behind a TLS-terminating proxy; the
  acceptor-enforcement question is a recorded ADR 0068 spike). Still experimental + off by
  default; mock-seam test coverage only (no AD test infrastructure exists).
  **Realm (BACKLOG #2610):** the ticket's client principal must read `user@REALM`, split at the
  last `@`, with `REALM` equal to `[auth].kerberos_realm` up to ASCII case. That key is required
  once `kerberos_enabled` is on and is never taken from `ad_domain`, a UPN suffix that often
  differs from the realm. The engine used to drop the realm unread, so on a KDC that trusts another
  realm, `admin@PARTNER` would have signed in as the local `admin`. Refused with no directory
  lookup, at least: another realm, a non-ASCII realm, a principal with no realm, and an account
  part that is empty or holds `@`, `/` or `\`. Each is the `auth.login_failed` row with reason
  `no_principal` and a `refusal` field naming the case from a closed set (`realm_mismatch`,
  `no_realm`, `domain_backslash_form`, `not_a_bare_account_name`); neither that row nor the
  WARNING the engine logs holds any of the principal's text. **The `DOMAIN\user` form is refused
  too, and what Windows reports is UNVERIFIED.** On a Windows host, pyspnego's SSPI acceptor reads
  the client's name from `SECPKG_ATTR_NAMES`, which is likely to hold that form, but nobody has run
  this acceptor against a real domain. If it does, every Windows SSO sign-in on a Windows host fails
  closed until a lab run decides how to read it. That is no looser than before, when its directory
  lookup missed.
  **The realm is bound to the directory entry too (BACKLOG #4846).** The Kerberos lookup asks only
  what a ticket proves: a person account, `objectCategory=person` and `objectClass=user`, whose own
  `sAMAccountName` is the ticket's account name, and whose DN's whole trailing run of `DC=` RDNs
  equals the realm's domain, compared up to ASCII case as the ticket's realm is. So under a forest-wide base or the
  global catalog, `alice@CORP.EXAMPLE` never resolves to a child domain's `alice`; an entry holding
  the name only as its UPN answers no ticket; and a machine's ticket (`WS01$`) finds nothing. A
  name ending in `$` is never looked up, which also covers an interdomain trust account, a
  person-category `user`. The binding assumes Active Directory's rule that a domain's realm is its
  DNS name and its naming context that name's `DC=` RDNs. An entry whose trailing `DC=` run is
  not exactly the realm's labels, one per RDN, matches nothing, and neither does one whose DN the
  engine's parser refuses; the sign-in is then refused as `not_in_directory`. So does a ticket naming the account by an implicit UPN rather than its
  `sAMAccountName`, which a client that does not ask the KDC to canonicalize the name may present;
  that is unverified against a real KDC. The password sign-in and the other name-keyed lookups,
  `create_directory_account`'s among them, are unchanged.

### AD-group → role mapping

An admin sets which AD groups govern which role via `GET/PUT /ad-group-map` (or the web console). A
group is named by its **full distinguished name (DN)** and nothing else. `PUT /ad-group-map` and
`PUT /ad-group-scope-map` refuse any other key with a 400, and a user's groups are read as DNs
only. A user in multiple mapped groups gets the union of those roles.

**Keys and a user's groups are compared in one canonical form.** The engine parses each DN,
unescapes each value and escapes it again one way, and sorts the parts of a multi-valued RDN. The
result is printable ASCII: ASCII letters are lower-cased, and every non-ASCII or control
character is written as hex escapes of its UTF-8 bytes. The maps store that form, and a key
whose canonical form passes 512 characters is refused. So a key matches however either side
escapes a value: Active Directory writes `CN=C# Developers,OU=Groups,...` with the `#` unescaped,
and `CN=C\# Developers` and `CN=C\23 Developers` name the same group.

**Distinct groups stay apart, and every gap fails closed.** A tab or line break in a value is part
of it. A non-ASCII letter matches only in the case it was written in, so `CN=Ärzte` and
`CN=ärzte` are different keys; copy a key from the directory's own spelling. Case and width rules,
in Unicode or a SQL Server collation, have nothing left to fold: the key holds no upper-case or
non-ASCII character. An
attribute written as a dotted OID instead of its name, such as `CN`, is not mapped onto that
name, so such a key matches nothing. The routes trim white space around the whole key, so a key
pasted with a line break still maps.

**A short name is refused because the engine cannot tell two same-named groups apart** (BACKLOG
#2610). This section used to say a key could be the group's `sAMAccountName`, which is unique in a
domain. For a direct group the code matched the first CN of its DN instead, and a CN is unique only
within its unit. So on a site that mapped a short name, anyone able to create a same-named group in
any unit and add an account to it would have given that account the mapped roles, Administrator
included. A stored short-name key now matches nothing.

```
CN=MF-Admins,OU=Groups,DC=example,DC=com  ->  administrator
CN=MF-Ops,OU=Groups,DC=example,DC=com     ->  operator
```

### Federated sign-in (OIDC, browser only — [ADR 0142](adr/0142-federated-sso-oidc-authorization-code-pkce-relying-party-hybrid-ad-backed.md))

**Off by default** (`[auth].oidc_enabled = false`). When enabled, the browser console offers an OIDC
**authorization-code + PKCE** sign-in as a **third mechanism for an identity that already exists in
on-prem AD** — *not* a new identity provider. After the `id_token` verifies, the flow calls the same
password-free `resolve_principal()` the Kerberos path uses, so **roles come from LDAP, never from a
token claim**. There is no new `auth_provider` value: a federated login resolves to the AD identity.

- **Hybrid-only.** A principal with no on-prem AD object is refused (`not_in_directory`).
- **A bound account signs in through the IdP only** (vault BACKLOG #2609). Once an administrator
  binds an account to a federated identity, Windows SSO refuses it. `POST /auth/negotiate` and
  `GET /ui/sso` answer as they do for any failed sign-in, and the `auth.login_failed` row carries
  `reason=federated_sign_in_required`. **Every bind also ends every live session of that
  account**. On a first bind the transaction of the bind's own write ends them all. On a rebind
  the clear, in a transaction of its own before that write, ends every session live at the
  clear, and the write's transaction ends any minted between the two. So nothing minted before
  the bind outlives it, a session rotated while the bind runs included (*Limits of the session
  sweep* below). The audit row, the route's answer and the holder's notice carry the count. A
  Windows SSO sign-in
  already in flight cannot slip past either: its session insert requires an unbound row. The
  binding decides, not `oidc_enabled`: an account bound while federation is off, or under an
  issuer that is no longer configured, signs in by neither leg until an administrator unbinds
  it. A bound account also gets no bearer token: `POST /auth/negotiate` was a directory
  account's one way to a JSON session, and federated sign-in is browser only. So a scripted
  client needs a local account, or a directory account with no binding.
- **Keep one local, unbound Administrator, and create it before you need it.** A bound account
  has no Windows SSO fallback during an IdP outage. If every enabled Administrator is bound,
  no Administrator can sign in to unbind one. Since vault BACKLOG #2711, `provision-admin` at the
  host can make a local Administrator then, because a bound one does not block it.
- **Limits of the session sweep.** **A session whose token is rotated while a whole-account
  sweep runs is swept too, on all three stores, except in at least the SQL Server cases this
  paragraph names (BACKLOG #4974).** Until then the SQL Server store could miss any such session. That
  store's re-key moves the session row to a new clustered key, so a sweep waiting on the row's
  old key could find it gone and the new one outside its read, or deadlock with the re-key,
  depending on the query plan. Its rotation now takes the
  account's row under `UPDLOCK` before the session row, the order each whole-account sweep there
  read for this takes them in. The unbind takes that row first through its own prior-pair
  `UPDLOCK` read in `clear_user_federated_subject`, before its account write. A bind that passes
  its own checks first runs `clear_user_federated_subject`'s transaction, which takes the row
  through that same prior-pair read. On a pair mismatch (`changed=True`), whether the bind is a
  first bind or a rebind, that transaction writes nothing and sweeps nothing, and the bind is
  refused. Otherwise, on a rebind it sweeps, and on a first bind it
  writes nothing. The row is released between that transaction and the bind's own write, which
  then takes the row through the account write, and sweeps where that write lands. The TOTP
  re-enrolment takes it through the account write too, and the whole-account revokes through the
  epoch raise, at least an administrator's revoke of a user's sessions, a role change and a
  password reset. So a rotation either commits before the sweep locks the account's row, and the
  sweep reads the new key, or waits until the sweep commits and then finds the session ended.
  Where the account's record fails its seal, at least an administrator's revoke of a user's sessions and the every-account revoke still end its
  sessions, and for those two the order holds too, because the raise reads the row under that
  lock before it checks the seal. That the order holds there was read from the code and not run.
  The every-account revoke is run on such an account only as a store call, by the contracts in
  `tests/test_b2614_revoke_all.py` and `tests/test_b5091_global_session_epoch.py`, which
  `test_every_account_revoke_contracts` runs on both server legs. Both run it there only in the
  form that spares the caller's session; neither runs the form with no kept session, which
  `admin-revoke-sessions` calls. Of the two, only `tests/test_b2614_revoke_all.py` reads back a
  session the revoke ended there: on such an account that form ends the session it was asked to
  keep, and that is the session it reads back. `tests/test_b5091_global_session_epoch.py` reads
  back no session the revoke ended on such an account: it finds that account's session refused
  once raw writes have put back the session and the account's pre-revoke row. That the
  administrator's revoke of a user's sessions still ends such an account's sessions was read
  from the code and not run.
  The per-account revoke's other form, which spares the caller's session, is reached through the
  service on such an account only where the seal fails after identity resolution:
  `DELETE /me/sessions` and the console's `POST /ui/account/sessions/revoke-others`, the only
  two callers of `AuthService.revoke_other_sessions` that a search of the tree outside `tests/`
  found for BACKLOG #4974, each resolve the caller in their gate, and then each route's handler
  calls
  `AuthService.revoke_other_sessions` with that identity, which it does not resolve again. The
  API route's gate is `require_reauth_only_action` (`messagefoundry/api/auth_routes.py`),
  which resolves through `identity_for_token` in `_session_caller` in
  `messagefoundry/api/security.py`, and its handler `revoke_my_other_sessions` makes the
  call (`messagefoundry/api/auth_routes.py`). The console route's gate is
  `require_ui_reauth_only_action` (`messagefoundry_webconsole/routes/account.py`), which
  resolves through `identity_for_token` in `require_ui` in `messagefoundry_webconsole/_auth.py`,
  and its handler `ui_revoke_other_sessions` makes
  the call (`messagefoundry_webconsole/routes/account.py`). That resolution refuses an
  account whose record fails its seal. It is run on such an account only as a store call, where
  it ends that session too, by the body in
  `tests/_session_seal_contract.py`, which `test_session_seal_contract` runs on both server legs.
  At least a bind, an unbind, a TOTP re-enrolment, an administrator's role change and a password
  reset of such an account end no session; that was read from the code. The
  every-account revoke behind `DELETE /sessions` and `admin-revoke-sessions` (BACKLOG #2614) takes
  the row of each account its read of the account list returns before its table-wide sweep, so
  the same holds for those accounts. Its sweep also reaches the sessions of an account created
  after that read, but nothing orders a rotation of one of them against it, so on SQL Server a
  rotation in that instant can still be missed; the global epoch below ends such a session at
  its next presentation. A sweep that takes no account row is not ordered against a rotation
  either, at least the session cap's trim. The trim raises no epoch, so a session a rotation
  carries past it on SQL Server is not refused later: it stays live, over the cap, until
  something else ends it, at least a logout, a whole-account sweep, its own expiry, or a later
  trim that ranks it past the cap. The Postgres store's rotation takes no account row: its
  sweep waits on the rotated row and then re-checks that row's newest version, which still
  matches. The SQLite store runs one writer at a time. `test_rotation_racing_a_sweep_is_swept`,
  in `tests/test_postgres_store.py` and `tests/test_sqlserver_store.py`, runs the shared body in
  `tests/_federated_unbind_store_contract.py`. It pauses a rotation after its locked read and before
  its re-key, then runs a bind, an unbind, a revoke of a user's sessions and the every-account
  revoke against it, on both server legs; on the SQL Server leg it also starts a rotation while a
  bind holds the account's row. Its bind (`_sweep_by_bind`) is only the store's
  `set_user_federated_subject` on an unbound account, without the `expect_unbound` the service
  passes: neither the service's clear-then-write path nor a rebind is raced as one operation.
  The unbind case races the clear's transaction alone, and no test races a rotation in the gap
  between the clear and the write. The TOTP re-enrolment's own sweep was read from the code and
  is not replayed. A role change and a password reset each run that same per-account revoke,
  `revoke_user_sessions`, in a transaction after their own write; that was read from `set_roles`
  and `admin_reset_password` in `messagefoundry/auth/service.py`, and neither is replayed through
  the service. That the old SQL Server order could miss the session, or deadlock with the
  re-key, depending on the plan, was read from the code and was not run.
  **A session a whole-account sweep missed is refused the next time it is presented** (BACKLOG
  #2592), within the limits the rest of this bullet states. The bind, the unbind, the TOTP
  re-enrolment and the per-account revoke each raise the account's session epoch in the same
  transaction, and the every-account revoke raises it for each account its list read returned.
  A rotation keeps the epoch the session was sealed under. So the gate refuses and ends the
  session, and the user's own session list hides it and ends it the same way.
  **The every-account revoke also raises the store's global session epoch, on all three stores
  (BACKLOG #5091).** Every session is stamped with that epoch when it is minted and resolves
  only while it is current, so the revoke ends a session whatever its read of the account list
  returned. That covers a session of an account created while the revoke runs, a session its
  sweep missed, and a session of an account whose record fails its seal at the revoke, whose own
  epoch the revoke cannot raise, even once that record verifies again. A sign-in that commits
  before the revoke does read the global epoch the revoke replaces, so it ends too.
  `tests/test_b5091_global_session_epoch.py` replays the first and third cases on each store,
  the Postgres leg also runs a sign-in that commits inside a revoke, and both server legs run a
  revoke racing sign-ins. The SQL Server store raises the global epoch last, after its sweep, for
  the lock-order reason its `revoke_all_sessions` states: a cycle on a database running without
  `READ_COMMITTED_SNAPSHOT`. That reasoning was read from the code and has not been run, because
  the CI database runs with `READ_COMMITTED_SNAPSHOT` on, where the race cannot form that cycle.
  The global row is not sealed, so whoever can write the database could lower it and revive a
  session that only the global epoch had ended. Deleting the row takes the same write access, the
  same threat, and what follows it differs by store. On SQLite the next writable open seeds the
  row again at 0, which revives such a session if it was stamped 0. On Postgres and SQL Server
  both an ordinary open and `provision-schema` skip the schema batch while its `schema_meta`
  marker matches (ADR 0064), so the row stays missing until that batch runs again. At least these
  run it, and each seeds the row at 0 with the same effect, reporting nothing about it:
  `provision-schema` once `DELETE FROM schema_meta` has cleared the marker, and under
  `schema_management = auto` an open after that delete, or the first open of a build whose
  schema batch differs. This was read from the code and has not been run against a server. While
  the row is missing, at least these refuse with an error naming it: a read of an existing
  account's user record that a sign-in or a session check makes, and every every-account revoke.
  A request that returns before that read is refused as it would be anyway.
  **A revoke asked to keep a missed session does not make it usable again: it ends it**
  (BACKLOG #4975 and its follow-up). At least two cases reach this: a request from that session to end the
  user's other sessions, accepted just before the sweep commits, which waits for it and then runs,
  and an every-account revoke that keeps a session an earlier sweep missed. A revoke that keeps a
  session, the per-account one or the every-account one, stamps the new epochs onto it only when
  it carried both epochs that revoke checks. One is its account's epoch, taken from the record the
  raise read under the account's lock. The other is the global epoch: for the every-account revoke
  the value its raise replaced, and for the per-account revoke, which raises no global epoch, the
  value read in its own transaction, which it leaves on the session as it is. Where the account's
  record fails its seal, its epoch cannot be raised and nothing is stamped; where the per-account
  revoke finds the global epoch's row missing, nothing is checked against it and nothing is
  stamped either, and the revoke goes on rather than roll back. **A kept session of an account
  the revoke sweeps, which it does not stamp, is ended in the same transaction**, as the sweep
  ends the rest, and counted with them: at least one behind on either epoch, as a missed session
  is, and one whose account's record failed its seal. A kept session of another account, which
  only a direct store call could name, is outside the per-account sweep and is left as it is.
  The revoke still ends the user's other sessions, current ones included. All three stores do
  this. Because it is ended there, a declined session no longer holds a place
  under the session cap, and presenting it again is refused as an ended session, not reported as a
  seal failure. **Each revoke reports whether it stamped the kept session, and whether it ended
  it, from the transaction that did so** (`RevokeResult` in `messagefoundry/store/store.py`), and
  the service takes "kept" from that answer and from nothing read afterwards. So a declined session
  is not called kept, and it was in fact ended: `DELETE /sessions` answers "this session was ended
  too" and audits scope `all`, and ending the user's other sessions audits scope `self_all`, even
  with nothing else ended. "Kept" says what the revoke wrote, not what the gate will answer: the
  gate's expiry checks still apply, and a later revoke can still end the session. The count in
  the reply and the audit row of `DELETE /sessions` includes the caller's own session wherever the
  call ended it: in the revoke, as above, or in its fallback sweep where that session failed its
  own seal. The reply and the audit row of `DELETE /me/sessions` count only the user's other
  sessions, wherever the caller's own ended. `tests/_session_seal_contract.py` tests the
  per-account revoke, on a session behind on its account's epoch and on one whose account's record
  fails its seal; `tests/test_b2614_revoke_all.py` the every-account revoke on a session behind on
  both epochs, on one behind on its account's epoch alone and on one whose account's record fails
  its seal; and `tests/test_b5091_global_session_epoch.py` both revokes on one behind on the global
  epoch alone, and on SQLite only, the per-account revoke with the global epoch's row missing.
  Each declined case sits beside a control where the kept session is current and stays live. Each runs on SQLite and on the server legs `.github/workflows/ci.yml` runs from
  `tests/test_postgres_store.py` and `tests/test_sqlserver_store.py`. Each of those three also
  checks the store's kept answer. `tests/test_session_seal.py` tests that the service's counts and
  audit scope follow that answer, and that a read failing after the revoke cannot change them, and
  `tests/test_b2614_revoke_all_route_cli.py` that both routes' replies do; both run on SQLite only.
  **A request that straddles a revoke's commit can still end the session the revoke kept, and
  reports a seal failure either way.** The gate and the session list read a session before its
  account, so such a request can see a session's old stamps beside the account's new epochs. On
  the session the revoke kept, at least the revoker's own under the every-account revoke and the
  caller's under a per-account revoke that keeps it, it ends that session. On a session the revoke
  had already ended, its end changes nothing. Both are reported as a seal failure, as below. The
  account's own epoch already did this before the global epoch was added. The fix is a single
  read that joins the session to both epochs; it is not yet filed.
  **At least three things are also wrong about a refused one.** Its ending is reported as a seal
  failure: a WARNING, an `integrity.authority_seal_failed` audit row and an `integrity_drift`
  alert. The report is rate-limited per session, and the alert goes through the alert notifier's
  re-alert throttle, or only to the log where no alert notifier is running.
  **That is a known false alarm, not intended behaviour:** nothing was altered, and neither the
  alert nor the audit row says which case it is, so an operator cannot tell it from tampering.
  The count the every-account revoke reports leaves out each session it missed: on SQL Server, a
  session of an account its list read did not return, rotated while it ran. The bind's and the
  unbind's are counted from an `OUTPUT` rowset on SQL Server since BACKLOG #5625, so a
  session-wide `SET NOCOUNT ON` leaked onto the connection no longer turns them into -1
  (BACKLOG #2283). And until the session is presented or listed, the store still holds it as
  live. A bind ends sessions only: an engine factor already enrolled on the account stays.
- **A bind and a user delete take one lock order on both server stores** (BACKLOG #2738). A
  bind, an unbind and a whole-account revoke lock the account's row and then its sessions, and
  on SQL Server so does a session rotation (BACKLOG #4974). Deleting a user now takes the account's row first too, on SQL Server since BACKLOG #2733 and
  on Postgres since #2738, so the two cannot deadlock against one account. The order was read
  from the code. `test_bind_and_user_delete_take_one_lock_order` runs on both server legs: it
  pauses a bind while it holds the row, waits until the delete is queued behind it, then
  releases the bind and requires both to finish. Under the old Postgres order, by the same
  reading, the database would end one of them as a deadlock; that was not run. No bind,
  unbind, revoke or user delete retries a deadlock, so a deadlock between any of them and
  another write still fails that request, and it has to be made again by hand. Nor does a
  rotation: one the server ends as a deadlock victim is a store refusal, which the service
  answers by revoking the session under both hashes, best effort, and failing the ceremony
  closed (BACKLOG #3023). The SQLite store runs one writer at a time, so it has no lock order to get wrong.
- **An account with no binding still signs in by Windows SSO, and its first engine factor needs
  an enrolment code** (ADR 0207). The directory credential alone no longer enrols its first engine
  factor: enrolling it also asks a single-use issued code, and so does a federated session on a
  site that turned `oidc_require_mfa_claim` off. See [Directory-account enrolment
  codes](#directory-account-enrolment-codes-adr-0207). The Kerberos row of the [pathway
  table](#authentication-pathways--comparative-strength) describes that leg.
- **The username is bound to an allow-listed UPN suffix** (`[auth].oidc_allowed_username_domains`,
  defaulting to `ad_domain`). Since ADR 0184 this is defence in depth: the bound (issuer, sub) pair
  selects the account, and the username claim selects none. Before ADR 0184 it was the control,
  because `preferred_username` is neither unique nor stable (OIDC Core §5.7) and is self-editable on
  several IdPs, so the claim's *local part alone* decided which AD account was resolved. Stripping a
  suffix with no allow-list configured is refused at startup.
- **MFA is an assertion, not a proof.** `oidc_require_mfa_claim` (default **on**) refuses a login
  whose verified token carries no configured `amr`/`acr` value. The engine verifies what the IdP
  **asserts**, cryptographically; it cannot prove the IdP *enforced* MFA, and this documentation will
  never claim otherwise. A compromised or misconfigured IdP can assert `amr:["mfa"]` falsely.
- **Session lifetime is capped at the verified `id_token.exp`** (ADR 0079 mechanism 1) — never
  extended by it. Local and AD session expiry are unchanged.
- **Time since the IdP sign-in is bounded too** (BACKLOG #1150). Every authorization request sends
  `max_age` = `[auth].oidc_max_age_seconds`, which has **no off switch** (default and predicate: the
  *Time since the IdP authentication event* row above; range: [CONFIGURATION.md](CONFIGURATION.md)).
  The IdP re-authenticates the user only if its own sign-in is older than that, so single sign-on
  survives inside the window. The `id_token` must then carry `auth_time`, and the session also ends
  at `auth_time + oidc_max_age_seconds` when that is sooner than the other caps. That cap bounds
  the session as a whole; the step-up leg below refreshes the step-up window, plus at most one
  action-bound grant, and does not extend the session. An IdP that ignores `max_age` breaks federated
  sign-in loudly, which is spec-correct: OIDC Core requires `auth_time` here. Some IdPs emit
  `auth_time` only when configured to. `messagefoundry verify --section federation` replays a
  captured token only once `oidc_enabled` is set, so run it against a non-production config, with a
  token captured from a request that sent `max_age`. With `[auth].oidc_prompt = "none"` the IdP may
  not re-authenticate, so once its sign-in is older than `max_age` it answers `login_required` and
  the user must sign in at the IdP directly.
- **Step-up for a federated session goes back to the IdP** (BACKLOG #296, ADR 0142 Amendment B).
  Each session records how it was minted (`sessions.auth_mechanism`: `password`, `kerberos` or
  `oidc`; ADR 0184 item (iv)), and rotation carries that forward. The **session** decides, not the
  account: a Kerberos session keeps the password re-bind. For an `oidc`
  session, `GET /ui/reauth` renders **no password field**. Its Continue button posts to
  `POST /ui/reauth/oidc`, which stages a step-up flow bound to the session's hash and sends the
  browser to the IdP with `max_age=0` and `prompt=login`. The IdP returns to the same
  `/ui/oidc/callback`, and the engine elevates the session only when all of these hold:
  - the flow, `state` and browser-binding cookie match, and the flow is a step-up flow (a step-up
    flow never mints a session, and a sign-in flow never elevates one);
  - the whole claims ladder passes, the MFA-claim gate included when it is on;
  - the session is still live by every test a request applies (revocation, absolute and idle
    expiry, a backward clock step) and still an `oidc` session;
  - the account is enabled and still a directory account;
  - the verified `(iss, sub)` is byte-for-byte the pair bound to the session's account. The engine
    checks this before both `auth_time` tests below, so another person's IdP answer that passed
    the checks above is refused as `step_up_subject_mismatch` whatever its `auth_time`. An
    answer an earlier check refuses keeps that check's reason: for example an `auth_time` older
    than `oidc_max_age_seconds` (the claims ladder), or a session whose account is now disabled;
  - `auth_time` is no earlier than the moment the flow was staged, less
    `[auth].oidc_clock_skew_seconds`. That is how the engine checks the IdP honoured `max_age=0`;
  - `auth_time` is later than the IdP `auth_time` the session holds (BACKLOG #2143). The session
    stores the sign-in's verified `auth_time` as the IdP stated it (`sessions.idp_auth_time`), and
    each step-up that passes every check replaces it with its own in the statement that stamps
    `reauth_at`.
    Both values are IdP clock, so no skew applies. An IdP that ignores `max_age=0` and answers from
    the sign-in, or replays the last step-up's answer, is then refused even inside the skew, as
    `step_up_idp_auth_time_not_later`. An `oidc` session with no stored value, which is a row
    written before the column existed, is refused as `step_up_idp_auth_time_missing`. A retry on
    that session cannot pass, so its refusal tells the operator to sign in again. A
    `step_up_idp_auth_time_not_later` refusal can clear on a retry, once the IdP answers with a
    later `auth_time`, for example after a stepped-back IdP clock passes the held value. So its
    text offers a retry first, then a new sign-in, then names the two likely causes: an IdP
    ignoring `max_age=0`, or IdP clocks that disagree.
    `step_up_not_fresh` stays the engine-clock test's reason. **Residual:** an IdP that ignores `max_age=0` still
    passes in one case. The user signed in at the IdP again after the session's stored `auth_time`,
    and that sign-in is within the skew of the request. **Cost:** an IdP clock that
    steps back, or IdP nodes whose clocks disagree, would refuse a real re-authentication until
    the IdP clock passes the stored value;
  - the directory still returns the account by its immutable id. A row with no id is refused, as
    at sign-in. The password re-bind this leg replaces would have failed for a deleted account.
    The answer must carry that same id before its groups are trusted, or the leg refuses with
    `directory_object_id_missing` or `directory_identity_conflict` (BACKLOG #3174);
  - the account passes the role test in the paragraph that opens "A directory step-up or
    enrolment leg refuses a present account that lost a role in the directory" (BACKLOG #2154,
    #3082). Otherwise the leg refuses with the reason that paragraph names,
    `reason=directory_roles_demoted` or `reason=directory_role_map_unsealed`, or, for the channel
    scope that paragraph also tests, `reason=directory_scope_narrowed` or
    `reason=directory_scope_map_unsealed` (vault BACKLOG #3081 item 4).

  It then elevates through the same path as the password leg: `reauth_at` is stamped, the session
  is rotated (ASVS 7.2.4) and keeps its `mfa_verified_at`, and a single-use action grant is minted
  for the action the operator started from, when that action takes one and the session is not
  refused it (a pending session on an account with a factor, for a factor-binding action; any pending
  session, factor or not, for a session terminate, a save that ends the caller's own sessions (BACKLOG
  #3401) or the bulk session revoke (BACKLOG #2614), BACKLOG #1149; as on the password leg). Every outcome
  that `complete_oidc_step_up` or `abandon_oidc_step_up` decides writes an `auth.reauth` row with
  `mech=oidc`, and a refusal carries a closed-set `reason` (`step_up_not_fresh`,
  `step_up_idp_auth_time_not_later`, `step_up_idp_auth_time_missing`, `step_up_subject_mismatch`, `flow_purpose_mismatch`, a claims-ladder slug, and others).
  One exception: a `state_mismatch` past the step-up return audit budget (control 11 of the
  [6.1.1 protection set](#the-documented-protection-set-asvs-611), BACKLOG #3965) writes a WARNING
  line instead of its row. Some
  refusals come earlier and write no such row: a return the sign-in window throttles (a 303 to
  `/ui/login?e=rate_limited` and a WARNING log), a return the `Sec-Fetch-Mode` check refuses
  (audited `auth.login_failed`, on a step-up return only within that same budget), and any refusal at the start leg `POST /ui/reauth/oidc`. A refusal those two methods decide changes nothing and re-renders the
  step-up page with a plain message, except one that finds the session gone, which sends the operator to sign in. A refusal after the `state`
  check is filed under the staged session's account. That row, and the row of a completed step-up,
  also carry `start_client`, the address the start leg staged on the flow, and `client_moved`,
  whether the callback came from another host by the new-address comparison, or null when either
  address is unknown (BACKLOG #2160, vault BACKLOG #3145). Neither is ever read from the token. A
  refusal before the `state` check names neither, nor does a sign-in flow refused as
  `flow_purpose_mismatch`, whose start was another ceremony. A move is recorded, never refused. Behind a proxy
  the engine does not trust, both legs carry the proxy's address, so `client_moved` reads false
  there. A cancel at the IdP returns to the same page.
  A callback without the flow's own `state` consumes nothing, and the flow waits for the real
  return. The sign-in callback follows the same rule, an `error=` or malformed one included
  (BACKLOG #3198). A password is
  **never** checked for an `oidc` session. `POST /me/reauth` (through `AuthService.reauth`)
  refuses it before any verify, audited with `reason=idp_step_up_required`, and charges nothing to
  the lockout or the session's re-proof budget. `POST /ui/reauth` sends it to the IdP page without
  reading the password and writes no row. The JSON plane has no federated step-up, so a bearer
  client holding an `oidc` session gets a 403 naming `/ui/reauth`. The JSON step-up gates point it
  there first (BACKLOG #2158; [Step-up re-verification](#step-up-re-verification-on-sensitive-operations-wp-l3-16-asvs-753) has the rule). A session row written before the column existed reads
  NULL and takes the non-federated leg. **Back-channel logout stays out of scope** (ADR 0142
  Amendment B.2).
- **Endpoints are operator-pinned; there is no `.well-known` discovery**, so no attacker-influenced
  URL exists and a token's `kid` can never steer *where* the engine fetches from (no SSRF). It can
  still cause a refetch *of the pinned JWKS URI* — an unknown `kid` triggers at most one fetch per
  `[auth].oidc_jwks_min_refetch_seconds` (default 300s), globally, which is the amplification bound.
- **The engine authenticates to the token endpoint with its secret by default, or with a signed
  assertion** (BACKLOG #296). `[auth].oidc_token_endpoint_auth_method` defaults to
  `client_secret_post`, which sends the client secret in the token request body. That secret is
  reusable: nothing in it names the endpoint or bounds its lifetime. `private_key_jwt` (OIDC Core
  section 9, RFC 7523) sends a JWT signed with `[auth].oidc_client_private_key` instead, and no
  secret. The assertion is addressed to a pinned, allow-listed URL, is short-lived and is fresh for
  every request; [CONFIGURATION.md](CONFIGURATION.md) lists its claims and the key rules. It is
  built and signed by the same code as the SMART client's assertion, so the algorithm set (no
  `none`, no HMAC) and the key-strength floor are that signer's. The key never leaves the engine and
  is never logged; a bad key, or a `oidc_client_certificate` that does not hold its public half,
  refuses startup. A secret configured beside the key is refused, and so is any assertion setting
  configured beside the secret.
  **Limits.** The engine reads no discovery document, so it cannot check that the IdP lists
  `private_key_jwt` in `token_endpoint_auth_methods_supported`; register the client for that
  method at the IdP. No live IdP has been tried: Entra ID's certificate path (an `x5t#S256`
  thumbprint from `oidc_client_certificate`) is built from its documentation, not a tenant. Whether the IdP *also* still accepts the secret for this client is the IdP's
  setting, not the engine's, so remove the secret there once the key works. Default stays
  `client_secret_post`; refusing the secret method outright is an owner decision that has not
  been made.
- **Degradation is isolated, for an account with no binding.** An unreachable IdP does not
  affect local sign-in, or Kerberos sign-in by an account with no federated binding, and
  federation recovers without an engine restart. A bound account has no other sign-in during
  the outage (see *A bound account signs in through the IdP only*, above).
- **Step-up caveat, now for Kerberos sessions only.** Re-authentication for an AD identity that
  signed in by **Kerberos** still re-binds with a **password**. An org whose users are passwordless
  (WHfB/FIDO2) or smartcard-required may find those Kerberos sessions cannot complete step-up. An
  engine TOTP renews the step-up window without the re-bind, but an action-bound route still needs
  the re-bind while `[auth].require_action_step_up` is on (the default). A **federated** session no
  longer has this problem: its step-up is the IdP leg above. See ADR 0142 *Consequences* and
  Amendment B.
- **Out of scope:** SAML 2.0, cloud-only (non-hybrid) users, a JSON/API federated path (`/ui` only),
  refresh tokens, RP-initiated logout, and back-channel logout.
  [The engine session is independent of the IdP session](#the-engine-session-is-independent-of-the-idp-session-asvs-761)
  says what does and does not end an engine session.

Check the deployed posture with `messagefoundry verify --section federation`
([VERIFY.md](testing/VERIFY.md)), which can also replay a captured `id_token` offline through the
real validation ladder.

---

## Sessions

Sessions are **opaque server-side tokens** (not JWT): the client holds the token, and the store keeps
only its SHA-256. So logout, expiry and role changes reach the next HTTP request. Some paths lag
that, and they are listed under [A revoked privilege reaches the next request](#a-revoked-privilege-reaches-the-next-request-with-exceptions-asvs-832).
Each request enforces an **idle timeout** (default 30 min) and an **absolute lifetime** (default 12 h); changing a password,
disabling a user, or an **AD-group/role change on re-login** revokes that user's sessions. These two
defaults align the session controls with **NIST SP 800-63B §7.2** reauthentication at **AAL2** — a
**12-hour** maximum session length enforced regardless of activity, plus reauthentication after **30
minutes** of inactivity; raising `[security].max_session_hours` or `[security].sign_out_after_idle_minutes`
beyond those bounds is a **documented risk deviation** from AAL2, not a supported hardening knob, and
any such increase should be recorded as an accepted risk. Session
validation **fails closed on a backward wall-clock step** (NTP step-back / VM snapshot revert) rather
than reviving an expired token, and the idle clock is only refreshed by **user-driven** requests — a
background keepalive does not keep a session alive. The stats WebSocket re-checks its session without
refreshing the idle clock, and the engine caps how many such sockets are open at once. `[auth].max_sessions_per_user` caps concurrent sessions (default **5**; a login beyond
the cap revokes the user's oldest — ASVS 7.1.2; `0` = unlimited; the *Concurrent session count*
signal row states how sign-ins that still owe a second factor are counted). Native clients send the token as
`Authorization: Bearer <token>`, on HTTP and on the WebSocket handshake. When the web console is
mounted, a browser authenticates by the console's session cookie instead, on `/ui` and on a same-origin
WebSocket handshake, because no browser can set that header on a WebSocket. The engine ignores a
`?token=` query parameter, because a token in a URL leaks into proxy and access logs. The
token is a **PHI-scoped** credential (the user's full RBAC for the session lifetime), so where each
client keeps it matters. **At least** these
three shipped clients hold one:

| Client | Where the token lives | Outlives the process that got it? |
|---|---|---|
| Web console | the browser session | no |
| `apiclient` (test harness / automation) | process memory | no |
| VS Code extension (`ide/src/auth.ts`) | VS Code **SecretStorage**, keyed by engine URL | **yes** |

The console and `apiclient` each re-validate against `/auth/me` before use, discarding a stale or
revoked token; `apiclient` also **refuses to send credentials over plaintext `http` to a non-loopback
host** (no TLS yet) unless explicitly run with `--insecure` for trusted-network dev. The extension is
the one holder that puts the credential in **durable, OS-managed** storage. It persists across VS Code
restarts, so on a deploying site the token would outlive the editor window that acquired it and stay
usable until the session's own idle or absolute timeout retires it server-side. The extension clears
its copy on sign-out (revoking the session on the engine first, where the engine is reachable) and on
a 401 from a request that carried the token; a background timer never clears it, because a request the
session took no part in is not evidence about the session. (The retired PySide6 desktop console's
OS-keyring token cache is an accepted retirement loss — BACKLOG #103. That retired one *instance* of
durable token storage, not the shape: the extension's SecretStorage cache is a live one.)

**At least these systems create, hold or manage a session that reaches the engine.** The directory
and federated legs below ship off: `[auth].ad_enabled`, `[auth].kerberos_enabled` and
`[auth].oidc_enabled` all default to false.

- **The engine** creates every session row at one site, `AuthService._issue_session` in
  `messagefoundry/auth/service.py`, the engine's only caller of `Store.create_session`, and stamps
  the absolute lifetime there from `[security].max_session_hours`. A rotation mints a new token for
  an existing row through `Store.rotate_session` instead. The store keeps only the token's hash.
- **At least the web console, `apiclient` and the VS Code extension** hold the token (table
  above), and so does `tee compare`, which takes a bearer token on its command line (`--token` in
  `tee/__main__.py`). The extension signs in through `POST /auth/login` with a local account:
  `/auth/providers` reports `ad` as false, and the engine refuses `provider: "ad"`.
- **LDAP (Active Directory)**, under `ad_enabled`, is the directory the Kerberos and OIDC legs
  resolve a principal against, and the bind the directory session reconciler uses. It accepts no
  directory-password sign-in; that pathway is retired (BACKLOG #1137). It does bind a directory
  account's own password on the step-up re-bind, `AuthService._reauth_ad`, which at least
  `POST /me/reauth` and `POST /ui/reauth` reach through `AuthService.reauth`. A session the OIDC
  login minted is refused there before any bind (`AuthService.session_steps_up_at_idp`). A step-up
  that `AuthService.reauth` grants, on either provider, stamps the session's `reauth_at` and
  rotates the session. The reconciler can revoke a directory account's live sessions, and
  *Directory session reconciliation* below states when.
- **Kerberos (Windows SSO)** creates a directory session through `POST /auth/negotiate` and the
  console's `GET /ui/sso` when `kerberos_enabled` is set. The engine reads no ticket lifetime, so such
  a session's absolute lifetime is the engine's own flat cap, not the directory's (ADR 0079).
- **OIDC** creates a federated session when `oidc_enabled` is set. The IdP's assertions can only
  shorten its absolute lifetime below the engine's cap; *Federated sign-in* above states the caps.

### A revoked privilege reaches the next request, with exceptions (ASVS 8.3.2)

A change made in the engine reaches the caller's next HTTP request, with the exceptions below.

The engine re-reads the session row, the user row and the stored roles on every request that carries a
session token. It also re-checks the idle and absolute timeouts and the disabled flag.

Sessions are opaque server-side tokens, so no permission travels in a token the client holds. A request
authenticated by a service certificate has no session, but the engine still re-reads its user row and
roles. For a directory account it also asks the directory on that request, and keeps only the stored
roles and channels the account's current groups still map to. One exception: when none of its groups
is in the scope map, a scope an administrator set stays as stored (BACKLOG #2316).

At least these changes reach the next request, and each one also revokes the affected sessions:

- a user's roles set, or a custom role edited or deleted (which accounts that edit or delete
  revokes is in the [session-events table](#the-engine-session-is-independent-of-the-idp-session-asvs-761));
- a user's channel scope set by an administrator;
- a user disabled, deleted, or given a new password.

The dual-control release re-checks the requester's standing too.
[Dual-control approval](#dual-control-approval-for-high-value-actions-wp-l3-04-asvs-235) describes that
check and its directory gap.

Three long responses ask again while they run (BACKLOG #1154). Each asks at least: a live session,
the route's permissions, no pending password change, a met second factor and a notification address
on file. None asks again for a fresh step-up, the client-network check or the new-address check,
and what ran at the start differs by response (BACKLOG #3469). The client-network check
(`[security].allowed_client_networks`) is middleware, so it ran once on each response's request or
handshake. The bulk message export's gate, `require_step_up_action` with the export's action, also
ran the new-address check, and the route spends a fresh step-up bound to the export before it
streams. With `[auth].require_action_step_up = false` that spend reads the session's step-up window
instead; [Step-up re-verification](#step-up-re-verification-on-sensitive-operations-wp-l3-16-asvs-753)
says what opens that window. The `/ws/stats` gate
(`authorize_ws`, or the console's cookie twin) and the audit export's gate
(`require(Permission.AUDIT_EXPORT)`, or the console's `require_ui(Permission.AUDIT_EXPORT)`) run
no step-up and no new-address check, so neither response is step-up gated at any point. Each of the three responses resolves the token it started with, so a session rotation (a step-up
on that session, for example) ends it as a revocation would.

- The `/ws/stats` live feed asks before every frame, about one a second. A refusal closes the socket
  with 1008 before the next frame. After the close, the feed records one `ws_stats.stopped` audit
  row with the frames sent and the reason (BACKLOG #3404). A row the store refuses is logged at
  ERROR. The reasons are the slugs `StandingRefusal` lists in `messagefoundry/api/security.py`,
  such as `mfa_unmet` or `notify_email_due`. `session_ended` covers every way the token stops
  resolving. At least a revoke, a sign-out, an idle timeout and a session rotation such as a
  step-up do. So a sign-out or a step-up with the dashboard open usually records one. A client
  that disconnects while its session still stands records none. An administrator's scope change
  revokes the session, as the export bullet below says, so the feed closes. Each frame's connections table uses the identity
  resolved for that frame. So a scope change that reaches a live session without a revoke shapes
  the next frame. A direct store write does that. So can a frame resolved in the export bullet's
  write-to-revoke window, which then sends one frame on the new scope before the feed closes.
- The bulk message export (`GET` or `POST /messages/export`, streamed as newline-delimited JSON)
  asks before every row. It stops on a refusal. An administrator's scope change, wider or
  narrower, revokes the session. At least two such changes do. One is a user's channel scope set,
  from the list above. The other is an edit to the AD group-to-scope map, which revokes the
  sessions of every enabled directory account. So the next row's check refuses it, and the export
  stops with the reason `standing_changed`. A row checked before that revoke lands stops it with
  `scope_changed` instead, as the next paragraph says. The reconcile pass also revokes when the directory
  narrows or withdraws a scope. Its audit row, `auth.ad_session_revoked`, carries the reason
  `scope_changed`, or `roles_changed` with a `scope_changed` key when the roles changed too. The
  export it ends still records `standing_changed`.

  A second check catches a scope change that reaches a live session without a revoke. At least
  two cases do. One is a direct store write. The other is a row checked after an engine path
  writes a scope or a role set but before its revoke lands. At least these paths revoke after
  their write, so each has that window: `set_channel_scope`, a role change, and the directory's
  sign-in and reconcile writes. The AD map edit writes no user's scope, so it has no such window.
  In both cases the export stops, with the reason `scope_changed`, when the caller's channel
  scope differs from the one it started with, wider or narrower (BACKLOG #3381). So no row
  streams from a channel the caller did not hold when it proved the export, and a grant then a
  withdrawal stops at the grant rather than skipping later rows one by one. A stop
  records `messages_export.stopped` with the selected and streamed counts and the reason. The
  server log carries a WARNING with the counts beside that audit row, not an error with a
  traceback.

  **A stop reaches an HTTP/1.1 client as a failed download.** The 200 has already started, so the
  export cannot change its status. It raises instead, and the server drops the connection with the
  chunked body unfinished, so the client sees a transfer that failed rather than a short file that
  ends normally. `tests/test_export_stop_wire.py` measures both exports that way over cleartext
  loopback, with uvicorn's stock h11 and httptools protocols. At least these are not measured:
  the engine's TLS hop, the floored protocol class `serve` runs, a proxy in front, the console's
  `/ui/audit/export`, and an HTTP/1.0 client. Under h11 an HTTP/1.0 body is framed by the
  connection close, so a dropped connection can read as a normal end there. The file itself
  carries no end marker, so a client that writes rows as they arrive (`curl -o`, for one) keeps
  every row it received and must check that the transfer succeeded. The
  `messages_export.stopped` row and the server's WARNING record how many rows the engine handed to
  the server before the stop, which is not proof the client received them. This holds only while
  every middleware in the engine's response path is pure ASGI; see `ExportStopped`. The same
  holds for the audit export below.

  While rows flow, the export moves the session's idle clock at most every quarter of the idle
  window. So a long download does not end its own session. One stall can, though. If the client
  stops reading or a store read is slow, the session sits idle. A single stall of about three
  quarters of the idle window can be enough. The next row's check then ends the session and the
  export.
- The audit export (`GET /audit/export`, and the console's `/ui/audit/export`, which passes its
  cookie session) asks before every page of up to 1,000 rows, not every row. A page is one store
  read and one chunk, so a withdrawn grant reaches it within one page. A refusal stops it as the
  bulk export bullet above says, with the reason `standing_changed`. The pages are read with the
  identity the export started with. A caller that may now read fewer rows, as after losing
  `users:manage`, would still receive the lock rows. A role change through the API revokes the
  session, so that loss stops the export with the reason `standing_changed`. Only when the session
  survives the loss, as after a direct store write or on a page checked before the revoke lands,
  does it stop with the reason `scope_changed`. A caller that comes back channel-scoped on a
  surviving session stops it with the reason `channel_scoped`, since such a caller may not read
  the trail at all (BACKLOG #4346). A stop records `audit.export.stopped` with the counted and streamed rows and
  the reason, then raises to abort the transfer, which reaches the client as a failed download,
  as the bulk export bullet above says. The idle clock moves at most every quarter of the window,
  as the bulk export's does, but the quarter is counted from when the stream starts sending, not
  from the gate's own move. The row count, the first page's read and the `audit.export` row run
  between the two, so on a large trail the first move can come more than a quarter window after
  the gate's. The first page moves it only if sending the CSV header stalled for a quarter window,
  where the bulk export's first row always does.

**At least these paths do not see a change on the next request.** The table is not a complete list.
On a first deployment, each would let a caller keep acting on a withdrawn grant for the time shown.

| Path | What it re-checks, and when | How long a withdrawn grant could last |
|---|---|---|
| The IDE extension's AI policy, in `byo` mode | The IDE asks the engine when it holds a live session. Withdrawing `ai:assist` revokes that session. The engine then answers with the grant unknown, and `byo` mode treats unknown as allowed. When the engine is unreachable, the extension reuses its last cached answer. An answer that disables assistance stands at any age. One that enables it stands for 12 hours from the engine's answer, then the extension disables assistance (BACKLOG #1154). | Until the IDE signs in again. While the engine is unreachable, up to 12 hours. In `managed_endpoint` mode the engine checks `ai:assist` on each chat request. |
| An engine-side edit that narrows an AD account's grant | An edit to the AD group-to-role or group-to-scope map revokes every unrevoked session of each account the [session-events table](#the-engine-session-is-independent-of-the-idp-session-asvs-761) names for that edit. That includes sessions the clock already calls expired, and the audit row's `sessions_revoked` counts them all. At the next login the engine re-derives roles from the groups. It re-derives scope by the rule under *Per-channel scoping* above. | A per-user scope an admin narrowed on a user in a scope-mapped group: the next login restores the group scope. A scope-map row removed so that no mapped group matches: the map edit revokes the session, and the next login applies that rule. A service-certificate identity mapped to an AD account has no session to revoke. A narrowed role or scope map reaches its next request, because the engine keeps only the stored roles and channels the current groups still map to. A scope an administrator set stays as stored when none of the groups is in the scope map (BACKLOG #2316). |
| A change made in Active Directory rather than in the engine | The [directory reconciler](#directory-session-reconciliation--propagating-an-ad-disable-adr-0079-mechanism-2) runs every `[auth].ad_session_recheck_seconds` (300 s by default), for principals that hold a session. It revokes a changed role set after one pass. It revokes a disabled or deleted account after `ad_session_recheck_strikes` passes that each find it absent or disabled. It revokes after one pass when the directory groups would withdraw or narrow the channel scope, and leaves the scope for the next login to write. It fails open when the domain controller is unreachable. A pass that trips the mass-revoke breaker revokes nothing. | A role change, or a withdrawn or narrowed scope: about one interval. A disable or delete: about the interval times the strikes, and an engine restart starts the count again. Both run longer on an estate larger than one pass's probe budget. While the domain controller is down or the breaker keeps tripping, all of these last until the absolute session cap, 12 hours by default. A widened scope waits for the next login, within that cap. The live session then holds less than the directory grants, not more. |

No alert fires when a caller acts inside one of these windows, and the engine reverts nothing done
there. The reconciler's `ad_session_revoked` alert reports a revocation, not an action taken after one.
The dual-control release refuses a stale requester and raises an alert, and the approval gate ships
off. BACKLOG #1154 tracks the lag. Since BACKLOG #1927, login withdraws a directory scope that no
mapped group matches. Since BACKLOG #1957, the reconciler also ends the sessions of a principal whose
directory groups would withdraw or narrow its scope. It never writes the scope; the next login does.
[ADR 0198](adr/0198-the-ad-session-reconciler-revokes-on-a-directory-channel-scope-change.md) records
the owner's ruling. The owner accepted it on 2026-09-27.

### Directory session reconciliation — propagating an AD disable (ADR 0079 mechanism 2)

Everything above revokes on a **local** event. A directory login is different: the engine mints its own
opaque session and, absent this control, **never re-consults AD again**. Disabling the account in Active
Directory therefore did **not** end the live session — it kept working, and kept refreshing, up to the
12-hour absolute cap.

The step-up surface was already partly covered, but not for the reason it looks like:
`require_step_up` performs **no** directory bind — it compares the session's stored `reauth_at` against
`[auth].step_up_max_age_seconds`. On the step-up surface, the live directory check happens only when a
session renews its window, and a disabled account fails every kind. A Kerberos session re-binds in `POST /me/reauth` or
the console's `POST /ui/reauth`. An `oidc` session steps up at the IdP, and `complete_oidc_step_up`
then looks the account up in the directory by its immutable id (a refusal is audited
`not_in_directory`). Since BACKLOG #2023, a TOTP or recovery code proved at the MFA gate is looked up
first too (below). Since BACKLOG #2142 such a code renews no `oidc` session's window. All three lookups run through the one directory search, which rejects
`userAccountControl & 0x2`. So purge / export / replay / config
reload / injection / user administration are lost by **inability to refresh**, leaving a residual of up
to `step_up_max_age_seconds` (300 s) from the last successful proof. **Since BACKLOG #2023 that holds
for an account with an engine TOTP too.** A TOTP or recovery code used to renew the window without
touching the directory, so the surface lasted until the reconciliation pass below revoked the
session. `verify_mfa` now asks the directory first and refuses an account the directory does not
confirm (see [Step-up re-verification](#step-up-re-verification-on-sensitive-operations-wp-l3-16-asvs-753)).
Action-bound routes still fail while `[auth].require_action_step_up` is on (the
default), because their grant comes only from a step-up: the re-bind for a Kerberos session, the IdP
leg for an `oidc` one. What survived to the full 12 hours
was everything with no step-up gate: **bulk and raw PHI reads** (`GET /messages`, `/messages/{id}`,
attachments, `/dead-letters` — paced at `[auth].phi_read_rate_limit_per_actor`, 120/min) and
**connection start/stop/restart**.

`[auth].ad_session_recheck_seconds` (**default `300` s**; `0` = off) runs a background pass that re-resolves
every directory principal still holding a live session — via the same password-free service-account
lookup the Kerberos path uses — and revokes the sessions of accounts AD has disabled or deleted. Group
membership is re-diffed on the same pass at no extra directory cost, so a **role demotion** takes effect
without waiting for a login that may never happen. So does a **withdrawn or narrowed channel scope**:
the pass ends the sessions and leaves the scope for the next login to write, through the same decision
login applies (BACKLOG #1957, ADR 0198). A principal whose roles and scope both changed is
revoked once and counts once against the breaker. A bind account that lost read on `memberOf` would
return every principal with no groups. On a first deployment that would read as every scope withdrawn
at once. The mass-revoke breaker is the brake on that, and a partial one. It aborts only a pass whose
revocations exceed **both** its floor and its fraction of the judged probes. Where few signed-in
principals hold a directory scope, the pass stays under the fraction and revokes them all. Their next
logins would read the same empty groups and withdraw the scope anyway. Revocations audit `auth.ad_session_revoked` and
raise the `ad_session_revoked` alert, one per revoked principal, once the pass completes. Some
revocations end no session and change no role. Each still writes its row, with `sessions: 0`
(BACKLOG #3085, owner ruling 2026-10-16). When the directory says the account is disabled or
absent, that revocation still alerts and sends its notice, as when the user signed out mid-pass.
It is quiet only as a repeat another pass already made (owner ruling B258-R7, 2026-10-17), and,
under vault BACKLOG #3750 item 33, only when that pass's row **verifies under the active audit
key** (`AuthService._already_revoked_elsewhere` states the rule). Anything else alerts: a keyless
audit chain, a row that fails its MAC or sits under a retired key, or a failed read. So a database writer
who holds no audit key cannot silence the alert with a forged row. That method names the
residuals, at least a holder of the active audit key and a writer who lowers the watermark close
to a genuine revocation of the same account. On a keyless audit chain no repeat is quiet.
Any other revocation that ends nothing and changes no role, such as a scope, role, undetermined or
unkeyed one, is quiet too. Two reconcilers that both read the audit chain before either writes its
row both report. That read, where it is made at all, is made just before the revoke of a disabled
or absent revocation that changed no role, one more read per such account, and the window runs
from it until that revocation's own row lands, later when the row is refused in the revoke's
transaction and written on its own. Two reconcilers that both read the old roles do not, because the role write is a
compare-and-set on the roles it read (vault BACKLOG #3085): only the first counts the change, and
the second, ending no session, is quiet. The exception is a write that raises and is applied
again: when the retry finds the roles moved, it reads them back, and finding them as it would
write them counts the change too, as does a store refusal of that read, and such a second
reconciler then reports too. Any other error from the retry or that read counts the change as
well: any `no_enabled_administrator` or `administrator_granted` alert the change is due is raised,
the revoke is still tried and the user told, and then the error is raised, which ends the pass
with no `ad_session_revoked` alert for that account. A write that finds the roles moved to another set since
the apply read them writes nothing. A sign-in that wrote between the pass's plan and its apply is
still overwritten, as is a newer write of the same set the apply read. The second still reports when
it ends a session the first had not yet ended; `AuthService._apply_reconcile_revocation` names that
residual. If the first reconciler's pass ended before it alerted, the second's quiet revocation
means that account pages nobody. A quiet revocation whose own row is refused alerts instead, with no
notice.

A directory sign-in's role sync is a compare-and-set on the roles it read too (vault BACKLOG
#3085), on the Kerberos and the OIDC leg alike. When another writer, at least a reconciler,
another sign-in or a custom role's deletion, wrote the roles in between, the sign-in reads them
again. If they are already at the directory's set, the sign-in writes no role and no
`auth.ad_roles_resynced` row. It runs the Administrator checks from the roles it first read, and
when those differ from the directory's set it still ends the account's other sessions and sends
its notice, so it tries the revoke itself in case the other writer's failed. If the roles it reads
again are not at the directory's set, it writes once more against what it read, and its
`auth.ad_roles_resynced` row, its revoke, its notice and any Administrator alert are computed from
the roles it replaced. If the roles read after that write are at another set still,
the sign-in is refused with an `auth.login_failed` row whose reason is `role_sync_contended`. A
record gone or failing its seal when read again after a lost write is refused with
`account_refused`, and one now ineligible, at least disabled, locked or, off the federated leg,
holding a federated binding (`federated_sign_in_required`), with the reason its eligibility gate
gives. On these refusals the sign-in writes no role: the other writer's
roles and sessions stand until the next sign-in or reconcile pass. Its other writes, such as a
profile refresh, have already committed. The compare is on the set, so it cannot tell a newer
directory read from an older one.

A directory sign-in's channel-scope sync is a compare-and-set too (BACKLOG #6887): a grant on the
scope and its source as the sign-in read them, a withdrawal on the scope. When another writer moved
the scope in between, the sign-in does not take what it left. It reads the record again, at most
three times in all, and decides again from its own groups. If the scope is then already at the
sign-in's target, it writes no scope and no `auth.ad_scope_resynced` row, and it still ends the
account's other sessions when the scope it first read differed, as the role sync does. On a
withdrawal, a scope an administrator set in between is kept, as it would be on a first read. A
record gone when read again is refused with
`account_deleted`, one failing its seal with `account_refused`, and one now ineligible with the
reason its eligibility gate gives, as the role sync's. A scope still moving after the third attempt
is refused with `scope_sync_contended`, answered as a temporary failure. Each is an
`auth.login_failed` row, or `auth.directory_login_locked` for a lock, and no session is minted;
the role sync has already committed. The compare cannot tell a newer directory read from an older
one either.

A write that raises is applied again without its row, and a retry that finds the roles moved reads
them back, as the reconciler's does. Roles found at the sign-in's set count the change as written,
with its row, revoke and notice, even when another writer put them there. Roles that cannot be read
back, through a store refusal or a record failing its seal, count it as written too, and the
sign-in then fails with an error rather than mint a session. A first write
that committed with its reply lost, followed by another writer's move before the read-back, reads
as not written, so that first change gets no revoke, notice or alert of its own.

A pass that fails part-way keeps the audit rows for what it already revoked, but raises no alert for
them. A refused audit write does not end the pass (BACKLOG #3018). That holds for the store errors
the reconciler treats as a refusal. Any other error still ends the pass. The reconciler logs
a refused row at ERROR, naming the action and the account. The `auth.ad_session_revoked` row
commits in the revoke's own transaction, and a role revocation's `auth.ad_roles_resynced` row in
the role write's (BACKLOG #3018 step 4). If either is refused there, the write is applied again
without its row and the row is written on its own. A row refused that second time is lost, and a
pass that completes pages `audit_write_failed` keyed `directory-reconciler:<action>`, once per
action. A pass that raises part-way, as it does when a write raises again without its row, raises
no such page, and its refused rows have only their ERROR lines. At least one lost row is never
counted for that page: the `auth.no_enabled_administrator` row, written only when a demotion leaves
no enabled Administrator. It is tried after the `no_enabled_administrator` alert, even if that alert
failed; its loss is logged at ERROR and never ends the pass. An error in the role write or the revoke, or
in either's row, that is not a store refusal still ends the pass,
and that account gets no `ad_session_revoked` alert; a role change's `no_enabled_administrator`
and `administrator_granted` alerts are raised before it. The error is raised only after that
account's revoke has been tried, again without its row if the row raised. The revoke without its
row is retried and recorded as the post-commit revoke is (vault BACKLOG #3023, above). A revoke
given up on is raised after a role change's user is told of it; any other revocation's user is
told nothing then. A revoke that lands, with only its row raising, sends the notice the revocation is
due, if any, before the error is raised. When the role write's retry found its read-back refused, the row written on its own
carries `"read_back": "refused"`. Any notice that account was due still goes. Its alert still goes too, unless something
later in the same pass raises and ends it. A later refused audit write does not end the pass. The `auth.ad_username_refreshed` row is different: it commits in
the rename's own transaction (BACKLOG #3018 step 7), so a refused one rolls the rename back. The
account's row keeps its old name, and there is no `auth.ad_username_refreshed` row and no
username_changed notice on that pass. The engine would apply it on a pass or sign-in that reaches
the rename and is not refused, with its row and its notice.

**The probe is keyed on the directory's immutable `objectGUID`**, the same identifier a directory login
is identified by, and a renamed account's stored username is refreshed from the directory on the same
pass, when that write and its `auth.ad_username_refreshed` row are written. That is why *renamed* is absent from the ambiguity list below: it used to sit there, and reading a
rename as an absence revoked the renamed person's sessions on every interval. A row with no
`objectGUID` is **never probed by name** (BACKLOG #2434), because a name probe can read another
account's entry and write its roles onto the row. No sign-in or step-up admits such a row (BACKLOG
#2027), so a session it holds is anomalous. The pass reads it as unkeyed without a lookup: it
writes no roles, and it strikes and revokes as an absent account does, with the reason
`directory_object_id_missing`. It is not a `userAccountControl` answer, so it never moves the ADR
0195 hold. It is never asked, so it is no part of an outage either: a pass whose every lookup fails
still audits `auth.ad_reconcile_skipped`, and that row's `asked` count leaves it out. Such a pass,
and one that aborts because its lookups were only referred, refused for the configuration, faulted
or failed, still strikes the row, because its answer never came from the directory (BACKLOG #3170).
No such pass revokes it: only a pass that is not aborted can, once the row's strikes reach the
threshold and the row is in that pass's probe budget. The audit rows and alerts of a referral, a
configuration refusal and a probe fault count only the lookups sent too. Its revocation does count toward the mass-revoke breaker below. Such a
row cannot take a federated binding: the bind refuses it, so every binding the bind has made since
BACKLOG #1143 slice C sits on a row probed by its id (ADR 0184 AC-5). A binding already on an id-less
row, made before that refusal, is **never probed by name** (BACKLOG #2027). The pass skips the row and
audits `auth.ad_reconcile_binding_unkeyed` with reason `directory_object_id_missing`, and a federated
sign-in to it is refused with the same reason. When that report repeats, and when a refused write is
retried, is stated once, in the `_report_unkeyed_bindings` docstring in `messagefoundry/auth/service.py`. That row is distinct from
the outage's `auth.ad_reconcile_skipped` on purpose: it reports one account whose directory disable
the pass will not enforce, which is not benign. **The cost:** a directory
disable or demotion no longer ends that row's sessions within one interval, only at their expiry.
Removing the binding (`DELETE /users/{user_id}/federated-identity`) returns the row to the pass.

The pass has these safety properties, because the lookup still returns one indistinguishable "not
found" for *deleted*, *moved out of the search base* and *a search base that exists but was never
the right one*:

- **Fail-OPEN.** An unreachable domain controller revokes **nothing**, and an account the pass asked
  about accrues no strike. An id-less row, never asked, is still struck (BACKLOG #3170).
  A fail-closed re-check would turn a directory blip into a total console outage during exactly the
  incident when operators need the console.
- **Two strikes** (`ad_session_recheck_strikes`, default 2) before any revocation.
- **A hold on an unreadable `userAccountControl`** ([ADR 0195](adr/0195-brake-the-ad-session-reconciler-on-an-undetermined-useraccountcontrol-wave.md)).
  An entry whose attribute is absent, empty or not an integer reads *undetermined*, apart from a set
  disabled bit and from "not found". Sign-in refuses it either way (BACKLOG #1639). The pass revokes
  a single undetermined account only when it is the only one known and the same pass read the
  attribute on another account. Otherwise it holds every undetermined account: no revocation, strike
  count reset to 0. The rest of the estate is reconciled as usual. Each pass that holds audits
  `auth.ad_reconcile_held` and raises the `ad_reconcile_held` alert. Once more than one has been seen, the hold stays until no
  signed-in account reads undetermined. So within one engine process, attrition cannot release the
  last one. The hold's latch does not survive a restart, though. If sessions end until one held
  account is left, and the engine then restarts, the restarted engine knows only that one. It
  treats it as a lone undetermined account. So when a pass also reads the attribute on another
  account, the engine strikes the formerly held account. It revokes that account once its strikes
  reach `ad_session_recheck_strikes` (2 at the default). Held accounts count in
  the population the breaker below judges. That weakens the breaker while a hold stands; ADR 0195's
  amendment of 2026-10-11 states by how much. A pass the breaker aborts still writes the held row.
  The hold rule is fixed, with no setting
  and no floor. **The cost:**
  two genuinely disabled accounts whose attribute the bind account cannot read keep their sessions to
  the absolute cap.
- **A mass-revoke circuit breaker.** An `ad_user_search_base` that names the wrong OU, an OU
  reorganisation that moves the users out of it, or a service account that lost read rights on the
  user entries while it can still read the base, answers "not found" for *every* user. A base that
  was deleted or moved, or that the service account may not read at all, usually does not: the
  search ends with a result code, which is the configuration refusal described below (BACKLOG
  #3010). Which of the two a directory answers is not measured against a domain controller. A pass whose revocation
  set exceeds **both** `ad_session_revoke_max` (5) **and** `ad_session_revoke_max_fraction` (0.34) of
  the probed population **aborts**: nothing is revoked, nothing is written, the engine logs at ERROR
  and audits `auth.ad_reconcile_aborted`, raises the `ad_reconcile_aborted` alert, and the condition
  latches until a clean pass. A whole-directory outage audits `auth.ad_reconcile_skipped` instead, and
  one such pass raises no alert. A run of `ad_reconcile_outage_passes` of them (3 by default) pages
  once, and the first pass that reaches the directory resolves it (BACKLOG #3709;
  [CONFIGURATION.md](CONFIGURATION.md) has the row). Both thresholds
  must be exceeded — the floor alone would sign out a five-person site, the proportion alone would fire
  on a genuine 3-of-3 offboarding — so it trips only on a change that is simultaneously large and broad.

When the hold's, the breaker's and the referral's alerts resolve themselves, and where they never do, is stated
once, in [CONFIGURATION.md](CONFIGURATION.md#when-the-reconcilers-alerts-resolve-themselves).

Revocation is therefore bounded by *interval × strikes* (10 minutes at the recommended 300 s) within
one process's life, while each pass probes the account; it is not immediate.

**What a restart loses** (vault BACKLOG #3689). The strike counts, the hold and the record of when
each account was last probed are process memory, and a process runs its first pass one interval
after it starts. So, at least: a process that restarts more often than *interval × strikes* never
revokes, through the reconciler, an account that must strike, such as a disabled or absent one; one
that restarts more often than one interval runs no pass and revokes nothing; and while
`ad_session_recheck_max_users` is below the number of signed-in accounts, a fresh process starts
its rotation again in user-id order, so an account the rotation does not reach before the next
restart is never probed, and neither its disable nor its role or scope change reaches its sessions through the reconciler.
What a restart does to the hold is in
[ADR 0195](adr/0195-brake-the-ad-session-reconciler-on-an-undetermined-useraccountcontrol-wave.md),
*What a restart does to the hold*.

One LDAP bind per signed-in directory user per pass is the cost —
`ad_session_recheck_max_users` (200) caps it, and it is zero when nobody is signed in. An off-loopback
PHI deployment serving AD accounts gets `ad_session_recheck_seconds = 300` by default; setting it to `0` is a declared loosening, not a neutral choice.

A referral is not an outage (BACKLOG #2538). A probe answered with an LDAP referral leaves that one
account unjudged: no strike, no revocation, and no answer on record. Every other probe in the pass
is judged as usual, so a disabled or absent account whose user search answered cleanly is still
revoked. A pass with any referral audits `auth.ad_reconcile_referred` and raises the
`ad_reconcile_aborted` alert with reason `directory_referral`, under its own source
`directory-reconciler-referral`. So it is its own instance, apart from the breaker's, and
acknowledging or suspending one does not silence the other. An `[alerts]` rule keyed on the event
type alone matches at least the breaker, the referral, the probe fault, the configuration refusal,
each paging refusal, the lasting outage and each account the directory keeps failing to answer for
(`directory-reconciler-unreached:<username>`, reason `account_unreachable`,
audited as `auth.ad_reconcile_unreached`, vault BACKLOG #3100; on a rolled-up pass, those entering
page once, under `directory-reconciler-unreached-rollup:<key>`, keyed by those accounts; the `ad_reconcile_outage_passes`
row of [CONFIGURATION.md](CONFIGURATION.md) states when),
and so does a source glob such as `directory-reconciler*`, which also matches the hold's
`ad_reconcile_held`. To mute only the referral, a rule names its source exactly. The alert's text
names `ad_user_search_base`, `ad_group_search_base` and `ad_bind_dn`. A bind response that carries a
referral, the service account's included, is a referral too (BACKLOG #3010). ldap3 cannot decode its
hosts, so the ERROR line names none. A service-account bind answered with the referral code and no
referral field is refused as a referral as well (BACKLOG #3017). When it resolves itself is
stated once, in
[CONFIGURATION.md](CONFIGURATION.md#when-the-reconcilers-alerts-resolve-themselves).
Referred accounts stay in the mass-revoke breaker's count, as unreachable ones do. Left out, a referring group base would
trip the breaker on any handful of genuine disables. A base in another domain of the forest
refers on every pass. Read as an outage, it would stop revocation on a first deployment without a
page.

The two bases fail differently. A referring user search base refers every probe that searches,
so the pass judges no account it asked about and revokes nothing, like an outage, but it still pages. A referring
group search base
refers only the accounts the user search found enabled. Disables and deletions still revoke, but a
role or channel-scope change in the directory does not reach those accounts' sessions while it
lasts.

A probe that raises something other than an LDAP error, such as a malformed entry the engine cannot
read, is a probe fault. So is a response ldap3 cannot decode, on the service bind, the user search
or a page of the group search (BACKLOG #3010): the directory answered, so it is not an outage. A
bind response carrying a referral is the exception: it is a referral, above. A probe fault
fails open for that one account (BACKLOG #2241), and it is not a
directory outage (BACKLOG #3100). Each such probe is logged at WARNING by name, and the rest of the
estate is still reconciled. A pass with any fault logs one ERROR naming no account and audits
`auth.ad_reconcile_faulted`. It also raises the `ad_reconcile_aborted` alert with reason
`probe_fault`, under its own source `directory-reconciler-probe-fault`. If every probe faults or
fails, at least one a fault, the pass judges no account it asked about and revokes nothing, like an
outage, but it still pages, and it still strikes an id-less row (BACKLOG #3170). A pass where every
probe fails and none faults is a plain outage, and pages nobody until a run of them lasts
`ad_reconcile_outage_passes` passes (BACKLOG #3709). A
connection, timeout or name-lookup error that escapes the directory layer is still read as
unreachable. So is at least an operating-system error saying the network or host is unreachable,
down or reset. Another network-class error can still read as a probe fault and page.
**The cost:** while a fault repeats, that account's sessions are never revoked by the
reconciler, so they run to the absolute cap. That cap is the only bound; the alert makes the gap
visible and limits nothing. A pass with a fault marks no clear of the breaker, the hold or the referral. When it resolves is stated once, in
[CONFIGURATION.md](CONFIGURATION.md#when-the-reconcilers-alerts-resolve-themselves). Step-up
refuses the account with outcome `probe_fault`.

A search the directory refuses with noSuchObject, invalidDNSyntax or insufficientAccessRights is a
configuration refusal (BACKLOG #3010). A search base that was deleted or moved, or that the service
account may not read, answers so for every account on every pass. Before #3010 the engine read that
as "not found", which struck every account and tripped the breaker on a large enough estate. Nor is
it read as an outage, which would page only once the outage lasted. The refused account is left unjudged: no strike, no
revocation. A pass with any such refusal logs one ERROR naming the code and no account, audits
`auth.ad_reconcile_misconfigured`, and raises the `ad_reconcile_aborted` alert with reason
`directory_misconfigured`, under its own source `directory-reconciler-misconfigured`. If every
probe is refused, faulted or fails, at least one refused and none referred, the pass aborts as
`directory_misconfigured`: it judges no account it asked about and revokes nothing, but it pages.
Like the fault's, that alert has no inverse; an operator resolves it, and a pass with such a
refusal marks no clear of the breaker, the hold or the referral. A service-account bind the directory refuses with one of those codes
takes the same path, as a malformed `ad_bind_dn` does. One it refuses with invalidCredentials, as
a wrong or expired service password or a locked service account does, reads as an outage, so it
counts toward the lasting outage's page and each account's unreached window. On top of either,
every pass that meets a refused service bind raises `ad_reconcile_aborted` with reason
`directory_misconfigured` under a source of its own, `directory-reconciler-service-bind`, so one
fault can page twice, and a suspend of the other page does not mute it. That alert can resolve
itself, because a service bind can recover without a restart, as when a lockout ends. When it
resolves, and where it never does, is stated once, in
[CONFIGURATION.md](CONFIGURATION.md#when-the-reconcilers-alerts-resolve-themselves).
Each probe still sends its own service bind, so a refused password is sent again for every
account a pass probes, and each try with a wrong password counts toward the service account's
lockout. **The cost:** while the
refusal lasts, the refused accounts' sessions are never revoked by the reconciler, so they run to
the absolute cap. Other result codes that are not an answer, such as busy or unavailable, are an
outage. A second-factor step-up and a passkey assertion, which probe the directory before they
grant, refuse the account with outcome `misconfigured` for one of those codes, and as for an
outage for a service bind refused with invalidCredentials. At least two other step-up legs refuse it
as `directory_unavailable`, the reason each gives for any directory error: the password step-up, a
live re-bind, and the federated step-up's directory lookup.

A group search the engine refuses for its own bound, past `[auth].ad_group_search_deadline` or
past its cap on groups or pages, reads that account as unreachable (vault BACKLOG #3696). A disable
or deletion still revokes it, because the user search runs first, but a role or channel-scope
change in the directory does not reach its sessions while that lasts. Unlike an outage it pages, once per account as the account enters
that state, and audits `auth.ad_reconcile_paging_refused` naming the account. The bound and the
page are stated in [CONNECTIONS.md](CONNECTIONS.md#table-b--per-service-resource-strategy-asvs-1313),
the Active Directory rows.

### The engine session is independent of the IdP session (ASVS 7.6.1)

The engine mints its own session at sign-in. That session does not follow the identity provider
(IdP) session that started it. The engine has at least two IdPs. One is the OIDC issuer behind federated sign-in.
The other is the on-premises Kerberos key distribution center (KDC) behind Windows SSO. Both
sign-in legs ship off (`[auth].oidc_enabled` and `[auth].kerberos_enabled` default to `false`), so
this describes a site that turns one on.

At least these events bear on a live engine session:

| Event | What it does to a live engine session |
|---|---|
| The user signs out at the IdP, or the IdP ends or revokes its own session | Nothing. The engine has no back-channel logout receiver, so it hears nothing from the IdP. |
| The user signs out of the engine | Ends the engine session only. The engine sends no RP-initiated logout, so the IdP session stays. |
| The Kerberos ticket the user signed in with expires | Nothing. The engine does not read the ticket's lifetime, so no cap depends on it. The directory rows below can still end the session. |
| Time passes | The session ends at the soonest of its caps: the idle and absolute limits for every session, plus the federated caps for an OIDC one. The *Session age* row of the [signal table](#contextual-and-environmental-security-inputs-asvs-813--814) names them. |
| The wall clock steps backward | Every session last used after the new time fails the engine's session check until the clock passes that use again. A failed check revokes the session. The engine fails closed rather than age it wrongly. |
| The directory disables or deletes the account | The directory reconciler can end every session of the account. The row for a change made in Active Directory, in the [revocation table](#a-revoked-privilege-reaches-the-next-request-with-exceptions-asvs-832), gives the rule. Each engine process keeps its count in memory, so a restart sets it back to 0. |
| A directory group change alters the account's roles, or withdraws or narrows its channel scope | The reconciler ends every session of the account on the first pass that sees the change. A pass can revoke nothing, as *Directory session reconciliation* explains. The account's next sign-in also ends its other sessions. |
| An administrator edits the engine's AD group-to-role or group-to-scope map | Ends every session of at least these accounts: each whose stored row reads as an enabled directory account, whether or not its record passes its integrity check; each whose stored row has a timestamp or counter cell that does not parse, as *What an admin user read reports* says; and each whose integrity check fails, whatever its row reads. A row with such a timestamp or counter cell and an id cell that is empty or not text is not named. On a store with no integrity key no seal is checked, so a row edited to read as local or disabled is taken as it reads, and its sessions are not ended. A named account's sessions are revoked, not only refused, so a repair of its row does not bring them back. |
| An administrator edits or deletes a custom role | Ends every session of at least these accounts: each whose stored role rows hold the role, whether or not its record passes its integrity check; each whose stored role rows do not parse, or whose stored row has a timestamp or counter cell that does not parse, as *What an admin user read reports* says; and each whose integrity check fails at the save's step-up gate, whatever its rows read, so an account that does not hold the role is ended too. A row with such a timestamp or counter cell and an id cell that is empty or not text is not named. The save reads the accounts again with no integrity check, after an edit commits and before a delete does. Once the change and its revoke complete, each account the gate named that, at that second read, neither holds the role in its stored role rows, nor has role rows that do not parse, nor a users row with a timestamp or counter cell that does not parse gets a `role.sessions_revoked` row naming it. On a store with no integrity key no seal is checked, so a role row deleted outside the store reads as no holder. |
| An administrator binds, rebinds or unbinds the account's federated identity | Ends every session of the account, a first bind included. |
| An administrator signs the user out with `DELETE /users/{user_id}/sessions` | Ends every session of the account. |
| An administrator disables the user in the engine | Ends every session of the account. Each request also refuses a disabled account. |

**For OIDC, the engine does bound the time since the IdP authentication event.** It sends `max_age`
and requires `auth_time`, as [Federated sign-in](#federated-sign-in-oidc-browser-only--adr-0142)
says under *Time since the IdP sign-in is bounded too*. **A Kerberos session has no such bound.**

**Besides the reconciler, at least two paths that consult the directory can end a live
session.** A sign-in that finds the roles or the channel scope changed ends the account's other
sessions. At the directory re-bind, enough wrong passwords end the session through its re-proof
budget (BACKLOG #1138). A disabled account's sign-in is refused, and ends no session. The step-up,
MFA and passkey legs also look the account up in the directory. They refuse an account the
directory does not confirm, and that refusal ends no session. Every federated
account is also a directory account, so the reconciler reaches both legs. One exception: it skips a
federated binding on a row with no directory id. When it revokes, it never disables or deletes the
engine account itself.
[Directory session reconciliation](#directory-session-reconciliation--propagating-an-ad-disable-adr-0079-mechanism-2)
has the full rule, including when a pass revokes nothing. For the timing, see the row for a change
made in Active Directory, in the
[revocation table](#a-revoked-privilege-reaches-the-next-request-with-exceptions-asvs-832). The
reconciler does not see at least these: a sign-out or revocation at the IdP, a password reset in
the directory, and an account expiry or lockout. Of the account's status flags, the pass reads only
the disabled flag.

**Why the engine keeps its own session.** The owner kept back-channel logout out of scope
([ADR 0142](adr/0142-federated-sso-oidc-authorization-code-pkce-relying-party-hybrid-ad-backed.md)
Amendment B.2). A receiver would add a new unauthenticated POST surface. The reconciler already ends
a disabled account's sessions. Windows SSO hands the engine its Kerberos ticket through the Simple
and Protected GSSAPI Negotiation Mechanism (SPNEGO). The engine's SPNEGO library, pyspnego, does
not expose the ticket's lifetime. The project declined to fork or patch it to get one. A fixed
fallback in its place would look like a directory bound when it is not
([ADR 0079](adr/0079-kerberos-idp-session-coordination.md), amendment of 2026-07-21). So the
engine bounds its own sessions with short caps, and the reconciler carries directory changes.

**To narrow the gap, an operator can at least:**

- lower `[security].max_session_hours` or `[security].sign_out_after_idle_minutes`, which bound every
  session on both legs;
- for OIDC, set `[auth].oidc_session_max_hours`, or lower `[auth].oidc_max_age_seconds`;
- keep the reconciler on, and shorten its window: lower `[auth].ad_session_recheck_seconds`, or raise
  `[auth].ad_session_recheck_max_users` on a large estate. Setting the interval to `0` turns the
  reconciler off, and that is a declared loosening. Lowering `ad_session_recheck_strikes` also
  shortens it, but weakens one of the safety properties that
  [Directory session reconciliation](#directory-session-reconciliation--propagating-an-ad-disable-adr-0079-mechanism-2)
  lists;
- end another user's sessions at once with `DELETE /users/{user_id}/sessions`, or by disabling the
  user in the engine. Both refuse the caller's own account with `400` (BACKLOG #1149 for the
  route). For your own sessions, Sign out ends the current one. `DELETE /me/sessions` ends the
  others, but asks for a fresh step-up first, except under `[auth].require_action_step_up = false`
  ([CONFIGURATION.md](CONFIGURATION.md#auth--authentication--rbac); CORRECTED 2026-11-26, vault
  BACKLOG #8391: this named no exception). With `[auth].require_action_step_up` on (the
  default), a Kerberos session can give that step-up only by password. So a Kerberos session on a
  passwordless or smartcard-only account cannot end its other sessions this way. Under
  `[security].require_mfa` a Kerberos session that has proven no engine factor is MFA-pending,
  and `DELETE /me/sessions` refuses it whatever password it proves. On an account that holds an
  engine factor it proves that factor at `POST /auth/mfa-verify` first; on one with no factor it
  enrols one, which for a directory account needs an administrator-issued enrolment code
  (ADR 0207, BACKLOG #1149). Until
  then an administrator ends those sessions with `DELETE /users/{user_id}/sessions`;
- end sessions in bulk with `DELETE /sessions`, which keeps the caller's current session only when
  the revoke re-stamps it and otherwise ends it too, or from the host with
  `messagefoundry admin-revoke-sessions`, which keeps none (BACKLOG #2614). What these and the
  per-account revokes above may miss, and when a revoke ends the session it was asked to keep:
  *Limits of the session sweep* under
  [Federated sign-in](#federated-sign-in-oidc-browser-only--adr-0142).

[CONFIGURATION.md](CONFIGURATION.md) documents each setting.

### Session inventory & targeted revocation (WP-10)

Users and admins can see and revoke individual sessions (ASVS 7.5.2 / 7.4.5):

- **`GET /me/sessions`** — your active sessions (created/last-used/expiry/client; the current one is
  flagged). The session `id` is the session's `token_hash` (a one-way hash of the opaque token, safe to
  expose).
- **`DELETE /me/sessions/{id}`** — revoke one of **your own** sessions (ownership-checked: another
  user's id returns 404, never revealing or touching it). **While `[auth].require_action_step_up`
  is on (the default), gated on a fresh password re-proof bound to the `session_terminate`
  action** (ASVS 7.5.2 — see the route table above): the sign-in you already hold does not unlock
  a terminate, and the grant is single-use. With it off, see
  [CONFIGURATION.md](CONFIGURATION.md#auth--authentication--rbac). CORRECTED 2026-11-26 (vault BACKLOG #8391): this bullet named no exception.
- **`DELETE /me/sessions`** — "sign out everywhere else": revoke all your other sessions. The
  current one is kept only when the revoke re-stamps it. Otherwise it is ended too, in the
  revoke's own transaction, or, where its own seal fails, by the seal-failure handler before a
  fallback sweep ends the rest; *Limits of the session sweep* under
  [Federated sign-in](#federated-sign-in-oidc-browser-only--adr-0142) says when. Same
  `session_terminate` re-proof gate.
- **`DELETE /users/{id}/sessions`** (`users:manage`) — admin force-sign-out of a user (offboarding /
  suspected compromise).

The two self-service terminates are **re-proof-only** step-ups, with no second-factor gate in front
of the re-proof. Under `[auth].require_action_step_up = false` a live session window stands in for
the re-proof, on both JSON routes and their console twins, and the second-factor gate stays
skipped ([CONFIGURATION.md](CONFIGURATION.md#auth--authentication--rbac); CORRECTED 2026-11-26,
vault BACKLOG #8391: this named no exception). Neither is open to an MFA-pending session (below), so an operator with no factor
under `[security].require_mfa` enrols first, and the enrolment that binds the factor satisfies the
session. The re-proof is the session's own step-up leg: the password or directory re-bind, or for
an `oidc` session the IdP leg, which the console twins (`POST /ui/account/sessions/{session_id}/revoke`
and `POST /ui/account/sessions/revoke-others`) reach through `/ui/reauth`. The JSON routes have no
federated leg, so while `[auth].require_action_step_up` is on (the default) a bearer client holding
an `oidc` session cannot pass them. A pending session on an account that has a factor
must prove it first, at `POST /auth/mfa-verify`, `POST /ui/mfa` or the code/passkey leg of
`/ui/reauth` (an `oidc` session's `/ui/reauth` sends it to `/ui/mfa`). Until it does, no step-up mints a `session_terminate` grant for it, and both terminate routes refuse
it with `X-MFA-Required` (ASVS 6.3.3, BACKLOG #1951). A pending session on an account with **no**
factor, which `[security].require_mfa` covers, is refused the same way (BACKLOG #1149, ASVS 7.5.2):
no step-up mints it a `session_terminate`, `save_ends_own_sessions` or `revoke_all_sessions` grant,
the JSON terminate routes answer `403` + `X-MFA-Required` with a detail that names enrolment, and
the console twins send it to `/ui/account?m=enroll_first`, as does `/ui/reauth` when asked to
re-prove for a terminate. It may still reach at least enrolment and sign-out. On the JSON plane
a pending session reaches at least the routes in `_MFA_EXEMPT_ROUTES` in `api/security.py` and
the routes whose gate passes `mfa_gate=False`; enrolment is one of the latter. This refusal adds a step,
not a bar, against a holder of a local account's password alone: that holder may enrol a factor of
its own first, which satisfies the session, and then end sessions. A directory account's first
enrolment needs an administrator-issued enrolment code (ADR 0207), so there it holds.

Changing the password also ends every session, and it follows the same rule (BACKLOG #1954). A
pending session on an account with a factor gets `403` + `X-MFA-Required` from `POST /me/password`,
and the console's password page sends it to `/ui/mfa`. Both refusals are audited as
`auth.mfa_denied`. One exception: on a local account `[security].require_mfa` covers that holds a
passkey but no TOTP, the console's password page sends a pending session to the enrolment page
instead, unaudited, while `POST /me/password` still answers `X-MFA-Required`. An account with no factor never reaches that refusal, and it cannot rotate from a
pending session either. A pending session on a local account with no factor means
`[security].require_mfa` covers it, so `POST /me/password` refuses it with `enrol an authenticator
app first` until TOTP is on, and the console sends it to the enrolment page (ADR 0197 Amendment A).

At least one shipped path makes an account must-change **and** leaves it a factor: an
administrator password reset, which keeps the account's factors. An account with TOTP proves it
first, then rotates. The must-change confinement lets `POST /auth/mfa-verify` through for it, and the
console sends it to `/ui/mfa` before the password page. A passkey-only account proves its passkey on
the console, through `POST /ui/reauth/webauthn`, because the JSON plane has no passkey leg. So a
JSON-only client cannot rotate it. Before this change such a client could rotate it and then do
nothing else. Its next sign-in was pending, with no way to prove a passkey there. Under
`[security].require_mfa` a covered passkey-only account rotates only once it holds a way past
the sign-in lock. The route's courtesy check, `must_enrol_before_rotating`, asks before the
current password: `_has_way_past` counts TOTP or a passkey recorded as discoverable under the
configured `rp_id` (ADR 0197 Amendment A, wave 2; BACKLOG #3937). The rotation itself asks in
the same order before it hashes. It judges the TOTP first. Only where that TOTP is no way past and
a passkey can count does this early check read the passkey set, through the verified read
`_has_way_past` uses. It refuses an account with neither. The store's conditional write judges
the TOTP again itself before its lock, counts that judgement under the lock only for the cell it
judged (BACKLOG #3948), and reads the passkey set under its lock on every conditional rotation.
Without the `[webauthn]` extra the write counts no passkey, as `_has_way_past` counts none.
One whose passkeys are not discoverable must also enrol a factor that is a way past
before it rotates, so after the passkey it goes to the enrolment page, and only then to the password
page. Such an account exists only where its passkey came before the requirement covered it, or
before wave 2: a store from before ADR 0197 Amendment A, a site that turned `require_mfa` on or
widened its scope later, or an account promoted to Administrator under the `administrators` scope. A directory
account is not refused here: `POST /me/password` answers it with the usual 400 and changes nothing.
The owner ruled on 2026-09-24 to keep this behaviour as built.

Every targeted revoke is audited (`auth.session_revoked`, with scope + actor). So is each run of the
per-user session cap that revokes anything. Its row has scope `cap`, the number of sessions it ended
and the cap it applied. It is written under the name of the user who owned them, with the address of
the sign-in or second-factor step that ran the cap. The count includes sessions already past their idle or absolute limit,
which the cap also ends. The **web console** surfaces
this: an **Active sessions…** view in the account menu lists your sessions and offers per-session
revoke + "sign out everywhere else". The console renders **no Revoke button on the current session**,
so the list cannot leave the operator mid-request; *Sign out* is the console's way to end it. That is
a property of the **page**, not of the API — `DELETE /me/sessions/{id}` checks ownership only, so it
accepts the caller's own current session id and revokes it. The **Users** page has a **Revoke
sessions** action for admin force-sign-out. It refuses the caller's own account (BACKLOG #1149). An
operator ends their other sessions from the **Active sessions…** view instead, and the current one
with *Sign out*, since that view cannot end it.

**Changing a second factor offers to end your other sessions (ASVS 7.4.3, BACKLOG #1147).** At
least these four console lanes change a second factor: confirming a TOTP enrolment, turning TOTP off,
adding a passkey and removing one. On success, each offers to sign out every other session of the
account and keep this one. The enrolment confirm shows the offer in its own response, below the
recovery codes. The other three set a single-use mark on the session. The next account page that
session loads shows the offer and spends the mark. So a typed `/ui/account?m=mfa_off` shows the
notice and no offer, and so does a failed attempt or a disable of TOTP that was never on. With no
other session to end, there is no offer. The count is read with the revoke's own rule: every other
session not yet signed out, one gone idle included (BACKLOG #3393). It is what the revoke would end
when it is read, after the change, and at least a sign-in, the hourly reaper, a session-cap run or
another revoke before the click can still move it. A store fault while counting answers no offer
rather than an error, and the console keeps the mark for the next load. The
confirm and the passkey add rotate the session. The confirm's count is read after its own
session-cap run and excludes this session, and the passkey add marks the new token.
Accepting posts to `POST /ui/account/sessions/revoke-others`.
It asks for the same `session_terminate` re-proof as any terminate, or under
`[auth].require_action_step_up = false` a live session window
([CONFIGURATION.md](CONFIGURATION.md#auth--authentication--rbac)), then runs (CORRECTED 2026-11-26,
vault BACKLOG #8391: this named no exception). Declining means doing
nothing, and no session ends unasked. The mark is process-local, like the re-auth continuations. A
lost mark costs the offer, and the **Active sessions…** view still has the control. The page spends
the mark only once it has rendered, so a page that fails to render keeps the offer for the next
load. The JSON twins carry the offer as `other_sessions`, on `POST /me/mfa/confirm` and
`DELETE /me/mfa` (BACKLOG #3393): the same count, read after the change, 0 for a disable of TOTP
that was never on, and `null` when the engine could not count. A client would offer `DELETE /me/sessions` when it is not 0, and nothing ends
unless it calls that. Passkey add and removal have no JSON route. A password change is unchanged: it
ends every session, the caller's included.

The offer covers factors the engine holds, on local and directory accounts alike. A password or
factor changed in Active Directory, or at an OpenID Connect provider, never reaches the engine. The
engine cannot offer anything at that moment, so those changes are a stated boundary of this control
(owner ruling 2026-10-10).

**Signing in again ends the session the browser held (ASVS 7.2.4).** Each console sign-in leg (the
password form, Windows SSO and federated sign-in) answers with a cookie that replaces the browser's
session cookie. Once the new sign-in succeeds, the engine revokes the session the browser presented
and audits `auth.session_revoked` with scope `superseded`, under the name of the user who owned
that session. A session that was already over is ended with no row. When the owner's
admin-issued temporary credential is past its deadline, a gate would end the session too, so it
gets the gate's `auth.temp_password_expired` row instead, with `"at": "superseded"` and the same
`session` and `presented` references (BACKLOG #3749). The supersession itself ends only that one
session and runs only when the sign-in succeeds; other controls at sign-in, such as a directory
role change, can end more. It runs before the per-user session cap, so the cap does not push out another
device's oldest session to make room for the one being replaced.
Federated sign-in reads the cookie on its start leg, because the identity provider's redirect back
is cross-site and the browser withholds the Strict cookie there. Windows SSO has no such hop, so a
cross-site link straight into `/ui/sso` presents no cookie. That prior session is then not ended
and stays valid until it expires. The two bearer sign-in routes, `POST /auth/login` and `POST /auth/negotiate`,
return a token and replace none, so ending a client's old token is the client's own act. On
`POST /auth/login` the client can do it in the same request: a `supersedes` field in the body names
the token being replaced, and the engine ends it as the console legs do, before the cap counts.
`POST /auth/negotiate` has no body and revokes nothing. The VS Code extension and the Python
engine client (`EngineClient.login`) both name the token they replace in `supersedes`. The Python
client names only a token the engine issued to it, never one adopted with `set_token`.

Every elevation gives a session a new token: completing MFA, a step-up, a passkey ceremony or a
password re-check. The supersession finds and ends the presented session in one write on its row,
so an elevation cannot land between the two (BACKLOG #2146). If the supersession runs first, a later
elevation on that session fails and asks the user to sign in again.

**An elevation that finished first is followed (vault BACKLOG #3028,
[ADR 0210](adr/0210-session-supersession-follows-a-time-bounded-retired-hash-lineage.md)).** An
elevation in another tab can finish while the sign-in is still in progress, before the supersession
runs. On federated sign-in that window includes the round trip to the identity provider, because
the presented token is read on the start leg. The presented token then names no session. So each
rotation records, in its own store transaction, which token hash replaced the old one, and the
supersession follows those links, up to 32 elevations in a row, and ends the session at the live
end, in the same transaction as the revoke. The audit row names that session and, in a `presented`
field, the hash the browser presented.

The link is followed for a bounded time: `[auth].oidc_flow_ttl_seconds` plus 120 seconds, which is
420 seconds at the default. The session reaper deletes a link only once the link's age on the
store's clock exceeds the bound plus the reaper's 600-second step tolerance. So it deletes a link
younger than the bound in real time only after the store's clock has gained more than 600 seconds
on real time since the link was written; the last case below is one way that happens.
**At least these cases stay
open**, and in each the session lives on under the token the elevation handed out, until it expires,
as before this change:

- an elevation that a second holder of the same token completed longer ago than the bound;
- a sign-in that runs past the bound, which a slow identity provider or directory can cause, since
  their timeouts bound each call and not the whole sign-in;
- more than 32 elevations on one session inside the bound;
- a step of the store's own clock between the elevation and the sign-in, which moves the bound by
  the size of the step, in either direction. The store stamps each link and measures the bound on
  that one clock (vault BACKLOG #4276). On PostgreSQL and SQL Server it is the database server's,
  so a step of an engine host's clock, or skew between engine hosts that share the store, does not
  move the bound there. **On SQLite it is the engine host's own clock**, which SQLite reads and on
  which every engine shard runs, so on SQLite a step of that host's clock still moves the bound;
- on PostgreSQL and SQL Server, a forward step of the database server's clock larger than the
  session reaper's step tolerance (`_SESSION_REAP_STEP_TOLERANCE`, 600 seconds) while a reaper
  pass runs. The reaper's step guard reads only the engine's clock, so it cannot see that step, and
  the purge then deletes links still inside the bound. The deletion stands after the clock is set
  right.

**A retired token authenticates nothing.** No session read, the validator included, consults the
links; only a revoke follows them, at a sign-in's supersession or at a sign-out (below). For the
length of the bound, a retired token has one power at a sign-in: presented at a sign-in that
succeeds, it ends the session it became. That power is new, and
it can only end a session, never open or extend one. Whoever held that token before the elevation
could already end the session with `POST /auth/logout`; the link lets them do it for the length of
the bound after the elevation too, through a sign-in whose first credential passes; with MFA
required, the supersession runs when the password-only session is minted, before the second factor,
so a password alone is enough. A store
clock that stepped back between the elevation and the sign-in lengthens that time by the step; the
reaper's clock-step guard does not cover this. The links are not under
the session integrity seal (BACKLOG #2592): a forged link can only direct a
revoke, and a revoke needs no key on any backend.

**A sign-out follows the links too, for far less time (BACKLOG #3715).** An elevation in another
tab can re-key the session while a sign-out is in flight, and the sign-out then ends the session
under its new token, in the same transaction as the revoke. `POST /auth/logout` follows links
written up to 5 seconds before its request arrived; the slack covers a link stamped before its
rotation commits. The store measures that window back from its own clock, which stamps the link
too, as the bound plus the time since the request arrived on the engine's monotonic clock, so on
PostgreSQL and SQL Server clocks that differ between engine hosts do not move it. Its sign-in check proved the
token live after the request arrived, so any link from it was written after that proof, and the
route gains no reach. `/ui/logout` carries no credential, so it follows links written up to 5
seconds before the call. **That is a separate power, credential-free and end-only:** for 5 seconds
after an elevation, anyone who presents the RETIRED token to `/ui/logout` ends the session it
became, with no sign-in. It cannot open or extend a session. At least these cases stay open, and
the session lives on under its new token: an elevation older than the bound, more than 32
elevations in a row inside it, and a step of the store's own clock between the elevation and the
sign-out, which moves the bound by the step; on SQLite that clock is the engine host's. The `auth.logout` row names the
session's owner as actor, its `outcome` is `revoked`, and a `presented` field holds the hash that
was presented. The `outcome` is `lapsed` instead when the session's own clock checks fail at the
revoke, or when the session passes them but the owner's admin-issued temporary credential is past
its deadline, the test `identity_for_token` applies under every gate (a disabled account excepted,
as that check excepts it). At least a session over its idle or absolute limit fails the clock
checks. A row the revoke ended that then does not parse is reported as failing its integrity
check, and its sign-out is recorded `revoked` whatever its clock, with the session reference and the
caller as actor where one is named, because neither its clock fields nor its owner can be read
(BACKLOG #5505). The temporary-credential case also writes the gate's `auth.temp_password_expired` row, with
`"at": "logout"` and the sign-out's client address. A `lapsed` row still names the owner. If the
owner cannot be read, the temporary credential is not checked, and a session that passed its clock
checks is recorded `revoked`. So is a session minted under an older session epoch than its
account's, which a gate would end: the sign-out reads the account after its revoke, so a
whole-account revoke landing between the two would make a session that was live look stale. The
owner is read through the ended row's `user_id`, which the revoke does not check against the row's
seal (BACKLOG #3716), so a tampered row could let another account decide the outcome and whether
a lapse row is written, and put that lapse row on it; on `/ui/logout`, which names no caller, the
`auth.logout` row's actor is that account too.

**A refused sign-out audit write is logged, not raised (BACKLOG #3884),** so `/ui/logout` still
clears the cookie. That row is then missing, with an ERROR log line; the line names the session
when the sign-out ended one. A fault in the revoke itself still raises: that request answers 500,
the cookie stays set and a live session stays live. A failed owner lookup on `/ui/logout`, which names no caller, writes
the row with no actor, so it does not reach that user's security-events feed. On a session that
passed its clock checks it also leaves the temporary credential unchecked, as above.

**`/ui/logout` audit rows for sign-outs that end no session are bounded (BACKLOG #4735).** A
request to `/ui/logout` whose session cookie ends no session writes an `auth.logout` row with
`outcome` `nothing_to_revoke`, and the route needs no credential, so the engine bounds those rows.
Each source begins at most 3 such row writes in any 60 seconds, and all sources together at most
120 begun. A source is the caller's address, folded as the sign-in limiter folds it, and every
caller with no address shares one source. So ten distinct sources flooding the route write 30 rows a
minute and leave the other 90 rows to everyone else, 30 more sources' worth. Forty sources at their
share fill the 120 ceiling, and then no source writes its own row until earlier rows age out of the
window.

A sign-out past either limit is not written as its own row but counted. The count is written in an
`auth.logout` row with no actor and no client, `outcome` `unrecorded` and `"count": N`, the
sign-outs left unwritten since the last such row, and at most one such row is begun in any 60
seconds. The slot is spent when the write starts, so count-row writes that stall can land together.
A WARNING log line gives the same N once the row is written. Its own outcome keeps a reader
that counts `nothing_to_revoke` rows from reading it as one sign-out. Only a sign-out that names no
caller and ends nothing writes the count: the first one past a limit writes it at once, unless a
count row was attempted in the 60 seconds before, since a count-row write that is refused or
cancelled spends that window's one slot too. A sign-out through `POST /auth/logout` never writes
it. The row's time is when its write began, not when the misses it counts arrived. When only the
audit writes are refused, the ERROR line each refused row write logs is bounded the same way. When
the whole store refuses, that bound does not apply: the revoke's own store write raises before any
row is attempted, so each request that passes the route's origin check (`assert_same_origin`) and
carries a non-empty session cookie answers 500, the cookie stays set and a live session stays
live, and nothing bounds the errors those requests log.

**What the count can miss.** A count stays in memory until a later sign-out that names no caller
and ends nothing arrives after the 60 seconds, so the misses at the end of a flood are written only
then, and a restart of either kind, graceful or not, loses a count not yet written. A count-row
write that is refused or cancelled puts its count back for the next count row, but it has spent
that window's one count row.

At least these limits stay as well. Callers the engine sees under one folded address are one
source: at least every caller behind one NAT or egress address, every caller behind a proxy whose
forwarded address the engine does not trust, every loopback caller (so every caller of an engine
on its default loopback bind), every caller with no address, and every caller whose forwarded
address reads `unknown`, which shares the no-address source. Three misses from any of them then cost the rest their own rows for the window, and only
the count records the others. The source is the whole address, so an IPv6 host that holds a /64 can
be 40 sources by itself and fill the ceiling. The bound and the count are in-process, so each engine
shard keeps its own. Nothing prunes `audit_log` (see [retention](CONFIGURATION.md#retention)), so the
rows still grow, by at most 121 rows begun a minute for each engine process. Each bound is charged
when a row's write starts, not when it lands, so the rows of writes that stall can land together,
more than 121 in one minute.

**The bound is on the audit row, not on the request.** Every request to `/ui/logout` that passes
the route's origin check (`assert_same_origin`) and carries a non-empty session cookie still runs
the sign-out's revoke, a store write transaction, whether or not it ends a session: on
SQLite its `UPDATE` takes the store's write lock even when it matches no row, and that competes with
message ingress commits. Nothing in the engine bounds those requests, so treat `/ui/logout` as an
unbounded store-write surface to any caller that can reach the console, on the engine's own host or
beyond it. The bound never refuses a sign-out, though one that writes a count row waits for that
write too; a sign-out whose revoke raises answers 500, the cookie stays set and a live session
stays live (above). The bound never stops the row of a sign-out that ended a session, or of one that names its
caller, as `POST /auth/logout` does, though a refused audit write still loses such a row with an
ERROR line (above). Concurrent `POST /auth/logout` calls on one token each write a row, all but one
`nothing_to_revoke`, and that is kept on purpose, because each is an authenticated request.

A session's `id` is its token hash, and that hash changes whenever the session completes MFA or a
step-up. So an id shown on a sessions page can go stale. The console's revoke says "Nothing was
revoked" when the id no longer matches, rather than reporting a revoke that did not happen, and
`DELETE /me/sessions/{id}` answers 404.

### A restored store brings its sessions back, and only `messagefoundry restore` records it

A store restored from a backup brings back the whole store as it was when the backup was taken,
accounts and sessions included. **The engine records a restore only when `messagefoundry restore`
placed a SQLite store** (BACKLOG #2614). That command ends the unrevoked sessions it finds in the
store it places, expired ones included, and writes a marker into it. The first `serve` on that
store revokes again the sessions it finds and raises the global session epoch, writes one
`store_restored` audit row and raises a `store_restored` alert. What both revokes may miss:
*Limits of the session sweep* under
[Federated sign-in](#federated-sign-in-oidc-browser-only--adr-0142). The
[early-adopter guide](EARLY-ADOPTER-GUIDE.md#10-backup-restore--disaster-recovery) says what an
operator sees, and what a restore rolls back.

**Every other restore writes no marker** (BACKLOG #5092). At least these: a PostgreSQL or SQL
Server store restored with the database's own tools, such as `pg_restore`, point-in-time recovery
or `RESTORE DATABASE`, and a SQLite store put back by copying its files. Neither server backend
holds a marker (`consume_restore_record` returns nothing there). So the first `serve` ends no
session, writes no `store_restored` row and raises no `store_restored` alert, and the backup's
sessions are accepted until they expire or are revoked.

**One start-up signal that can catch such a restore is the audit anchor's, and only where it is
set up.** With `[integrity].audit_verify_on_start = true` and `[integrity].audit_anchor_file`
holding an anchor taken after the backup, the start-up audit walk reports the restored log as
truncated and raises an `integrity_drift` alert
([CONFIGURATION.md](CONFIGURATION.md#integrity) says how). That alert ends no session and writes
no `store_restored` row. Both settings are off by default, the anchor file is only as recent as
the operator keeps it, and it catches the restore only if audit rows were written between the
backup and the anchor. Other start-up signals may follow from what the restore rolled back, at
least a `config_changed` alert against the store's older baseline, but none of them records the
restore as one.

**After such a restore, before the first `serve`, an operator must by hand** (an in-place restore
under running engines skips that moment, so stop every engine process and cluster node on the
store before the restore):

- run `messagefoundry admin-revoke-sessions` against the restored store. It ends the sessions it
  finds, of any account, then writes one `auth.session_revoked` audit row, and says so when the
  store refuses that row or when the outcome of the revoke itself is unknown; *Limits of the
  session sweep* under [Federated sign-in](#federated-sign-in-oidc-browser-only--adr-0142) says
  what it may miss;
- re-apply the changes the restore undid. `messagefoundry restore --help` prints the statement of
  what a restore rolls back, and the guide lists its classes; it applies to these restores too.
  The source's audit log, or its off-host copy, lists the changes themselves.

### Security-event notifications (WP-L3-05, ASVS 6.3.5 / 6.3.7)

Users are notified of security-relevant changes to their account through **two** channels, the
out-of-band email and the `GET /me/security-events` feed. The bullets below cover both, and what
the email channel sends:

- **Out-of-band email to the affected user** (gated by `[auth].notify_security_events`, default on; it
  reuses the `[alerts]` SMTP transport and is sent to each user's **own** address — not the operator
  alert distribution list). Fired on: account **lockout** and the **first successful login after ≥3
  failed attempts**, or a step-up re-auth that clears such a run (suspicious-login signals, 6.3.5); and **password change**, **email change**, **role
  change**, **account disable**, and a **directory rename** of the username (credential changes,
  6.3.7).
  A notice for a change the directory drove names the directory, not an administrator, as what made
  the change. It closes with "If you did not expect this change, contact your MessageFoundry
  administrator" rather than "If this was you". That covers at least the
  directory rename, the directory's email change, a confirmed role change from the session
  reconciler or a directory sign-in's re-sync, and the reconciler's `account_disabled` when it read
  the account disabled (vault BACKLOG #3121). The notice for an administrator's confirmed role
  change, account disable or MFA reset closes that way too, since each route refuses a self-target
  (BACKLOG #6034). The
  MFA-reset notice says nothing about sessions.
  **A role-change or disable notice says only what its sender's evidence backs**, whether an
  administrator or the directory drove it (BACKLOG #6034). A role-change notice says the roles were
  changed, for a directory change to match the directory's groups, only when its sender confirmed
  that the role write committed. Otherwise it says the change could not be confirmed, in its
  subject too, and closes with "If you did not expect this notice" instead. A role-change or
  disable notice says the sessions already open on the account were ended only when its sender's
  revoke returned, and otherwise that this could not be confirmed. The BACKLOG #6034 comment above
  `_SESSIONS_ENDED` in `pipeline/security_notify.py` names at least the sender paths that reach the
  unconfirmed wording. An administrator's role change or disable whose revoke raises, given up on
  after its retries or at once on a defect, sends no notice at all, since the request fails first.
  The change has committed by then, and at least the same save's email-change notice goes unsent
  too, so the audit log is the record of it. A reconciler role revocation that wrote no role, and
  only ended sessions, sends `directory_sessions_ended` instead of a role-change notice.
  **CORRECTED 2026-11-26:** this said the directory role notice says the roles were changed to
  match the directory's groups and, *"like the disable notice"*, that the sessions already open on
  the account were ended, *"which both of its senders do first"*. Both directory senders also
  send it after a role write or a revoke that raised.
  A role-change notice from an administrator's confirmed write names the new role set, each role by
  its id; a directory one names none, since the sign-in re-sync passes the set it tried to write.
  The federated link and unlink notices name the identity provider when the event carries its
  issuer. A directory notice that carries a client address names it as the address of the request
  MessageFoundry was handling, not of a sign-in, since nothing on the event says which kind of
  request it was. Each of those values is replaced by a placeholder when it holds a character that
  is not printable, such as a line break, and a role id, an issuer or a client address is also
  replaced when it holds a space.
  The rename notice, `username_changed`, names the old and the new name, and is sent only when
  the new name was written (BACKLOG #2017). An **unreplaced temporary password** near its deadline
  (ASVS 6.4.5, BACKLOG #2007) sends two reminders, beside the operator's `initial_credential_expiring`
  alert and once per credential like it. The holder's reminder audit row is the once-only mark, so
  a restart inside the warn window sends none of the three again (BACKLOG #2303). `temporary_credential_expiring` goes to
  the holder and states the deadline. `temporary_credential_expiring_issuer` goes to the administrator
  who issued the password and names the account and the deadline. The engine finds that
  administrator from the audit row the create or reset wrote. It skips the administrator's reminder,
  and logs why at INFO, when the rows near the credential's issue time do not name exactly one
  administrator. It also skips it when that name no longer points reliably at the account that
  wrote the row, or at an enabled account other than the holder that still holds `users:manage`.
  Each reminder is audited first, as `auth.temporary_credential_expiring` or
  `auth.temporary_credential_expiring_issuer` with its recipient as the actor, so it shows in that
  account's `/me/security-events` feed, even on a site with no mail relay. Neither reminder carries
  the password.
  `provision-admin` sends a `first_administrator_takeover`
  notice when it takes over an existing roleless account, to the address the account held before (BACKLOG #2019; see
  [Provisioning the first administrator](#provisioning-the-first-administrator-asvs-632)). An email-change notice goes to the
  **old** address so the legitimate owner is alerted even if the change was hostile. **On the
  admin surfaces, saving the profile `email` never moves the notification address** (BACKLOG
  #1139, ADR 0182 Amendment A). An administrator moves it with the explicit `notify_email` field of
  `PATCH /users/{id}`, or the console user page's Notification address field. So an unrelated save
  cannot copy the directory's `mail` into it or fill a missing one from it. Such a move writes
  `user.notify_email_changed` and notifies the old address, or the new one when there was none.
  Other writers of the column exist, such as the holder's own fill below. With no `[alerts]`
  SMTP configured, or for an account with no `notify_email`, the email is skipped and each skipped
  notice logs a WARNING naming the event and the username. Emission is **best-effort** — a
  notification failure is logged and never blocks a login or an admin action.
- **Sessions the directory reconciler ended are notified too, by the same email channel**, though
  that is not a credential change and not in the 6.3.7 list above (vault BACKLOG #3171). When the
  directory session reconciler ends an account's sessions for a reason other than a read disabled
  bit, it sends `directory_sessions_ended`, not `account_disabled` (vault BACKLOG #2140). At least
  `directory_absent`, `directory_undetermined` and `directory_object_id_missing` send it. The
  comment on `DIRECTORY_SESSIONS_ENDED` in `auth/notifications.py` says what each one means. For at
  least `directory_object_id_missing` the engine never asks the directory (BACKLOG #2434). So the
  whole-account wording names no directory check. It says only that the engine could not confirm
  from the directory that the account may still sign in, which is true for each current
  whole-account reason. A new reason must be checked against that wording (vault BACKLOG #3171).
  A role revocation (`roles_changed`) that wrote no role and only ended sessions sends it too,
  with its own wording: the engine ended the sessions while checking the account's roles against
  the directory (BACKLOG #6034).
- **An account with no notification address sets one at sign-in** (BACKLOG #1139). While a notice
  channel is wired, `require()` and `require_ui` confine such a session to `POST /me/notify-email`
  (console: `/ui/account/notify-address`) plus the escapes of the password and factor gates, in the
  shape of the `must_change_password` confinement. It sits **below** the factor gate, so a session
  that has proven only the password cannot choose where notices go. It fills a missing address only;
  an administrator changes an existing one, which notifies the old address. **The first address is
  trusted as submitted:** nothing checks that the holder receives mail there. The console form starts
  with the account's profile `email` when that passes the same shape check. On a directory account
  that is the last `mail` the directory supplied, so a directory writer chooses the SUGGESTION. It
  is offered only when it is pure ASCII with no Punycode (`xn--`) domain label, so a non-ASCII
  lookalike is never pre-filled; an all-ASCII one such as `examp1e.org` still can be. The
  page says where it came from, and nothing is written until the holder submits it. The
  `auth.notify_email_set` row puts the change in the holder's own feed, and a `notify_email_set`
  notice goes to the new address. A site with no mail relay notifies nobody, so it is not confined.
  An administrator's create cannot give birth to such an account: `POST /users` and the console
  form require an address and refuse anything but one plain mailbox (BACKLOG #2018). An
  administrator reaches an existing account with none, before its next sign-in, by setting one with
  `PATCH /users/{id}` `notify_email`.
- **`GET /me/security-events`** — a pull-based feed of audited `auth.*` events (sign-ins, lockouts,
  password changes), most-recent-first, for accounts without a deliverable mailbox. Whose rows it
  shows is the `GET /me/security-events` bullet under *Single-route data rules*, in [The `/ui`
  console plane](#the-ui-console-plane-serve_uitrue), with the store-side name-compare residuals
  that `_security_events_where` in `messagefoundry/store/store.py` lists.
  Both 6.3.5 signals are in it, as `auth.account_locked` and `auth.login_after_failures`, whichever leg
  raised them. It is a read-only view over the tamper-evident audit log (no new store of record). Admin-initiated
  changes (whose audit `actor` is the admin) are delivered by the email channel, not shown in this self
  view.

MFA step-up is now built (WP-14 native TOTP); a web console banner for the feed remains future work (WS-G).

## Password policy

Local passwords follow an **ASVS 5.0-aligned** policy (WP-3): **min length 15**, **no mandatory
character-class composition** (the `require_*` class flags are opt-in, default off — ASVS forbids
mandatory composition), plus **offline breached/common-password screening** (a bundled offline
corpus, no live HIBP call) and a fixed **context-word deny-list**, enumerated in full below, which a
site may extend with its own terms. The policy screens at least these passwords:

- a password a person chooses, at change-password and when the first Administrator is provisioned;
- each credential the engine generates, for account creation, the password reset and the factor
  reset.

The policy also refuses a password longer than 1024 characters, with the clause
`be at most 1024 characters` (BACKLOG #5397). The number is `PASSWORD_MAX` in
[`messagefoundry/password_bounds.py`](../messagefoundry/password_bounds.py), the bound the JSON
sign-in, step-up and password-change requests apply, so a password the policy accepts is never one
those requests refuse for its length.

A generated credential skips one screen, the breach check. A random string of at least 192 bits
cannot be in a corpus of human-chosen passwords. Tune via `[auth]` (see
[CONFIGURATION.md](CONFIGURATION.md)). AD passwords are governed by Active Directory.

**The context-word deny-list, in full.** A local password is refused if it *contains* any of these
twelve terms as a case-insensitive substring, anywhere in the value — not only as a prefix, and not
only as a whole word:

`messagefoundry`, `mefor`, `mllp`, `hl7`, `corepoint`, `mirth`, `rhapsody`, `changeme`, `bootstrap`,
`admin`, `administrator`, `password`

An earlier revision of this page described the list as "app/vendor/HL7 terms" and showed four of the
twelve as examples. That description was wrong in a way a reader could act on: five members —
`changeme`, `bootstrap`, `admin`, `administrator`, `password` — are generic credential words with no
connection to this application, to a vendor, or to HL7, so a passphrase chosen on the strength of the
old sentence could still be refused with no indication of which rule fired. The list above is the
whole of the shipped list, mirrored from `CONTEXT_WORDS` in
[`auth/policy.py`](../messagefoundry/auth/policy.py).
`tests/test_security_doc_context_words.py` pins this
list to `CONTEXT_WORDS`, so a term added to or dropped from either one without the other fails the
build rather than leaving the two to diverge.

**What a deploying site can and cannot tune here.** `password_check_context` is a whole-list on/off
switch, on by default, and it covers the site's terms too. The shipped terms are fixed: no setting
removes one, even a member whose substring collides with a legitimate local word. A site **can add**
its own terms with `password_extra_context_words`: its hospital abbreviation, a partner or product
name, a project codename. Those are the kinds of word ASVS 6.1.2 names, and a vendor list cannot
know them.

Site terms join the same screen, and it is a plain one. It lower-cases the password and the term,
then asks whether the term appears anywhere in the password. Nothing else is normalised. A dotted or
hyphenated term such as `acme.org` or `st-mary` matches only that exact text, and misses `acmeorg`
or `StMary`. So prefer distinctive bare words, and list each spelling a user might type: `acme` alone
already catches `acme.org`, `AcmeHealth` and `acme-2026`.

A site term's refusal says the word is one of the site's additions, so a user does not search the
list above for it. Each term must be one word with no whitespace, and short terms are refused at
load. [CONFIGURATION.md](CONFIGURATION.md) has the length floor and the full rules. The site's added
terms are the site's to publish, in its own documentation; this page can list only the shipped ones.
This differs from `password_breach_corpus_file` below. That corpus is matched against the **whole**
password, so a term added there is refused only when it *is* the password, never inside a longer
passphrase.

Two further screens, both fully offline. The context-word list above is what ASVS 6.2.11 grades;
neither of these is part of it:

- **Username-in-password rejection** (`password_check_username`, on by default) — a password that
  *contains* the user's own username (case-insensitive, for usernames ≥ 4 chars) is rejected,
  catching the common `jsmith2026`-style choice that the corpus can't. No ASVS 5.0 requirement names
  this screen. 6.2.11 asks that the *documented list* of context-specific words be used, and a
  user's own name is not on that list. Earlier revisions labelled this screen 6.2.11.
- **Larger operator breach corpus** (`password_breach_corpus_file`, ASVS 6.2.12, off until a path is
  set) — point this at an offline list to
  augment the bundled corpus: a **plaintext** file *or* an **HIBP-style SHA-1-hash export**
  (`HASH[:count]` lines, auto-detected), checked locally with no network call. Use a curated subset
  (it's loaded into memory), not the full ~40 GB HIBP set; a configured-but-unreadable path is warned
  at startup and falls back to the bundled list.

### Authentication pathways — comparative strength

**Seven** authentication pathways ship: **three** interactive sign-ins (Local, Kerberos/SPNEGO,
OIDC), the **AD directory bind** — retained for step-up re-authentication after its sign-in was
retired — and **three** non-interactive planes: the mTLS service-identity plane on the engine API,
and, on the ingest plane, **HTTP intake authentication** (`intake_auth`) and **MLLP intake
authentication** (`tls_client_subjects`, BACKLOG #4907). The first five authenticate a caller to the
engine API. The sixth authenticates a partner submitting messages to one inbound HTTP connection, and
the seventh a sender on one inbound MLLP connection; neither mints an identity, opens a session or
grants a read. The sixth counts as a pathway by owner ruling (2026-09-23), which named `intake_auth`
only. The seventh is counted by the criterion this record applies, not by that ruling: a
connector-factory parameter that authenticates a submitting peer by a subject list counts as a
pathway, and `tls_client_subjects` is one, a client-certificate check with a subject list.
`tests/test_docs_security_pathways.py` anchors each ingest-plane row to the factory parameter that
turns it on. **Their defaults check no credential:
with `intake_auth = "none"`, the default, an HTTP inbound admits any peer the network rules let
through, and with `tls_client_subjects` unset, the default, an MLLP inbound admits any certificate
its `tls_ca_file` verifies, or any peer at all without one** (see their rows below and
[Table B](#table-b--data-plane-ingest-listeners)). The count covers mechanisms that check a
credential naming a caller or a partner. It does not count the network-level peer controls in
Table B, such as `source_ip_allowlist` or a listener's client-certificate check with no subject
list, which admits any certificate its CA ever signed.

| Pathway | Factor | Brute-force defense | Notes |
|---|---|---|---|
| **Local** (argon2id) | **password** (argon2id) **plus an engine second factor** — RFC 6238 TOTP, single-use recovery codes, or a WebAuthn/FIDO2 passkey. That factor is an **access gate, not merely a step-up boundary**: an MFA-pending session is refused on *every* authorized route with `X-MFA-Required: 1`, and a browser session is **redirected** to `/ui/mfa` — *not* confined to it, as an earlier revision of this cell said, because the account and factor-enrolment routes are declared MFA-pending-exempt, so a user with no factor yet enrols at `/ui/account`. It binds any local account that has enrolled a factor, plus every account `[security].require_mfa_scope` covers — **`every_local_account` by default** (`[security].require_mfa` defaults **on**; both keys are rejected under `[auth]` and fail the start). Set the scope to `administrators` for the earlier, narrower posture, in which a non-admin, un-enrolled local session is **password-only end to end**. Caveat: a passkey is asserted at `user_verification=preferred`, so for a passkey-only account the second factor may be **device possession alone** | **per-account lockout** (5/15 min) on **two counters** (ADR 0197). The **sign-in** counter is fed by wrong passwords **and** by the step-up re-auth and password-change re-proofs, which it does not refuse; those are capped per session instead (BACKLOG #1138). The **second-step** counter is fed by wrong TOTP/recovery codes and by a **combined sign-in** (password and TOTP code in one request) that gets exactly one factor right. The sign-in lock refuses a password-only sign-in but **not** a combined one on an account with TOTP enrolled, nor a **combined passkey sign-in** (password and a discoverable-passkey assertion in one request, ADR 0197 Amendment A wave 2) on an account holding a discoverable passkey; the second-step lock refuses all of them, and the second step. The second-step lock doubles per cycle up to `lockout_max_minutes` on every local account, and the sign-in lock does so on a local account with a TOTP enrolled unless the engine KNOWS this release refuses that enrolment (at least a marker it refuses, BACKLOG #3422, a key under 160 bits, BACKLOG #5340, or no secret): a TOTP it cannot judge, as [WebAuthn passkeys](#webauthn-passkeys-wp-14b-adr-0068) says, still escalates. It does so too on a local account holding a discoverable passkey under the configured relying party (BACKLOG #3937). Every other lock keeps `lockout_minutes`. A local account whose enrolment is known to be refused, and that holds no such passkey, keeps it for serial failures only: a race listed under [WebAuthn passkeys](#webauthn-passkeys-wp-14b-adr-0068) escalates that account by the plain enabled-TOTP rule (BACKLOG #3422). While the credential in force is engine-generated, sign-in failures arm no lock, and under `require_mfa` the holder enrols TOTP or a discoverable passkey before replacing it (ADR 0197 Amendment A) + breach/context policy + the per-IP **and** global sign-in window | the only sign-in whose **first** factor feeds the engine lockout; the TOTP/recovery leg feeds it on **any** account that enrolled a code, directory accounts included. Its passkey is phishing-resistant, but not Local's alone: a directory account can enrol one too (BACKLOG #1144) |
| **AD** (LDAP simple-bind over LDAPS) — **step-up re-authentication only; the sign-in was retired** | password, verified by a bind **as the user** against the DC. It no longer mints a session: `POST /auth/login` with `provider=ad` is refused and audited, and the bind survives only at `POST /me/reauth` and the console's `POST /ui/reauth`, where it re-proves a session **Kerberos** minted. An `oidc` session never reaches the bind: `reauth()` refuses it before any verify and it steps up at the IdP (the OIDC row). The one other session it can reach is a row written before `sessions.auth_mechanism` existed, which reads NULL and takes this leg for an AD account. So this row carries no MFA grant of its own — the session's MFA state was decided at its own sign-in. The delegated-directory relaxation it used to carry is **retired** (BACKLOG #1144): no pathway grants MFA satisfaction on a directory assertion the engine cannot read | the **directory's** lockout/complexity policy; engine-side, a **per-actor** step-up budget, **not** the sign-in limiter — the bind is post-session, so an unauthenticated flood cannot reach it — plus the **engine** per-account lockout, which a rejected re-bind feeds (BACKLOG #1138), and a per-session cap: the session whose re-binds reach `lockout_threshold` rejections is revoked, so it sends the DC at most that many counted ones. A re-bind the DC ends with an outage code, at least busy or unavailable, is charged to neither the lockout nor the cap; *Why the lock does not refuse a live session's re-proofs* below lists the codes, the other re-binds the engine does not count, and what bounds them (BACKLOG #3169). `[auth].login_rate_limit_enabled=false` removes the per-actor budget too, because that flag builds neither limiter; it is one of the settings that turn the budget off, and the same section links their list. The lockout feed and the per-session cap survive it, so the flag does not strip counted re-binds bare. The engine lock sets the engine's own row and is enforced at the Kerberos and OIDC sign-ins, not at the re-bind. It never writes a lock to the directory account, but each rejected re-bind still reaches the DC, so the domain's own lockout policy can lock the domain account too | password strength + lockout are the AD domain's responsibility. LDAPS is required: a plain `ldap://` bind is refused at every posture, with no escape (vault BACKLOG #3533; until then the removed `[auth].ad_allow_insecure_ldap` released it under `[security].enforcement = warn`), and `ad_tls_verify=false` is refused at startup, with no escape (vault BACKLOG #3230; until then the `MEFOR_ALLOW_INSECURE_TLS` dev escape released it) |
| **Kerberos / SPNEGO** | domain ticket **plus an engine second factor**. No `amr`-equivalent evidence reaches the engine, so the ticket proves nothing about directory-side factor strength and the session is issued **MFA-pending** (BACKLOG #1144). It used to be issued **MFA-satisfied** under a delegated-directory relaxation, which cleared every engine MFA gate on zero engine-readable evidence; that grant is retired. While `[security].require_mfa` is on, an un-satisfied directory session reaches only the MFA-pending-exempt routes, and its holder enrols a TOTP or a passkey on the same routes a local account uses. **The account's first engine factor binds only with a single-use issued enrolment code** ([ADR 0207](adr/0207-a-single-use-enrolment-code-for-a-directory-account-s-first-engine-factor.md), [Directory-account enrolment codes](#directory-account-enrolment-codes-adr-0207)), with `require_mfa` on or off, so the directory password alone binds nothing. Set `require_mfa = false` for the earlier single-factor posture | the **domain's** controls; engine-side, the sign-in window on the token-bearing leg (`[auth].login_rate_limit_enabled`, default on — **off leaves the ticket leg with no engine-side control at all**; the RFC 4559 challenge leg is deliberately unthrottled either way). An enrolled engine TOTP or recovery code still feeds the per-account lockout, and a locked account row refuses this sign-in (BACKLOG #1638) | experimental, off by default, **single-leg — no mutual authentication**, channel binding deliberately un-enforced. Both legs (`GET /ui/sso` and the JSON `POST /auth/negotiate`) mint with no step-up window, so a sensitive action forces a step-up while the session holds no live window. [Step-up re-verification](#step-up-re-verification-on-sensitive-operations-wp-l3-16-asvs-753) says what stamps a window, and what an action-bound route still asks inside one. CORRECTED 2026-11-26 (vault BACKLOG #2964 item 28): this cell listed the proofs at the MFA gate that let a Kerberos session skip the step-up, naming a user-verified passkey with no condition; the list is replaced by the pointer. The step-up is the **AD** row's directory re-bind, at `POST /me/reauth` or `POST /ui/reauth`. **Refuses an account that holds a federated binding** (vault BACKLOG #2609): that account signs in through the OIDC row, and [Federated sign-in](#federated-sign-in-oidc-browser-only--adr-0142) has the limits |
| **OIDC federation** (browser only, hybrid AD-backed) | IdP-asserted, gated on a **signature-verified** `amr`/`acr` claim (`[auth].oidc_require_mfa_claim` defaults **on**) — an assertion, not a proof | no engine credential to guess on the federated leg, so that leg feeds no per-account lockout, though a lock another leg set on the account row refuses this sign-in (BACKLOG #1638); both legs (`POST /ui/oidc/start`, `GET /ui/oidc/callback`) charge the sign-in window, and so does `GET /ui/oidc/start` when its interstitial is skipped (see the [Route → limiter map](#route--limiter-map)) (`[auth].login_rate_limit_enabled`, default on — **off leaves the federated leg with no engine-side control at all**, though the bounded pending-flow cache still caps concurrent start legs), plus the IdP's own lockout. The **step-up leg** checks no engine credential either, so a refused IdP step-up feeds no lockout and no per-session re-proof cap, and neither account lock refuses it. Its start, `POST /ui/reauth/oidc`, and the IdP's return to `GET /ui/oidc/callback` both draw the per-actor ceremony limiter, the return under a key of its own for the user the staged flow names (BACKLOG #3374) | hybrid-only: a federated principal with no on-prem AD object is refused. Roles come from LDAP, never from a token claim. When `[auth].oidc_username_strip_domain` is on (default), the claim's UPN suffix must match `oidc_allowed_username_domains` (or `[auth].ad_domain`); with stripping **off** the claim is used verbatim and no suffix check applies. Either way the claim selects no account: the bound (issuer, sub) pair does (ADR 0184). The session's absolute lifetime is capped at the verified `id_token.exp` and at `auth_time + [auth].oidc_max_age_seconds`; minted with no step-up window. **Its step-up goes back to the IdP and never to a password** (BACKLOG #296, ADR 0142 Amendment B). `POST /ui/reauth/oidc` sends the browser to the IdP with `max_age=0` and `prompt=login`, and `complete_oidc_step_up` checks the answer before it elevates the session. Among its checks, the verified (issuer, sub) pair must still be the account's, and the new `auth_time` must be no earlier than the moment the flow was staged, less `oidc_clock_skew_seconds`, and later than the IdP `auth_time` the session holds (BACKLOG #2143). The full list, in order, is under [Federated sign-in](#federated-sign-in-oidc-browser-only--adr-0142). It then stamps `reauth_at`, rotates the session, and mints the action-bound grant when the action the operator started from takes one and the session is not refused it (a pending session on an account with a factor, for a factor-binding action; any pending session, factor or not, for a session terminate, a save that ends the caller's own sessions (BACKLOG #3401), or the every-account revoke, `DELETE /sessions` (BACKLOG #2614), BACKLOG #1149). Console only: `POST /me/reauth` refuses an `oidc` session, and the JSON plane has no federated step-up |
| **mTLS service identity** (non-interactive, ADR 0083) | a **verified** client certificate mapped through a deny-by-default, name-space-qualified allow-list (`CN:` / `SAN:<type>:`) | **not applicable** — no guessable secret and no lockout; admission requires a chain verifying to the pinned client CA plus a listed qualified name | no session, no MFA, no step-up — which is why it is **PHI-fenced**: `require_service_cert` raises at **app construction** if asked to gate a PHI-view permission. One route only (`GET /service/identity`); every success is audited `service_cert_auth` |
| **HTTP intake authentication** (non-interactive, ingest plane, ADR 0154 D6) | per inbound `Http()` connection, `intake_auth` picks one of `none`, `api_key`, `bearer` or `mtls_subject`. **The default is `none`: no credential is checked, so any peer the network rules admit may submit.** `api_key` and `bearer` compare a shared secret (`intake_api_key`, `env()` only, with an `intake_api_key_next` rotation slot) in constant time; `mtls_subject` maps a client certificate already verified against `tls_ca_file` through the qualified `intake_client_subjects` allow-list, keyed by the loaded CA whose key signed the certificate | **per-peer and global failed-attempt budgets** (defaults `intake_auth_rate_limit` 10/min, `intake_auth_rate_limit_global` 60/min, then `429`; see Table B); a successful attempt never spends budget. Under `api_key` / `bearer` a peer that authenticated inside the window is exempt from the global one, within the record's cap Table B states; under `mtls_subject` the global one is read only once a certificate is refused, so it never refuses a listed one, as on MLLP. **No per-account lockout** — there is no account | authorises *submitting* only: no session, no MFA, no step-up, no read. Under `api_key` / `bearer` a missing or wrong credential gets `401` before any body byte is read, or `400` if it sends the credential header twice (Table B). Under `mtls_subject` a peer with no certificate from `tls_ca_file` fails the TLS handshake and is never seen by the engine, a verified certificate whose subject is not listed under the loaded CA that signed it gets `403`, and the listener refuses TLS renegotiation. The refusals the engine sees are audited `intake.auth_failed` / `intake.auth_subject_denied` / `intake.auth_rate_limited`. Off loopback, a listener with no effective peer control is refused at start under `[security].enforcement = enforce` (Table B) |
| **MLLP intake authentication** (non-interactive, ingest plane, BACKLOG #4907) | per inbound `MLLP()` connection, `tls_client_subjects` maps a client certificate already verified against `tls_ca_file` through a qualified (`CN:` / `SAN:<type>:`) allow-list, keyed by the loaded CA whose key signed the certificate, through the matcher `mtls_subject` uses. **The default is unset: no subject is checked, so any certificate `tls_ca_file` verifies is admitted as any sender.** It needs `tls` and `tls_ca_file` | **per-peer and global failed-attempt budgets** at the `Http()` defaults (10/min per address, 60/min in all), with no setting of its own to change or turn them off. The per-address budget is read before the certificate is compared, and an address that has spent it is closed unread; the global one is read only once the compare has refused, so a listed sender never spends budget and is never closed by the global one. **No per-account lockout** — there is no account | authorises *submitting* only: no session, no MFA, no step-up, no read. A peer with no certificate from `tls_ca_file` fails the TLS handshake before the `tls_client_subjects` allowlist is read, leaving only the throttled `tls_handshake_failed` connection event (Table B). A verified certificate whose names are not listed under the loaded CA that signed it has each message of its first read recorded as an `ERROR` row, then answered `AR` on an HL7 v2 inbound that acknowledges, and the connection closes. The refusals are audited `intake.auth_subject_denied` / `intake.auth_rate_limited`, and the listener refuses TLS renegotiation. [CONNECTIONS.md](CONNECTIONS.md#expected-senders-tls_client_subjects) states the design (Table B) |

Comparative properties on the dimensions the table's four columns cannot carry:

| Pathway | Phishing resistance | Replay resistance | Credential stored by the engine | MFA support | Revocation |
|---|---|---|---|---|---|
| **Local** | passkeys only (WebAuthn origin-bound, `attestation=none`, `user_verification=preferred`); password/TOTP are phishable | TOTP is single-use per 30 s step (`totp_skew_steps` default `0`); recovery codes single-use; passkey challenges are 64-byte CSPRNG, single-use, 120 s TTL, with a strict sign-counter compare-and-set | argon2id password hash (t=3, m=64 MiB, p=4); TOTP secret **cipher-encrypted**; recovery codes argon2id-hashed; COSE public keys **plaintext by design** | built (TOTP + passkeys) | disable the account or revoke sessions; reaches the next HTTP request, with [exceptions](#a-revoked-privilege-reaches-the-next-request-with-exceptions-asvs-832) |
| **AD** | none | none beyond TLS | **none** — only the service-account bind password (by policy from env or a `[secrets]` reference; a value in the config file is still accepted, with a WARNING at load; with no bind password from any source, `ad_enabled` refuses the load) | **not asserted here** — the bind re-proves an existing session and grants nothing; the delegated, engine-unreadable MFA grant that used to belong to the Kerberos row is retired (BACKLOG #1144) | disabling in AD does **not** end a live session on its own; `[auth].ad_session_recheck_seconds` (default **300 s**) closes it, bounded by the interval times the strikes, with [exceptions](#a-revoked-privilege-reaches-the-next-request-with-exceptions-asvs-832) |
| **Kerberos** | the ticket: none (single-leg, no channel binding). The engine second factor the session must then meet, while `[security].require_mfa` is on (the default) or once the account has enrolled one: a passkey is phishing-resistant (origin-bound); a TOTP or recovery code is not | ticket lifetime is the domain's | **none** — the acceptor keytab/SPN is OS-owned | an **engine** factor (TOTP or passkey), enrolled and satisfied at the engine — the ticket asserts nothing the engine can read, so nothing is delegated (BACKLOG #1144) | as AD |
| **OIDC** | the federated leg: the IdP's, not the engine's. At sign-in the engine asks for its own factor, where a passkey is phishing-resistant, only when the session is minted MFA-pending, which happens with `oidc_require_mfa_claim` off, and then only while `[security].require_mfa` is on or the account has enrolled one | strongest of the four interactive and directory pathways: server-side PKCE verifier + `state` (constant-time compare) + `nonce`, single-use flow, a `__Host-`-prefixed browser-binding cookie the callback requires, and a ladder of at least `typ`/`crit`/kid/alg/signature/`events`/`iss`/`aud`/`exp`/`iat`/`nbf`/`auth_time`/`nonce`/`sub` rungs under a bounded clock skew — `typ` and `events` assert the token **class** (an access token or a logout token carries the same issuer and key), and `sub`/`iat`/`auth_time` are required rather than optional. The IdP step-up leg runs the same flow and ladder, then refuses a token whose `auth_time` predates the staged flow by more than `oidc_clock_skew_seconds`. It also refuses one whose `auth_time` is not later than the IdP `auth_time` the session holds (BACKLOG #2143). **Residual:** an IdP that ignores `max_age=0` still passes when the user signed in at the IdP again after that stored value, inside that skew | **none** — only the confidential-client credential: the client secret (by policy from env or a `[secrets]` reference, resolved eagerly at startup; a value in the config file is still accepted, with a WARNING at load), or under `private_key_jwt` a signing key loaded the same way (BACKLOG #296) | asserted via `amr`/`acr` **and enforced** — with `[auth].oidc_require_mfa_claim` on (default) a token carrying no configured `amr`/`acr` is refused at claims validation, and only then is the session minted MFA-verified; switch it off and the federated session is minted **un**verified, which `mfa_satisfied` refuses while `[security].require_mfa` is on or once the account has enrolled a factor. This is the one directory leg whose directory-side factor claim the engine checks, by verifying the signed `amr`/`acr`; that is still an assertion, not a proof. A Kerberos session's factor is the engine's own, which the engine verifies directly | as AD, plus the `id_token.exp` and `auth_time + max_age` caps; no refresh tokens and no RP-initiated logout |
| **mTLS** | n/a (no interactive ceremony) | n/a | **none** — the engine holds only the client CA, the name map and, if set, the CRL file | none, structurally | **opt-in CRL checking, off by default** — `VERIFY_X509_STRICT` is strict path validation and checks no revocation, so with `[api].tls_client_crl_file` unset a revoked but chain-valid client certificate is accepted. Set it and a revoked client certificate fails the handshake (BACKLOG #1005; the [CONFIGURATION.md `[api]` row](CONFIGURATION.md#api) is the source of record). No OCSP. Engine-side: remove the allow-list entry (config change → restart) or disable the mapped account |
| **HTTP intake** | `api_key` / `bearer`: none, the shared secret is phishable like any password; `mtls_subject`: the client certificate's | `api_key` / `bearer`: none beyond TLS, and a listener without `tls` sends the secret in cleartext; `mtls_subject`: the TLS handshake | `api_key` / `bearer`: **the raw shared secret**, held in process memory and compared as-is, not hashed like a Local password. `intake_api_key` / `intake_api_key_next` must be `env()` references, never inline, and nothing writes them to the store. `mtls_subject`: only `tls_ca_file` and the subject list | none, structurally | change the `env()` secret (the `intake_api_key_next` slot avoids an outage) or drop the subject from `intake_client_subjects`; either takes effect only once the connection is rebuilt, which a restart does, because the listener reads both at construction. Under `[security].enforcement = enforce` an `mtls_subject` listener, like any intake listener with `tls` and `tls_ca_file`, is refused at start unless it also sets `tls_crl_file` or declares `tls_revocation_attested = true` with a `tls_revocation_attested_reason` (an `inbound()` keyword or a top-level `connections.toml` key, not under `[settings]`). The attestation checks no revocation in the engine: the listener starts, and each start logs a WARNING that reads `on operator attestation` and carries the reason ([ADR 0173](adr/0173-tls-peer-revocation-checking-and-ocsp-stapling-across-terminating-and-originating-surfaces.md)). Prefer `tls_crl_file` |
| **MLLP intake** | the client certificate's | the TLS handshake | **none** — only `tls_ca_file` and the subject list | none, structurally | drop the name from `tls_client_subjects`; it takes effect only once the connection is rebuilt, which a restart does, because the listener reads the table at construction. The `tls_crl_file` or `tls_revocation_attested` start rule in the row above applies to this listener too, as to any intake listener with `tls` and `tls_ca_file` |

**Where each pathway is enforced, and what turns it on:** Local → `POST /auth/login` + `POST /ui/login`
(always available); AD → the step-up re-bind at `POST /me/reauth` + `POST /ui/reauth`
(`[auth].ad_enabled`), for a Kerberos session (or a NULL-mechanism row) and never an `oidc` one, while `provider=ad` on the two
sign-in routes is refused and audited; Kerberos →
`POST /auth/negotiate` + `GET /ui/sso` (`[auth].kerberos_enabled`, default off); OIDC →
`GET`/`POST /ui/oidc/start` + `GET /ui/oidc/callback`, and its step-up leg `POST /ui/reauth/oidc`,
which returns through that same callback, all registered **only** when `[auth].oidc_enabled` (default
off, and it additionally requires `ad_enabled`); mTLS → `GET /service/identity`, active only when
`[api].tls_client_cert_identities` **and** `[api].tls_client_ca_file` are both set (default `{}` = off);
HTTP intake → the inbound `Http()` listener's own socket, per connection, active only when that
connection sets `intake_auth` to something other than its default `none`; MLLP intake → the inbound
`MLLP()` listener's own socket, per connection, active only when that connection sets
`tls_client_subjects` (unset by default) with `tls` and `tls_ca_file`.

**A second gate applies to the three browser legs.** `POST /ui/login`, `GET /ui/sso` and the three
`/ui/oidc/*` routes are registered by the separately released web-console wheel, which is mounted
only when `[security].serve_web_console` is on (default on, but `serve` flips it off **in place** when
the console package is absent, and again when a non-explicit console would be exposed off-loopback).
Local and Kerberos survive that on their JSON routes (`POST /auth/login`, `POST /auth/negotiate`), so
**OIDC — browser-only — is unavailable in a JSON-only deployment even with `oidc_enabled = true`.**
`GET /auth/providers` reports **availability**, which is not the same as what is **configured**. Only
`local` (always true) and `ad` (always false) are constants. `ad` no longer reads `[auth].ad_enabled`:
the directory-password sign-in is retired (BACKLOG #1137), and the field stays in the response so a
client built against the older contract hides its AD password form instead of failing to parse. `kerberos` is
`kerberos_available` — enabled **and** the boot-once SPNEGO acceptor preflight having passed, sticky
until restart (`AuthService.kerberos_available` in `auth/service.py`). `oidc` is `oidc_available` — `oidc_enabled` (which is
`[auth].oidc_enabled` **and** a directory to resolve roles against, `AuthService.oidc_enabled`) **and** the last IdP
interaction not having failed. That second term is deliberately **advisory and non-sticky**, and
*no login path gates on it* (`AuthService.oidc_available`). A transport failure, where no answer
arrived, sets it, and the next code exchange that yields a verified token clears it. Any status the token endpoint answers with, a
5xx included, leaves it alone, because a caller's bad code can draw one (BACKLOG #1948). So an IdP
behind a proxy that answers its outage with a 503 keeps the link showing.
[ADR 0142](adr/0142-federated-sso-oidc-authorization-code-pkce-relying-party-hybrid-ad-backed.md)
Amendment E, as Amendment G narrows it, is the source of record for which failures count and what
each is audited as. Together they name the residuals, at least a firewall reset a caller provokes.
Neither
flag consults `settings.api.serve_ui`, so the route can still advertise `oidc: true` on a console-less
engine that registers no OIDC route. The mTLS plane is deliberately absent from it, because it is not a
sign-in offer.
`[security].allowed_client_networks` is a pre-auth network
gate that applies equally to the five engine-API pathways, so it is a note here rather than a column.
It does **not** reach HTTP intake: that listener owns its own socket and never consults it, so its
network-level control is the per-connection `source_ip_allowlist` (Table B).

**Lockout asymmetry and control coverage (ASVS 6.1.3 / 6.3.4).** The **Local** password leg and the
TOTP/recovery leg of **any** account that enrolled a code, directory accounts included, **feed** the
engine's per-account lockout, and so do the two post-session re-proofs,
`POST /me/reauth` (and the console's `POST /ui/reauth`) on **both** providers, and `POST /me/password`
on local accounts only, because that route refuses a directory account before it checks a password
(BACKLOG #1138, owner ruling 2026-09-23). The lockout keeps **two counters, each with its own lock**
(ADR 0197). The password leg and the two re-proofs feed the **sign-in** counter, the TOTP/recovery leg
feeds the **second-step** counter, and a combined sign-in feeds one or the other (control 1 in the
6.1.1 table below). The two locks refuse different legs, directory accounts included on each:

| Leg | Sign-in lock (`locked_until`) | Second-step lock (`second_step_locked_until`) |
|---|---|---|
| Local password-only sign-in | refuses | refuses |
| Combined sign-in (password and TOTP code), local account with TOTP enrolled | does **not** refuse | refuses |
| Kerberos and OIDC sign-in (`_directory_login_refusal`) | refuses | refuses |
| TOTP/recovery leg (`verify_mfa`, through `_mfa_lock_refused`) | does **not** refuse | refuses |
| Passkey assertion leg (`finish_webauthn_assertion`) | does **not** refuse | refuses |
| The two password re-proofs, and an `oidc` session's IdP step-up | does **not** refuse | does **not** refuse |

So the sign-in lock refuses **no** second-factor leg: a session holder has already passed the step it
guards. The IdP step-up feeds no counter either. The second-step checks in `verify_mfa` and
`finish_webauthn_assertion` never filtered on `auth_provider`. Their provider branches, at least
the directory check of BACKLOG #2023 on the code leg and of BACKLOG #2239 on the passkey leg (see
[step-up](#step-up-re-verification-on-sensitive-operations-wp-l3-16-asvs-753)), only add or
reorder refusals for a directory account; none exempts any account from the second-step lock.
Since BACKLOG #1638 a
Kerberos or OIDC sign-in refuses a mirror row under either lock before it completes. WebAuthn
assertion failures deliberately do not **feed** a counter (signatures are not guessable secrets, and a flaky authenticator
must not lock an account) — **but an account under the second-step lock IS refused at the assertion leg
before any verification** (`finish_webauthn_assertion` asks `_mfa_lock_refused`, the second-step
lock check the code leg also calls, before it checks anything of the assertion, and it audits
`auth.webauthn_failed` with `reason=locked`). So the second-step lock is *enforced* on both
second-factor legs, though the assertion leg does not feed it. The assertion leg is not the only
writer of that `auth.webauthn_failed` lock row: at least `finish_webauthn_registration` writes it
too, for a directory account
(see *The two enrolment legs ask the same question before a new factor marks the session*).

**Why the lock does not refuse a live session's re-proofs, and what bounds them instead (BACKLOG #1138).**
Anyone who knows a username can lock an account from the sign-in page, every lock window, for as long as
they like. If that lock also refused re-proofs, the owner's live sessions would lose step-up, the
password change and session termination for as long as the campaign ran, which is the harm the separate
per-actor ceremony budget exists to prevent. So a re-proof failure counts on the account, where it can
lock sign-in and raise `ACCOUNT_LOCKED`, and is also charged to its own **session**: the failure that
brings a session to `lockout_threshold` revokes it. A stolen session therefore gets that many
**password** guesses in total, not that many per lock window. The count travels with the session when
its token rotates, and a rotation waits for any re-proof on the account that is mid-verify. While the sign-in lock is live a failure is charged to the session only, so a re-proof does not
re-arm or extend the lock, except when another leg sets the lock in the moment between the re-proof's
read of the account and its failure write. A good re-proof during a lock succeeds without clearing it.
**The cap covers the password re-proofs only.** A wrong TOTP or recovery code still counts on the
account alone, on its second-step counter. Only the second-step lock refuses the code leg. So a live
session that has not yet met its second factor cannot complete it, or reach the password change,
while the second-step lock is live. The sign-in lock does not stop it.
**The per-session count is process-local**, like the per-action step-up grants: a restart
resets it, and a topology that serves the API from several processes, such as `serve --shard` engine
shards with their own API ports over one store, gives each process its own count, so a session reachable
on K ports gets up to K times the budget. The counts are held in a map keyed by session. A count
leaves the map in at least these ways (BACKLOG #5336):

- the engine ends the session itself, by a sign-out, a revoke of one, some or all sessions, the
  account's deletion, the budget revoke, or the idle or expiry revoke a request meets (the budget
  revoke drops the count only once its revoke commits);
- a re-proof finds its session already gone, or lapsed past its absolute expiry or idle window,
  which that re-proof refuses unverified and ends (the count goes only once that revoke commits);
- a successful re-proof on the step-up re-auth route (a successful current-password check on the
  password-change route keeps the count);
- a session reaper pass whose purge committed: after it, the accounts holding a count have their
  sessions read, starting one account further on each pass, and the counts of those the store
  shows as revoked or holds no row for are dropped, under each account's re-proof lock. An account
  whose read is refused, raises a defect, or holds a row that does not parse keeps its counts.
  Three refused reads, with no account between them other than accounts whose read raised a
  defect, end that drop for the pass. A pass cut short that way can miss the same accounts for many
  passes running;
- a restart, which forgets every count.

A rotation moves the count to the session's new key. Of these, at least two drop the count of a
session that is still live. A successful step-up re-auth does it on purpose, since it resets that
session's budget. A restart does it to every count, as the process-local caveat above says. The bounds are 64 counts per account and 4096 in the map, except a count held at the cap,
which goes past both. When a re-proof starts with its account at 64 counts, the counts of that
account's sessions the store shows as revoked, or holds no row for, are dropped first. Every
unrevoked row keeps its count, even one past its absolute expiry or idle window. That read does not
filter on the wall clock. So a forward clock step cannot drop a live session's count there, which
would hand it a fresh budget once the clock is set right. If the store refuses that read, the
refusal is logged, the counts are kept, and the re-proof goes on, so the account can stay at 64. When a new session's first
failure finds its account at 64 counts or the map full, the age prune runs: counts older than the
absolute session lifetime, timed from their first failure, go. It reaches a live session's count
only after a wall-clock step. If there is still no room, that session is revoked on that first
failure, and its count is held at the cap. That count leaves in at least the ways above, among
them when that revoke commits, when a later re-proof finds the session gone, and when a later age
prune reaches it. The age prune runs only when a new session's first failure finds no room. The
reaper's drop runs on the reaper's timer, after its purge, which deletes the rows past their
absolute expiry or idle window as of ten minutes before the pass, so a lapsed session's count
usually goes within about one reaper interval plus those ten minutes. No drop is bound to reach a
given count: while the reaper skips or fails its purges, or its drop leaves an account's counts in
place, in at least the ways the reaper bullet above names and the docstring of
`AuthService.drop_reaped_reproof_counts` adds to, a count can stay in the map for any length of
time past its session's lifetime. If the revoke fails, or never runs because an earlier write raised, the count stays, and
the session's next re-proof is revoked unverified. A session the session reaper purges without the
engine ending it, at least one that expired with no request, keeps its count until the reaper's
drop after that purge, or another drop above, takes it, and none of them is bound to run before a
restart.

The per-session cap matters for AD, because since the AD sign-in was retired the step-up re-auth
route is the **only** place an AD password is still bound: a rejected re-bind counts on the
engine's own row and against the session. The engine never writes a lock to the directory
account. Each rejected re-bind still reaches the DC, though: up to `lockout_threshold` counted ones per
session, and, with no per-session bound, those uncounted ones below that the DC itself answered, such
as a busy one or a referral. So a domain lockout policy can still lock the domain account if its
threshold is at or below `lockout_threshold`, or if several sessions or engine sign-in failures add up
within its observation window. A directory it cannot reach, or one with no such principal, is a
refusal but not a counted failure. So is a bind the DC ends with an outage code: busy (51),
unavailable (52), unwillingToPerform (53) or adminLimitExceeded (11). Such a bind judged no password
(BACKLOG #3169). Nor is any other re-bind that ends in an `LdapError` counted: the re-bind refuses
each as `directory_unavailable`, whatever its kind. That covers at least a referral, which the engine
never follows, so no bind judged the password; an undecodable answer (a code outside ldap3's table
among them); a Notice of Disconnection or any other unsolicited notification; and a socket fault.
Every other refused bind is counted: each other result code ldap3 decodes, strongerAuthRequired (8)
included, though it judges no password either, and a refused bind whose result holds no integer code.
A correct password the DC refuses anyway, for example because the domain account is locked or its
password has expired, **is** counted. AD answers both with invalidCredentials (49), and the engine
reads the bind's result code, never its diagnostic text. A bind that accepts the password is not
counted when the leg then refuses it, because the account lost a role in the directory since
sign-in or its row moved to another directory object during the bind: it needed the right
password, so it opens no guessing window (BACKLOG #3081, the re-bind role-test paragraph).
**What bounds the uncounted re-binds:** none
is charged to the row or the session, so while the DC answers that way the per-session cap does not
bound them and only the per-actor budget does. The settings that turn that budget off or loosen it
are listed once, in [SECURITY-LOOSENING.md](SECURITY-LOOSENING.md#authlogin_rate_limit_enabled--false-or-a-limit-looser-than-its-default--sign-in-attempts-go-less-paced). A value there that turns the ceremony limit off
leaves nothing in the engine bounding the uncounted re-binds, and a looser one bounds them only as far
as it still paces the ceremonies, which for a tiny window is hardly at all. Short of those settings,
the per-actor budget applies to the AD re-bind; the sign-in limiter never does. AD and Kerberos brute-force resistance
is otherwise the directory's job, so set the domain lockout/complexity policy accordingly. The engine-side
throttle that *does* cover Kerberos and OIDC is the sliding-window sign-in limiter — **per client IP and
globally**, not merely globally. **And it has one switch.** With
`[auth].login_rate_limit_enabled = false` the limiter is never constructed, so the Kerberos ticket leg
and the OIDC federated leg retain only the directory's / IdP's own defenses and **no engine-side
anti-automation at all**. What survives the flag is the per-account lockout, which the 6.1.1 table
records as having *no dedicated off switch*: Local's password leg feeds it, and so does the TOTP/recovery
leg of any account that enrolled a code, directory ones included. The AD step-up bind keeps feeding it
and keeps its per-session cap, but loses its per-actor budget, which is limiter 3 and goes with the same
flag. That one flag therefore **widens** the strength gap between the local and the
delegated pathways rather than narrowing it, and an operator turning it off must have the directory's
lockout policy carrying the whole load for the directory credential itself. The engine still bounds TOTP and
recovery-code guessing, and the AD re-binds it counts, but none of the uncounted ones listed above,
such as a bind the DC ends busy or answers with a referral. OIDC's federated leg has no engine credential to lock out; the mTLS plane has
no guessable secret at all, so no rate limit or lockout applies to it. HTTP intake authentication
(`intake_auth`) has no account to lock, so its `api_key` / `bearer` secret is bounded only by its own
per-peer and global failed-attempt budgets. Those are set per connection, not under `[auth]`, and
`0` or `None` turns either one off. With both off, nothing in the engine bounds guessing of that
secret. MLLP intake authentication (`tls_client_subjects`) has no guessable secret; its refusals
are charged to the same two budgets, at the `Http()` defaults, with no off switch. **An engine second factor
is built for every account, directory ones included** (BACKLOG #1144) — TOTP (WP-14) *and* WebAuthn
passkeys (WP-14b), the latter being the only phishing-resistant factor shipped. A directory
account (Kerberos or OIDC) enrolls on the same routes a local account uses. An earlier revision said
the factor was built "for local accounts only", which stopped being true when the enrollment ceremonies
began accepting a directory account. `[security].require_mfa` defaults **on** and its shipped scope is
**`every_local_account`** rather than the Administrator role, and it is enforced as an **access gate, not
only at the step-up boundary** — an MFA-pending session is refused on every authorized route. An earlier
revision of this sentence asserted the opposite on both counts and named the `[auth]` keys the loader
rejects; it also contradicted the Local row of the table above, which was right (see
[Multi-factor authentication](#multi-factor-authentication-totp-wp-14)).
**No pathway grants MFA satisfaction on an assertion the engine cannot read** (BACKLOG #1144). The
mechanism is a **per-mechanism argument**, not a blanket literal: `mfa_verified` is a keyword parameter
of `_complete_ad_login`. The Kerberos leg passes `False` — a service ticket carries no factor-strength
assertion `pyspnego` surfaces, so the engine grants nothing on it and mints the session MFA-pending,
leaving its own second factor to decide the rest. The federated leg passes
`[auth].oidc_require_mfa_claim` itself — on by default, and reached only after the claim gate has already
refused any token carrying no configured `amr`/`acr`, so the grant there is engine-verified rather than
assumed. Turn that setting off and the federated session mints **un**verified too, and `mfa_satisfied`
refuses it while `[security].require_mfa` is on (the default).

Two earlier revisions of this paragraph were wrong in opposite directions and are recorded so neither
returns: one said `_complete_ad_login` mints all three `mfa_verified=True` unconditionally, which was
wrong about the mechanism; the next said the AD and Kerberos pathways satisfy the engine's MFA gates
without an engine-verified factor, so a *domain ticket* reaches the same PHI surface as a
passkey-backed local Administrator. That was true of the shipped code when it was written, and the
code has since changed rather than the sentence being mistaken.

**What is still delegated, and what is not.** The directory keeps its own MFA policy (Entra Conditional
Access, an MFA proxy) and the engine still cannot read the outcome — that limb is protocol, not policy,
and no build changes it. What is no longer delegated is the *decision*: the engine does not treat an
unreadable directory assertion as a satisfied factor. OIDC remains the only directory leg carrying
engine-side evidence of strength at all.

### With no strength or recency from the identity provider, the engine assumes the minimum (ASVS 6.8.4)

This is the documented fallback ASVS 6.8.4 asks for. When a leg tells the engine nothing about how
strongly or how recently the user signed in, the engine counts **one factor and no recent sign-in**.
Only a check the engine runs can raise that. It may be, at least, a password or second factor the
engine verified itself, a signed `amr` or `acr` value its claim gate accepted, or a step-up it ran. OIDC requires two values: an
`auth_time`, and, while the claim gate is on, a configured `amr` or `acr`. A token missing either is
refused, which grants nothing. The table covers at least these legs. Each cell was read against the
code at engine commit `3345056505`, and the Where column names the code that does it, except the
**WebAuthn passkey** cell and the enrolment sentence of the **Engine TOTP or recovery code** cell,
which describe code merged after `3345056505` (BACKLOG #2239, #3061). The passkey cell's directory
sentence was read against `AuthService.finish_webauthn_assertion` at engine commit `8c13c9ae03`, and its
step-up window sentence against the change for vault BACKLOG #2964 item 14, and the
enrolment sentences against `AuthService.confirm_mfa_enrollment` and
`AuthService.finish_webauthn_registration` as BACKLOG #3061 left them.

| Leg | What reaches the engine about strength or recency | What the engine assumes when that says nothing | Where |
|---|---|---|---|
| **Local password** | No outside provider. The engine checks the password itself, so it knows what it checked | Mints the session MFA-verified only when the sign-in owes no second factor, or when a combined sign-in proved a TOTP code or a passkey assertion in the same request. Otherwise the session is MFA-pending. At sign-in, the step-up window opens only in two cases. One is a sign-in that owes no factor and is not from a first-seen address. The other is a combined sign-in | `AuthService._login_local`: `mfa_verified=not mfa_required` and its `seed_reauth` expression |
| **Engine TOTP or recovery code** | No outside provider. The engine checks the code itself | A good code marks the session's second factor and stamps the step-up window. Since BACKLOG #2142 it stamps no window on an `oidc` session, whose window opens only at the IdP. A directory account gets there only after the directory confirms the account (BACKLOG #2023). Confirming a TOTP enrolment also marks the factor, and for a directory account the engine asks the directory there too, before it checks the code (BACKLOG #3061) | `AuthService.verify_mfa`; `AuthService.confirm_mfa_enrollment` |
| **WebAuthn passkey** | The authenticator's user-verification flag | Not relied on for the factor. The engine asks for `user_verification=preferred` and verifies without requiring the flag, so a passkey counts as one possession factor and never more. No sign-in accepts a passkey alone, so it is always the second factor. The passkey-only assertion marks the second factor. When that completes a factor the session had not yet met, it re-anchors the session, and it stamps the step-up window only when the signed authenticator data carries the UV flag; without the flag it shuts any open window; never on an `oidc` session (vault BACKLOG #2964 item 14). On a session that had already met its factor it neither re-anchors nor stamps. The combined password-and-passkey sign-in stamps the window as before, whatever the flag, because the password is present. The UV flag is what the authenticator reports in its signed authenticator data. Under `attestation=none` the engine does not verify which authenticator model made that report, so the flag is the authenticator's own claim, not a factor the engine checked. At least `AuthService.finish_webauthn_assertion` reads the flag. For a directory account, the engine asks the directory before it marks the factor (BACKLOG #2239); [step-up](#step-up-re-verification-on-sensitive-operations-wp-l3-16-asvs-753) states when and what it refuses. Registering a passkey also marks the factor, and for a directory account the engine asks the directory there too, before it takes the challenge (BACKLOG #3061); the step-up window also gates that route | `auth/webauthn.py` `verify_assertion`; `AuthService.finish_webauthn_assertion`; `AuthService.finish_webauthn_registration` |
| **Kerberos / SPNEGO** | A service ticket. It carries no factor-strength or sign-in-time value that `pyspnego` surfaces | One factor and no recent sign-in. The session is minted `mfa_verified=False`, with no step-up window. While `[security].require_mfa` is on (the default), such a directory session owes an engine factor whatever `require_mfa_scope` says | `AuthService._authenticate_kerberos`; `AuthService._complete_ad_login`, where `seed_reauth=False` is a constant; `AuthService._unverified_session_owes_factor` |
| **AD bind, step-up only** | Whether the bind as the user succeeded. Nothing about the directory's own MFA | Not a sign-in since BACKLOG #1137. It re-proves the password behind a Kerberos session and stamps the step-up window. It grants no second factor: `reauth` stamps the window and never marks the factor. The directory's MFA is not delegated (BACKLOG #1144) | `AuthService.reauth` |
| **OIDC sign-in, recency** | `auth_time` in the signed `id_token`. The engine asks for it by sending `max_age` on every authorization request | Refused, with no time assumed. A missing `auth_time` fails as `auth_time_missing`, and one older than `[auth].oidc_max_age_seconds` as `auth_time_stale`. An accepted session also ends at `auth_time + oidc_max_age_seconds` when that is sooner than its other caps | `_check_auth_time` in `auth/oidc/claims.py`; `AuthService._authenticate_oidc` |
| **OIDC sign-in, strength** | `amr` and `acr` in the signed `id_token` | With `[auth].oidc_require_mfa_claim` on (the default), a token with no `amr` value in `oidc_mfa_amr_values` and no `acr` in `oidc_required_acr_values` is refused as `mfa_claim_missing`. With it off, the session is minted `mfa_verified=False`, the same minimum as Kerberos. Either way, no step-up window | `_check_mfa_gate` in `auth/oidc/claims.py`; `AuthService._authenticate_oidc`, which passes `oidc_require_mfa_claim` as the grant |
| **OIDC step-up** | A fresh `auth_time`, asked for with `max_age=0` and `prompt=login` | Refused when `auth_time` is missing (`auth_time_missing`, from the same claims check as sign-in). Also refused when it is earlier than the moment the flow was staged, less `oidc_clock_skew_seconds` (`step_up_not_fresh`). Also refused when it is not later than the IdP `auth_time` the session holds (`step_up_idp_auth_time_not_later`), or the session holds none (`step_up_idp_auth_time_missing`) (BACKLOG #2143). A pass stamps the step-up window and leaves the session's second-factor state as it was | `AuthService.begin_oidc_step_up` sends the request; `AuthService.complete_oidc_step_up` checks the answer |

**So no directory sign-in opens the step-up window.** Kerberos by either route and the OIDC callback
all mint without one. At sign-in, only a local sign-in that owes no factor, or a combined sign-in, can
open it. [Step-up re-verification](#step-up-re-verification-on-sensitive-operations-wp-l3-16-asvs-753)
is the source of record for what stamps the window later.

**An `acr` request with no required `acr` is refused at load (BACKLOG #2032), but a request that loads can still go unchecked.**
`[auth].oidc_acr_values` is only a request to the identity provider. The claim gate compares the
returned `acr` with `oidc_required_acr_values` alone. Settings load checks the pair while
`oidc_enabled` is on. It refuses a non-blank `oidc_acr_values` if `oidc_required_acr_values` names no
non-blank value (`AuthSettings._require_oidc_fields` in `config/settings.py`). The gate passes on a
matching `amr` **or** a matching `acr` (`_check_mfa_gate` in `auth/oidc/claims.py`). So a token whose
`amr` matches `oidc_mfa_amr_values` (default `["mfa"]`) signs in MFA-verified whatever its `acr`. A
deploying site that relies on `acr` alone would set `oidc_required_acr_values`, keep
`oidc_require_mfa_claim` on, and empty `oidc_mfa_amr_values`.

Load also refuses a request while `oidc_require_mfa_claim` is off (BACKLOG #2325). The gate then
reads no `acr` at all, so nothing would check the answer. A whitespace-only `oidc_acr_values` loads
as no request, and the authorization request carries no `acr_values`. Both list settings,
`oidc_mfa_amr_values` and `oidc_required_acr_values`, are stripped at load and lose blank entries,
in the TOML list form as in the env string form. A list of blanks is then empty, so a gate left with
nothing to match is refused. `_check_mfa_gate` also ignores a blank configured value, so an `acr` or
`amr` of `""` never counts as MFA. At least this request loads and is still not checked:

- A requested class that `oidc_required_acr_values` does not list. `messagefoundry check` notes it
  (`_check_oidc_auth_params` in `checks.py`).

This paragraph was read against engine commit `f1b813bce6` with the BACKLOG #2325 change applied.
The key's row is in the `[auth]` table of
[CONFIGURATION.md](CONFIGURATION.md#auth--authentication--rbac).

**What this fallback does not cover.** An `amr` or `acr` value that does arrive is the identity
provider's assertion, not a proof, and the IdP step-up keeps its stated skew residual; both are in
[Federated sign-in](#federated-sign-in-oidc-browser-only--adr-0142). The mTLS service-identity plane,
HTTP intake authentication and MLLP intake authentication open no interactive session and carry no MFA, as the tables above say.
So there is no strength to fall back from. SMART Backend Services is outbound: there the engine asks
for a token, so it is not a sign-in leg.

## Brute-force & abuse protection

### The documented protection set (ASVS 6.1.1)

Twelve controls defend the authentication surface against automated attack. Each is named with its
threshold, the switch that disables it, and — the part that matters for "not disabled or bypassable" —
**what is left when it is off**.

| # | Control | Protects | Threshold / window | Disable switch | What remains when off |
|---|---|---|---|---|---|
| 1 | **Per-account lockout**, on two counters (ADR 0197) | one account's credential-guessing, on the password **and** TOTP/recovery legs of sign-in and the **combined sign-in** (password and TOTP code in one request). The **sign-in** lock refuses a password-only sign-in and a Kerberos or OIDC sign-in, but **not** a combined one on a local account with TOTP enrolled, **nor** a combined passkey sign-in on a local account holding a discoverable passkey (ADR 0197 Amendment A wave 2), and **no** second-factor leg; the **second-step** lock refuses every sign-in and both second-factor legs. The step-up re-auth and password-change re-proofs feed the sign-in counter but are not refused by it; each **session** may fail `lockout_threshold` re-proofs (5 by default), and the failure that reaches it revokes that session (the note after the 6.1.3 paragraph above) | 5 consecutive failures on one counter → 15 min. The **sign-in** counter takes wrong passwords from a caller who has proved nothing, plus the re-proofs; the **second-step** counter takes failures from a caller who has proved one factor. Each count is applied by a single atomic store call, so parallel failures that reach the counter each land and a burst locks the account exactly as a serial run does. Within one API process, the sign-in and second-step checks on one account also run one at a time, and each failed sign-in holds that queue until its padded answer. So a burst of password-only sign-ins or second-step codes gets at most `lockout_threshold` guesses verified before the lock refuses the rest (BACKLOG #1943). Two cases fall outside that bound: engine shards serving their own API ports can each add one more, and the sign-in lock does not refuse a combined sign-in with both factors wrong. The owner accepted both as residuals on 2026-10-06 (BACKLOG #2284). ADR 0197 Amendment B states what bounds each, including with control 2 off. A lapsed window restarts the counter, so each lock expires on its own, and a live lock is never extended. **Each lock doubles per cycle, up to `lockout_max_minutes` (24 h), where the owner has a way past it**: the second-step lock on a local account, and the sign-in lock on a local account holding a discoverable passkey under the configured relying party (BACKLOG #3937), and the sign-in lock on a local account with a TOTP enrolled, unless the engine KNOWS this release refuses that enrolment (at least a marker it refuses, a key under 160 bits, BACKLOG #5340, or no secret; a TOTP it cannot judge still escalates, and a known-refused one escalates too in the races listed under [WebAuthn passkeys](#webauthn-passkeys-wp-14b-adr-0068), BACKLOG #3422). On every other lock **repetition is unbounded**: an attacker who keeps failing re-locks the account as each window lapses. **While the credential in force is engine-generated** (created, reset or factor-reset, and not yet replaced), sign-in failures count and **arm no lock** (ADR 0197 Amendment A). Signal, recovery and what to arrange in advance: below the table | **no dedicated off switch.** `lockout_minutes = 0` makes the lock expire instantly, which is the effective opt-out; `lockout_max_minutes = lockout_minutes` keeps every lock at the base length; `lockout_threshold = 0` is **not** an off switch — it locks on the *first* failure, and a session is revoked on its first failed re-proof | limiters 2 + 3 only |
| 2 | **Sign-in sliding window** (`allow_login_attempt`) | password-spraying across many usernames, which never trips a single account's lockout | > 10 attempts per client IP **or** > 60 across all clients, per 60 s (either dimension alone refuses — `global_full or key_full`); how a paid passkey sign-in `POST /ui/login` is counted is stated once, under [WebAuthn passkeys](#webauthn-passkeys-wp-14b-adr-0068), *The combined passkey sign-in* | `[auth].login_rate_limit_enabled = false` | lockout only — **and limiter 3 disappears with it** (see below). Nothing then bounds how many sign-ins wait in one account's queue (control 1), so a flood on one username also delays that account's own sign-ins (BACKLOG #1943) |
| 3 | **Per-actor credential-ceremony budget** (`allow_reauth_attempt`) | a session holder guessing a password at the re-proof surface, **before** the per-session cap revokes the session | > 10 ceremonies per acting **user**, per 60 s, on each of the user's keys: an `oidc` session's IdP step-up return draws a key of its own (the *Credential ceremonies* row of [Business-logic limits](#business-logic-limits-asvs-213) says so). **No global dimension** (`glob=0`) | *the same* `[auth].login_rate_limit_enabled`, among others ([SECURITY-LOOSENING.md](SECURITY-LOOSENING.md#authlogin_rate_limit_enabled--false-or-a-limit-looser-than-its-default--sign-in-attempts-go-less-paced) lists every value that turns it off) | the per-session cap — `POST /me/reauth` and `POST /me/password` still count each failure, and a session is revoked at `lockout_threshold` failures. An AD re-bind the engine does not count, such as one the DC ends busy, keeps no bound at all (BACKLOG #3169). Re-proofs run one at a time per account, so a burst on one session is checked one at a time against its cap, within one engine process |
| 4 | **argon2 concurrency cap** | executor exhaustion under a login flood | an instance semaphore sized `max(2, min(8, cpu_count))`; every hash/verify runs off the event loop | none | n/a |
| 5 | **Request-body cap + field limits** | oversized/ambiguous auth requests | ASGI middleware ahead of every route: any `Transfer-Encoding` (**411** for a coding list ending in a single `chunked` with no `Content-Length`, otherwise **400**), a `Content-Length` that is not one line of plain decimal digits (**400**), and a declared length over 1 MiB (**413**; the upload routes `/uploads` and `/ui/uploaded-logs/upload` alone admit up to `[store].max_upload_bytes`), each refused with the connection closed on HTTP/1.x (HTTP/2 and HTTP/3 forbid the `Connection` field, so a refusal there does not ask for a close). Every admitted request's body is also counted as the route reads it and held to the same cap, because a host need not deliver what the headers declare: at the first chunk past the cap the route gets a disconnect, and the client a **413** unless a response has already started, when no 413 is sent and the log says so. The count is held to the cap, not to the declared length. Under `serve`, llhttp ends a body at its `Content-Length` and frames a request with neither header as an empty body, so the count cannot pass the cap there; at least HTTP/2, HTTP/3 and an in-process ASGI call can deliver a body no header announced, or more than its `Content-Length`. A call with no body is admitted. Under `serve`, the pinned llhttp parser refuses some framing with its own **400**: most in the request head, so the middleware never runs; a malformed chunk in the body, unless the middleware's 411 has already closed the connection. [DEPLOYMENT.md](DEPLOYMENT.md#a-proxy-in-front-of-the-api-must-refuse-the-request-shapes-the-engine-refuses) lists the measured shapes | none | n/a |
| 6 | **Pre-auth client-network gate** | reaching the auth surface at all from an unlisted network | membership in `[security].allowed_client_networks` | `[]` = no restriction (the default) | limiters 1–3 |
| 7 | **Federated pending-flow bound** (`FlowCache.put`, **reject-when-full**) | flooding the OIDC start legs to exhaust engine memory or deny federated sign-in and step-up. The sign-in start is `POST /ui/oidc/start`, and `GET /ui/oidc/start` when its 3.7.3 interstitial is skipped, because that GET then runs the POST leg and stages a flow; with the interstitial shown, the default, the GET stages nothing — see the [Route → limiter map](#route--limiter-map). The step-up start is `POST /ui/reauth/oidc`, whose `begin_oidc_step_up` stages its flow in the **same** cache, so a flood on either start fills it for both | 16 pending flows per client IP, 512 engine-wide, 300 s TTL. It **rejects** rather than evicts — evict-oldest would turn a start-leg flood into a login DoS for legitimate users | **none** — and `oidc_flow_cache_max = 0` is not an opt-out either: `put` refuses at `len(entries) >= global_cap`, so `0` would reject **every** federated sign-in and IdP step-up (`FlowCacheFullError` on the first flow, an OIDC denial of service). The load refuses a cap below `1` (BACKLOG #5318); treat it as a security-relevant value | limiter 2 on the sign-in start, which charges `allow_login_attempt` first; limiter 3 on the step-up start, which charges `allow_reauth_attempt` first |
| 8 | **WebAuthn pending-ceremony bound** (`ChallengeCache.put`), and the **pre-auth sign-in pool** (`PreAuthChallengePool.put`, ADR 0197 Amendment A wave 2) | flooding passkey registration/assertion ceremonies, and the usernameless passkey sign-in's challenges | 16 pending ceremonies per **user** (evicts that *same* user's oldest, so one principal can never deny another's), 4096 engine-wide (**refuses** with a cause-naming `ChallengeCacheFullError`), 120 s TTL. The pre-auth pool is its own: 4096 challenges, 120 s TTL, keyed by an opaque per-begin handle and never by client address, and a full pool **evicts its oldest** rather than refusing, so a flood can cost the owner a retry but never refuses the ceremony. Its begin leg (`POST /ui/login/passkey`) charges limiter 2 first; with limiter 2 off a fast enough flood can evict an owner's challenge before they finish | none | limiter 3 where the console charges it — `POST /ui/reauth/webauthn` (`ui_reauth_webauthn`, the assertion **finish** leg), plus `POST /ui/reauth` (`ui_reauth`) and `POST /ui/mfa` (`ui_mfa_submit`), whose code and password error re-renders re-stage fresh assertion options, for a session they read as not having met its factor, after the route has already charged `allow_reauth_attempt`. One `POST /ui/reauth` branch is the exception: its passkey-first refusal for a passkey-only session re-stages options **before** the limiter and charges nothing. The routes that *stage* a ceremony — the thing `ChallengeCache.put` actually bounds — charge no **auth-surface** limiter, but they are not unpaced: `POST /ui/account/webauthn/enroll` charges the per-actor **admin-write floor** (`allow_admin_write`, non-GET only, in `require_ui` — see 2.1.3 below). `GET /ui/reauth` and `GET /ui/mfa`, which re-stage fresh assertion options on **every** render for a session they read as not having met its factor, charge nothing at all, because that floor is non-GET only. There this bound plus cookie-holder-only reachability is all there is |
| 9 | **JWKS min-refetch floor** (`JwksCache.get_key`) | unauthenticated `kid`-driven refetch amplification against the IdP on the OIDC callback leg — the sibling of control 7 on the *other* federated leg | one upstream fetch per **300 s**, globally (`[auth].oidc_jwks_min_refetch_seconds`), plus a `_MAX_JWKS_BYTES` **512 KiB** response-body cap and a 3600 s key TTL. Within the floor an unknown `kid` raises `JwksError` and that login fails (a still-cached key is served even past the soft TTL rather than fail while throttled). A key within its TTL is served from the cache without waiting on a refresh in progress only while that refresh is younger than 10 s, so a key the refresh withdraws keeps verifying for at most 10 s after the refresh starts, or until it publishes the new set if sooner; after that such a lookup waits like any other. Any other lookup waits at most 10 s for the refresh to release the cache, and is decided normally if it gets it. A lookup whose wait runs out before its key is current is refused, and audited `jwks_refresh_busy` rather than `unknown_kid`, because the IdP was slow and the token's `kid` was never judged; it is refused even if the refresh later fails and leaves the old keys in place. It is not the outage reason either: that lookup made no request, so no transport failure was seen, and ADR 0142 Amendment E lets only a transport failure mark the IdP unavailable. The 10 s bounds that wait, not the refresh, whose fetch is bounded per socket operation only, and not at all while the IdP's host name resolves (BACKLOG #6905) | `oidc_jwks_min_refetch_seconds = 0` — the load floors it at `0`, refusing at least a negative (BACKLOG #5318) and a value too large for a float, so this **is** a genuine opt-out, and it restores the amplification | limiter 2 and control 7 (the same legs charge `allow_login_attempt` and stage a bounded flow first) |
| 10 | **Repeated-credential audit budget** (`allow_repeated_credential_audit`) | an unauthenticated caller growing `audit_log` by sending a repeated `Authorization` header or session cookie, which is refused before any credential is read (BACKLOG #2454) | > 10 `auth.repeated_credential` rows per client IP **or** > 60 across all clients, per 60 s. Its own budget: it never draws on, or exhausts, limiter 2. A flood from many addresses can spend the global 60, and other refusals in that window then get the line and no row | *the same* `[auth].login_rate_limit_enabled` | the refusal is unchanged: every repeat is still a `400` and a WARNING line. Only the row loses its bound, so with the switch off every refusal writes one |
| 11 | **Step-up return audit budget** (`allow_step_up_return_audit`) | many accounts' live IdP step-up flows, or a page that sends many operators' browsers to `GET /ui/oidc/callback`, growing `audit_log` through the step-up return's refusals that consume nothing and so repeat while the flow lives: a `state` mismatch, on the completion or the abandon leg, and a non-navigation fetch (BACKLOG #3965) | > 10 such rows per **source** per 60 s, where the source is the staged **user**, or, for a flow that names no user, the callback's client **address**. Behind that, a **backstop** of 60 rows across all sources per 60 s: past it each **account** still writes one row a window, and a source with no account writes none. The first row it stops in a window, per audit action, pages `audit_write_failed` keyed `step_up_return:audit_budget:<action>`, with an ERROR line; a row the per-account floor writes pages nothing. Its own budget: it never draws on, or exhausts, limiter 2 or limiter 3, and it gates the **row only**. An over-budget refusal answers exactly as before (a `state` mismatch the step-up page with **403**, a non-navigation fetch a **303** to `/ui/login?e=oidc_failed`), consumes nothing, and writes a WARNING line instead of the row. So one source spending its budget costs no other source a row; a flood across many sources that spends the backstop still leaves each account one row that window, and pages once it stops one; and none of it refuses anyone's step-up return | *the same* `[auth].login_rate_limit_enabled`, among others: `login_rate_limit_global = 0` removes its backstop and with it the page, `login_rate_limit_per_ip = 0` its per-source figure, and a `login_rate_limit_window_seconds` of `0` the whole budget while the switch reads on. A **lower** `login_rate_limit_global` also writes fewer of these rows; a negative one is refused at load (BACKLOG #5318). The startup loosening report names those values for the sign-in and ceremony limits only; [SECURITY-LOOSENING.md](SECURITY-LOOSENING.md#authlogin_rate_limit_enabled--false-or-a-limit-looser-than-its-default--sign-in-attempts-go-less-paced) says they loosen this budget too | nothing: the same switch removes limiter 3, whose per-user return key otherwise holds each user's step-up returns, these rows among them, to 10 a window with no ceiling across users. The refusals are unchanged, and with the switch off every one writes its row |
| 12 | **Sign-out miss-row budget** (`_admit_logout_miss_row`) | an unauthenticated caller growing `audit_log` through `POST /ui/logout` with a cookie that ends no session, each request writing an `auth.logout` row with `outcome` `nothing_to_revoke` (BACKLOG #4735) | For each engine process, per 60 s: > 3 such row writes begun per source **or** > 120 begun across all sources, where the source is the client address and every caller with no address shares one; a miss past either is counted, and at most one `auth.logout` row with `outcome` `unrecorded` is begun to write the count, with a WARNING line once it is written. [Session inventory](#session-inventory--targeted-revocation-wp-10) states its limits | none: it is always on, and `[auth].login_rate_limit_enabled` does not turn it off | nothing to turn off. It gates the row only, so a sign-out is never refused, and each miss still runs one store write transaction that this budget does not bound |

**Control 1 bounds the lock; it bounds the campaign only where the owner has a way past it
(ADR 0197).** Each lock releases itself, and the next run to the threshold sets the next one. What
changed is what a campaign costs, and whom:

- **A local account with TOTP enrolled.** A caller who knows only the username feeds the sign-in
  counter, and that lock no longer keeps the owner out: the owner signs in with the password and the
  authenticator code in one request, which the sign-in lock does not refuse. So that lock may
  escalate, and it does, doubling per cycle to `lockout_max_minutes`: about 35 password guesses on
  the first day and about 5 a day after, while the owner stays out, down from 480. The engine checks
  both factors on every combined sign-in and answers every refusal the same way, in the same padded
  time, so the caller learns a verdict only when both are right. The `auth.login_failed` row matches:
  every refused combined sign-in on such an account records the same reason, `bad_credentials`,
  whichever factor was wrong (BACKLOG #1131). A per-factor slug there was a password oracle to an
  `audit:read` holder who is not an administrator, since that reader could arm the sign-in lock and
  read off the trail, one request per candidate, which candidate password was right. The uniform
  slug removes that per-request oracle; the per-factor failure **count** survives only on the
  `users:manage` lock-state surface, and the account holder's own out-of-band lock notice still
  names which factor was right. **The coarser lock-event oracle is closed too, by owner ruling
  2026-09-28.** The second-step counter is fed only by a right factor, so sending one candidate
  `lockout_threshold` times locks it only when the password was right. The rows that lock leaves
  are now read only with `users:manage`, and a sign-in refused by a live lock writes the same
  `auth.login_failed` row as a wrong credential. So a reader without `users:manage` sees one
  identical row per refused attempt, whichever candidate it sent; see [Audit](#audit-1) for which rows
  are hidden and from whom.
- **A local account with a discoverable passkey** (ADR 0197 Amendment A, wave 2). The owner signs
  in with the password and a passkey assertion in one request, through a usernameless ceremony,
  which the sign-in lock does not refuse. Both factors are always checked. A right password beside
  an invalid assertion is counted and audited exactly as a wrong one, on the sign-in counter, so
  neither the counts nor the rows show which password was right; the cost is a lost signal, since a
  right password beside a junk assertion no longer tells the owner the password is known. That lock
  escalates on such an account, as it does beside TOTP, where the passkey is under the
  configured relying party and the `[webauthn]` extra is installed (BACKLOG #3937). With no
  relying party configured it keeps the fixed
  length, since a passkey pinned to another hostname may not sign the owner in. It keeps the fixed
  length too where the passkey set read inside the failure's own increment holds a cell the driver
  cannot decode or a row that does not parse, and the failure still counts. Any other error
  reading the set fails the increment, as any write failure does.
- **A caller holding one factor** (the password, the TOTP device, a passkey, or a directory sign-in)
  feeds the second-step counter. That lock refuses every sign-in, and on a local account it doubles per cycle
  too, because one of the owner's two factors is already lost.
- **A local account whose credential the engine generated** (ADR 0197 Amendment A): an account an
  administrator created, or one an administrator reset (either reset). Wrong passwords count and are audited but **arm no sign-in lock**,
  because nobody can guess the credential. Under the shipped `[security].require_mfa` the holder
  enrols TOTP or a discoverable passkey before replacing it, so the account goes from a generated
  credential to a way past without a lockable gap. The second-step lock arms as usual.
- **Every other account** keeps the fixed lock: a local account with a chosen password and no TOTP
  or discoverable passkey that the requirement does not cover (`require_mfa` off, or `[security].require_mfa_scope` narrowed
  to administrators), one that reached that state some other way, and every directory account's
  sign-in lock. There the account row persists a count and an expiry, the next lock starts when the
  last one lapses, and the number of cycles has no ceiling. The account is reachable in the gap
  between one lock expiring and the next being set, and no longer. **The engine names every covered
  local account in that state**: at startup it logs a WARNING and writes one
  `auth.lockable_account_census` audit row, and `messagefoundry verify` fails its
  `auth.lockable_accounts` check. It also names every enabled TOTP key it cannot decrypt, directory
  accounts included, which would turn the owner's way past into a self-lock. Disabled accounts are
  named too, since one is lockable the moment it is re-enabled. It also names, as information and not
  a finding, the covered accounts whose only way past is a passkey recorded as discoverable, since
  that record is what the client reported and a client that does not conform can overstate it. Neither refuses to start. Run from a
  shell without the store key, `verify` reports an ERROR naming the key rather than every enrolled
  account.

Sustaining any lock costs far fewer attempts than control 2's sign-in window admits from a single
client address, so control 2 does not bound it. The exposure is availability, not credential
disclosure, and its scope is narrow: without a session, only **local** accounts can be locked at all.
Every leg that feeds a directory account's engine row needs a live session first: at least the step-up
re-bind, and the TOTP leg once the account has enrolled a code (the lockout-asymmetry note above says
why). Control 6 refuses an off-network client before any
failure is counted — but only where client addresses are meaningful. Behind an undeclared proxy or
NAT control 6 is **inert**, by its own honest-limit note above, so it narrows who can reach the
account rather than closing the case.

**The residuals ADR 0197 names, each with its status.** (1) Accounts with no TOTP and no discoverable
passkey under the configured relying party keep the fixed, unbounded lock above; since
BACKLOG #3937 a passkey-only account under it escalates as a TOTP account does. Directory accounts are unaffected. *Not accepted for 6.1.1 scoring, owner ruling
2026-09-28 ("No, fix it").* This tag used to read "Accepted with option E, owner ruling 2026-09-27",
which was wrong: the 2026-09-27 rulings named residual 4 alone. ADR 0197 Amendment A, wave 1,
closes (1) under the shipped defaults: every covered local account holds a generated credential or
TOTP, and the census above names any that does not. It stays open, outside the documented
protection, where `require_mfa` is off or narrowed. That scope is a Manager decision of 2026-09-28,
not an owner ruling.
(2) A TOTP-enrolled owner without the way past (a lost device, or a client that does not send the
code) is kept out for up to `lockout_max_minutes`; the remedy is `admin-unlock`. *Accepted with
option E, owner ruling 2026-09-27.* (3) A holder of one factor can hold a local owner out for up to
`lockout_max_minutes` per cycle, and a leaked-password list can do that to many accounts at once.
*Accepted with option E, owner ruling 2026-09-27.* (4) **Control 2's global ceiling is its own
denial lever**: 60 attempts a minute across all clients refuse every sign-in on the engine, the
owner's combined sign-in included, so a username-only caller can still keep a TOTP-enrolled owner
out, by denying everyone; behind an undeclared proxy or a shared NAT that costs only about 600
requests an hour. *Accepted for 6.1.1 scoring, owner ruling 2026-09-27.* Note: this residual
predates the paid passkey sign-in POST skip (engine PR 2616, 2026-10-28), which passes control 2
even while the global ceiling is full; see [WebAuthn passkeys](#webauthn-passkeys-wp-14b-adr-0068),
*The combined passkey sign-in*. (5) The owner's own typos
can reach the escalating second-step lock: a combined sign-in with one factor wrong counts there,
including a code that missed its 30-second step or was already used. *Named after the ruling;
mitigated by the notice's "if these attempts were your own" wording, which keeps it from telling an
owner who mistyped to replace a working factor.* ADR 0197 Amendment B adds two more. One is the
combined sign-in's missing time floor (see "What these floors do not do"). The other is the two
cases outside control 1's per-account bound (its row in the table above). *Accepted as residuals,
owner ruling 2026-10-06; how ASVS scoring weighs them is not decided.*

**Signal.** The account holder gets an `ACCOUNT_LOCKED` security event — mailed only under the
conditions the security-event notification section above states (an alert sink configured, the
notification setting on, and an address on the account), and recorded on `GET /me/security-events`,
which is a self-scoped feed the holder can read only while they still hold a live, fully-authenticated
session. Each refusal is also audited, so a campaign is visible in the audit log while it runs. Every lock
writes `auth.account_locked`, but the mail is **throttled by time** (ADR 0197): at most one per lock
kind per account per 24 hours, and always one for the first lock after a quiet day. Each mail names
the lock and its cycle count, and writes its own `auth.lock_notice` row, which is what the throttle
reads. With a relay wired, that read and the mail run in a background task (BACKLOG #2216). The
refusal writes `auth.account_locked` first and does not wait for the task. So a large audit log would
not push a refused sign-in past its padded slot. The task is queued per account and lock kind within
one API process. Two locks of one kind landing together there would send one mail. **One throttle
read runs at a time in each API process, across every account**, so locks on many accounts at once
cannot fill the store's read pool that sign-ins wait on; each mail then waits behind the reads
queued before it. Every backend carries an `(actor, action, id)` index for that read, keyed on a
prefix of the actor on Postgres (vault BACKLOG #3120). A companion `(actor, id)` index, keyed the
same way, serves the audit reads filtered by actor without an action equality (`GET
/audit?actor=`, its export pages, `/me/security-events`); without it SQLite sought the actor on the
first index and then sorted all of its rows. That each read seeks its index is measured on SQLite only; on Postgres and SQL Server
the planner's choice is not tested. The residuals are listed below, under *Declined, each with its
residual*. A sign-in lock
notice on a TOTP-enrolled local account tells the owner to sign in with the password and the code
together; a second-step notice says which factor was right and, **if the
attempts were not the owner's**, to get a password reset or `admin-unlock` and replace that factor.
**Current lock state is shown to administrators only** (BACKLOG #1131). `GET /users` carries a
`lock_state` object per account with both locks: whether each is live now, when it ends, its
failed-attempt count and its lock-cycle count. The engine decides "live" on its own clock at read
time. The console's users list shows a "Locked until" badge on a locked account, and the user page
shows both locks, their counts and the ways to end one early. The object goes only to a
`users:manage` holder, which no custom role can grant. A `users:read`-only caller gets
`lock_state: null`, which means "not shown", not "unlocked", and the console hides the column
for that caller. `/auth/me` shows the account holder none of it. The surface is read-only: it adds no
unlock route, and a locked account still lists as enabled.

**Recovery.** Absent a sustained attacker nothing is needed — each lock expires on its own. On a local
account with TOTP enrolled, the owner holding both factors needs nothing either, whatever the sign-in
lock says: they sign in with the password and the authenticator code together. Against a sustained
attacker otherwise: across all three store backends **at least** four writes clear a lock —
`set_password` (both locks), the successful-login write (both locks and both cycle counts), the
atomic failed-attempt write (`increment_login_failure`, one counter's **already lapsed** lock), and
`clear_lockout`, the offline unlock's write below (both locks). The login-time rehash writes the
hash alone and clears nothing. Three of the four can end a lock that is still live. `set_password`
and that offline unlock can end either lock. The successful-login write can end a live **sign-in**
lock only. The failed-attempt write runs under a live lock too, but it clears only its own counter's
lock, and only once that lock has lapsed. Control 1 refuses a password-only sign-in before any
credential is verified, so a sign-in reaches the successful-login write under a live sign-in lock
only as a combined sign-in with both factors right. A session holder reaches it too, with a good
TOTP or recovery code (`verify_mfa`) or a good passkey assertion (`finish_webauthn_assertion`),
because the sign-in lock refuses neither leg. Each success makes that write, the code leg's
(BACKLOG #5782, from `_mfa_verified_after_rotation`) only while the row still holds what its
re-read saw before the stamp, so a lock or failure committed since is kept. Nothing reaches the
successful-login write under a live second-step lock, which refuses every sign-in and both of those
legs. A good password re-proof or IdP step-up clears neither lock: the re-auth leg's clear is
decided only with neither lock live and written only while the row still holds what the proof
read, so a lock set after the proof is kept (BACKLOG #5900, under
[Step-up re-verification](#step-up-re-verification-on-sensitive-operations-wp-l3-16-asvs-753)).
At least three routes reach `set_password` while a local account is locked,
and **each of these issues a new password rather than merely lifting the lock**: the holder's own
`POST /me/password`, reachable only while they still have a live session (session validation
consults neither lock, neither lock refuses this re-proof, and that route is exempt from the
must-change gate and, for an account with no factor, from the MFA-pending gate; a local account
`[security].require_mfa` covers still needs TOTP or a discoverable passkey first, ADR 0197
Amendment A), the
[administrator's password reset](#admin-password-reset-wp-l3-12-asvs-646), and the administrator's
factor reset (`POST /users/{id}/reset-mfa`), which writes a generated credential on a local account
and none on a directory account (ADR 0197 Amendment A). A stolen session cannot use the first
to guess past its cap. The one shipped command that lifts a
lock without issuing a password is `messagefoundry admin-unlock`
([ADR 0171](adr/0171-offline-administrator-unlock-a-host-gated-cli-recovery-path-for-a-sole-administrator-lockout.md)),
which is gated on **host access** rather than on a credential: reaching it needs the config, the store
path and, on an encrypted store, the key material. It clears **both** locks and reports both old
expiries and both cycle counts. It keeps the cycle counts, so a campaign that resumes resumes at the
escalated length; `--reset-cycles` zeroes them when the operator knows the campaign is over.

**Arrange in advance.** Keep a **second administrator who can sign in**: both administrator resets
refuse a self-reset, so a sole administrator holding no live session has no *in-band* route back for
as long as an attacker sustains a lock that sign-in cannot pass: the second-step lock, or the sign-in
lock on any account except a local one with TOTP enrolled. Only the host-gated `admin-unlock`
remains, which needs access to the engine host itself.

**Replace a sole administrator's authenticator seed from the host.** If you suspect the TOTP seed
has leaked, or the device holding it is lost, run `messagefoundry admin-reset-totp --username
<name>` with the engine stopped ([ADR
0171](adr/0171-offline-administrator-unlock-a-host-gated-cli-recovery-path-for-a-sole-administrator-lockout.md)
Amendment B, BACKLOG #2226, owner ruling 2026-10-06). A sole administrator whose one factor is
TOTP has at least this route, which needs neither a second administrator nor
`[security].require_mfa = false`.
The administrator reset refuses a self-target, and self-service removal refuses the last factor. It
uses the same host gate as `admin-unlock`.

1. The command refuses, before showing anything, at least: an unknown account, a non-Administrator,
   a disabled account, an account with no TOTP enrolled, and an account with TOTP on but no seed
   stored. It also refuses an Administrator who is not the only enabled one, and names another:
   that administrator resets the account from the web console (Users, Reset MFA).
2. It shows a new key and its `otpauth://` URI on the console only, never on stdout or stderr. The
   URI names the new entry `<name> (replaced <date>-<time>)`, so the app lists it apart from the
   old one. Add it as a new entry and type the code it shows.
3. Only after a good code does it write. One transaction swaps the seed and the recovery codes,
   ends every session of the account and writes the audit row, and it leaves TOTP on throughout.
   So the account never has no factor, and the swap is never live unrecorded. A wrong code, a lost
   console or a refused audit row writes nothing, and the old entry keeps working. So does a
   removal or a new enrolment that lands while you type: the write checks the enrolment it read.
   Follow what its message says about the new entry when it writes nothing.
4. It shows the new recovery codes on the console once. The old entry and the old codes stop
   working. Delete the old entry, the one you signed in with until now, from the app.

The audit row is `auth.admin_totp_reset`, naming the OS user. After it, the command sends the
account an `mfa_enabled` notice where a relay is configured. It keeps passkeys and says so when the
account has one; remove one from the web console if its device may be compromised too. It does not
clear a lockout; run `admin-unlock` for that. An error from the write is read back before the
command reports it, because on a server store the error can follow the commit. Exit 3 means the
seed was replaced, or may have been, and the message says which. The exit codes and what each
message tells you to do are in ADR 0171 Amendment B, under "An error does not say whether the
commit landed". Another account's authenticator is reset from the web console (Reset MFA),
because a host-run replacement would leave the new seed with whoever ran it.

> **Binding conditionality — controls 2 and 3 are one switch, not two.**
> `[auth].login_rate_limit_enabled = false` constructs **neither** limiter: `_login_limiter` and
> `_reauth_limiter` are both `None` and both accessors then return `True` unconditionally. They share
> the same thresholds (`login_rate_limit_per_ip`, `login_rate_limit_window_seconds` — the per-IP name is
> historical; limiter 3 keys on the **user**) and limiter 3 has no enable flag, no thresholds and no
> window of its own. They must never be described as independent controls. Turning that one flag off
> leaves the per-session cap as the only bound on session-holder password guessing: `POST /me/reauth`
> and `POST /me/password` still count each failure, and a session is revoked at `lockout_threshold`
> failures (BACKLOG #1138). That bound covers only the re-proofs the engine counts: an AD re-bind it
> does not count keeps none (BACKLOG #3169). The same flag also removes controls 10 and 11, the two
> audit-row budgets on these knobs. The flag is not the only value that turns limiter 3
> off; [SECURITY-LOOSENING.md](SECURITY-LOOSENING.md#authlogin_rate_limit_enabled--false-or-a-limit-looser-than-its-default--sign-in-attempts-go-less-paced) lists the others.

The two limiters exist separately for a reason: limiter 2's **global** budget is shared with the
unauthenticated sign-in surface. Anyone able to reach the login page can exhaust it without holding a
credential. So limiter 3 keeps the step-up re-proofs off it: the password and re-bind legs
(`POST /me/reauth`, `POST /ui/reauth`) and the passkey leg (`POST /ui/reauth/webauthn`). A flood on
the sign-in surface cannot deny those, or the step-up actions behind them.

**An `oidc` session's step-up draws limiter 3 at both of its legs (BACKLOG #3374).** Such a
session steps up only at the IdP. Its start, `POST /ui/reauth/oidc`, draws limiter 3 under the
session's user. The IdP returns through `GET /ui/oidc/callback`, which cannot read the session
cookie. So before it charges anything, the callback reads the user that the start leg staged on the
flow its cookie names (`oidc_step_up_flow` runs ahead of both limiters), and charges limiter 3
under a key of its own for that user, apart from the key the start leg and the user's other
ceremonies charge. Only a callback whose cookie names no live step-up flow charges limiter 2: a
sign-in return, or a forged, missing or expired cookie. So a flood on the sign-in surface cannot
refuse an IdP step-up's return, and one IdP step-up spends one attempt of the user's own key. A
flood that fills the pending-flow cache can still refuse the step-up's **start**, because both
start legs share that cache (control 7). A refused return answers **429** with the step-up page
for the staged continuation, no `Retry-After` and no audit row, and consumes nothing. A reload of
the return retries it once the key refills, if the IdP's authorization code is still redeemable
then, which the engine does not control; the page's own button starts a fresh flow. The
flow cookie is SameSite=Lax, so a foreign page can send a browser that holds a live step-up flow to
the callback. Each such navigation spends that user's return key while the flow lives, which can
refuse that user's IdP returns and none of their other ceremonies. That key has no global ceiling
(`glob=0`). The refusals on a step-up return that consume nothing, and so repeat while the flow
lives (a `state` mismatch, on the completion or the abandon leg, and a non-navigation fetch), write
their audit rows only within control 11 of the
[6.1.1 protection set](#the-documented-protection-set-asvs-611), the step-up return audit
budget, whose row states its rules and what an over-budget refusal does (BACKLOG #3965).
A refusal that consumes the flow writes at most one row per flow, so the start leg's per-user key
bounds those, with no ceiling across users.

**What a tripped control looks like (6.1.1's "consequences of these defenses being triggered").**
Control 1 refuses before checking the presented credential and audits the refusal, with one
exception: the sign-in lock lets a **combined** sign-in through, on a local account with TOTP enrolled
or as the combined passkey sign-in [WebAuthn passkeys](#webauthn-passkeys-wp-14b-adr-0068) describes,
to a check of **both** factors, and refuses it only if they are not both right, in the same answer
and the same padded time as every other refusal (ADR 0197). (The password path still hashes against
a dummy value first, so a locked account answers in about the time a real check takes.) The event name differs per leg:
`auth.login_locked` on the local password path (`AuthService._login_local` in
`messagefoundry/auth/service.py`), `auth.mfa_failed` with `reason=locked` on the TOTP/recovery leg
(`AuthService.verify_mfa`), `auth.webauthn_failed` with `reason=locked` on the assertion leg
(`AuthService.finish_webauthn_assertion`). Only the second-step lock refuses those last two legs; the
sign-in lock refuses neither. Those are not the only legs that write the lock row: at least the two
enrolment legs write it too for a directory account, `auth.mfa_failed` from
`AuthService.confirm_mfa_enrollment` and `auth.webauthn_failed` from
`AuthService.finish_webauthn_registration`, both through `_mfa_lock_refused` after a confirmed
directory lookup
(see *The two enrolment legs ask the same question before a new factor marks the session*). The
Kerberos and OIDC sign-ins are the exception to
"before": they read both locks only once the ticket or token has verified and the principal has
resolved, then refuse with `auth.directory_login_locked` and `reason=locked`
(`_directory_login_refusal`; its own action since BACKLOG #3726).
The attempt that crosses the threshold, on any feeding leg,
also writes `auth.account_locked`. The re-proofs are not refused by either lock; the failure that spends a
session's cap revokes it, answers **401** on the JSON routes (the console sends the browser to
sign in), and is audited as `auth.reauth` with `session_revoked=true`
(`AuthService.reauth`) or `auth.password_change_failed` with `reason=session_revoked`
(`AuthService.verify_current_password`). They are cited by method rather than line because the line
numbers drifted. Controls 2 and 3
return **429**. A `Retry-After` is carried by `POST /ui/login` and `POST /ui/login/passkey` (control 2: the whole sign-in window) and by `POST /ui/reauth`,
`POST /ui/reauth/webauthn`, `POST /ui/account/webauthn/verify` and `POST /ui/mfa` (control 3); the three JSON sign-in routes, the three JSON ceremony
routes (`POST /me/password`, `POST /me/reauth`, `POST /me/mfa/confirm`, all via
`auth_routes._rate_limited`), `POST /ui/reauth/oidc` (whose 429 re-renders the step-up page), `GET /ui/oidc/callback` on a
step-up return (whose 429 does the same),
`POST /ui/account/mfa/verify` (via the console
`_rate_limited`) and `POST /ui/account/password` (which re-raises the JSON handler's 429) carry none. The other console
*entry* routes, `GET /ui/sso`, `POST /ui/oidc/start` and `GET /ui/oidc/callback` on a sign-in
return, answer with a **303 redirect** instead of a 429, and so does `GET /ui/oidc/start` when its interstitial is skipped
(see the limits table below for that split). Control 7 rejects
with `FlowCacheFullError`. The sign-in start leg turns it into a **303 redirect to `/ui/login?e=rate_limited`**,
rendered as "Too many attempts — wait a moment and try again." The step-up start leg,
`POST /ui/reauth/oidc`, turns it into a **429** that re-renders the step-up page, with no
`Retry-After`. Each adds a `_log.warning`, and deliberately **never** an audit row, so a flood
cannot amplify into unbounded `audit_log` growth.
Control 8's per-user arm is silent (it evicts the same user's own oldest pending ceremony); its global
arm raises `ChallengeCacheFullError`, whose message names the cause and points at `admin_reset_mfa` as
the recovery path. Controls 4–6 are covered in their own rows.

### Route → limiter map

**Scope, because its absence has been misread.** This map enumerates the **auth-surface** limiters only — the sign-in window (control 2) and the per-actor ceremony budget (control 3). It is **not** an inventory of everything that paces a route. Every non-GET `/ui` route gated by `require_ui` additionally charges the per-actor **admin-write floor** there, and every non-GET route behind `require_paced`, `require_step_up` or `require_step_up_action` charges it in `_enforce_admin_write_pacing`; that limiter is documented in the ASVS 2.1.3 table below, not here. So a route absent from this map is not thereby unpaced. Five `/ui/account` writes — `mfa/enroll`, `mfa/disable`, `sessions/{session_id}/revoke`, `sessions/revoke-others` and `webauthn/{credential_id_hash}/delete` — charge that floor and no auth-surface limiter, which is why they appear in neither column.

| Route | Limiter | Notes |
|---|---|---|
| `POST /auth/login` | sign-in window | |
| `POST /auth/negotiate` | sign-in window | |
| `POST /auth/mfa-verify` | sign-in window | an **authenticated** route drawing the sign-in budget (it is a mid-login challenge); also feeds the per-account lockout |
| `POST /ui/login` | sign-in window; how a paid passkey sign-in POST is counted is stated once, under [WebAuthn passkeys](#webauthn-passkeys-wp-14b-adr-0068), *The combined passkey sign-in* | 429 carries a `Retry-After` of the whole sign-in window |
| `POST /ui/login/passkey` | sign-in window | the passkey sign-in's begin leg (ADR 0197 Amendment A wave 2), charged **before** it stages a challenge; how `POST /ui/login` then spends that charge (`StagedChallenge.paid`) is stated once, under [WebAuthn passkeys](#webauthn-passkeys-wp-14b-adr-0068), *The combined passkey sign-in*. 429 as `POST /ui/login` |
| `GET /ui/sso` | sign-in window | the token-bearing leg only; the RFC 4559 challenge leg is deliberately unthrottled |
| `POST /ui/oidc/start`, `GET /ui/oidc/callback` | sign-in window; the callback's step-up return draws the per-actor ceremony budget instead | one browser login charges it **twice**. The callback reads the flow its cookie names first: a live step-up flow's return charges a key of its own for the user that flow names, as the `POST /ui/reauth/oidc` row says, and every other callback charges the sign-in window (BACKLOG #3374). **Note the verb, and the condition on the GET.** The start leg is a **POST** since the ASVS 3.7.3 interstitial. By default `GET /ui/oidc/start` renders the "you are leaving this site" page, stages **no** flow and charges **no** limiter; the flow starts only when the operator confirms with the POST. **The GET skips that page** when `[security].external_link_interstitial` is off, or when the IdP's authorization host is inside `[security].organization_domains` or on `[security].external_link_allowlist` (`_interstitial_needed()` false). It then runs the POST leg itself (`ui_oidc_start`): the same-origin check, this limiter, the `Sec-Fetch-Mode` check and a staged flow, with the same 303 on a throttle. So the GET charges the window and stages a flow exactly when the interstitial is skipped. |
| `POST /me/password` | per-actor ceremony budget | **not** the sign-in window |
| `POST /me/reauth` | per-actor ceremony budget | |
| `POST /me/mfa/confirm` | per-actor ceremony budget | |
| `POST /ui/reauth`, `POST /ui/reauth/webauthn` | per-actor ceremony budget | the only route that finishes a WebAuthn assertion is the second one; **both carry `Retry-After: 30`** on the 429 (the first as an `HTTPException` header, the second on a `JSONResponse`) |
| `POST /ui/reauth/oidc` | per-actor ceremony budget | registered only with federation on; the federated step-up's start leg (BACKLOG #296). Its 429 re-renders the step-up page and carries **no** `Retry-After`. The IdP's return lands on `GET /ui/oidc/callback`, which charges this limiter too, under a key of its own for the user the staged flow names, and answers a refusal with the same 429 page and no `Retry-After` (BACKLOG #3374) |
| `POST /ui/mfa` | per-actor ceremony budget | the ASVS 6.3.3 sign-in gate: it submits the second factor for a session that has already proven its password, so it draws the same budget as `POST /ui/reauth` and carries the same `Retry-After` |
| `POST /ui/account/mfa/verify` | per-actor ceremony budget | |
| `POST /ui/account/webauthn/verify` | per-actor ceremony budget | the passkey registration finish (BACKLOG #3014); its 429 is a `JSONResponse` carrying `Retry-After: 30` (BACKLOG #3690 item 5), charged after the gate's admin-write floor, and not charged for a session the factor-binding rule refuses, which logs a WARNING instead (BACKLOG #3690 item 6) |
| `POST /ui/account/password` | *(inherits)* | delegates to the JSON handler, which charges once; the 429 is re-raised intact — deliberately not double-charged |
| **No limiter of any kind** | — | `POST /auth/logout`, `POST /me/mfa/enroll`, `DELETE /me/sessions[/{id}]`, `POST /ai/chat`. BACKLOG #287 paced three routes that were listed here. They are `DELETE /search/presets/{preset_id}`, `PATCH /logging/level` and `POST /alerts/test-email`, now on `require_paced`. **Two earlier routes left this row and the table did not follow them.** `PATCH /users/{user_id}` is the one already narrated: it lost the write pacing when it was promoted to an action-bound step-up gate, and BACKLOG #1148 made `require_step_up_action` charge the floor again. `DELETE /me/mfa` rides that same gate (`require_step_up_action(STEP_UP_ACTION_MFA_DISABLE)`), so #1148 paced it too and it was left listed here regardless. The `reauth_only` action gate (`require_reauth_only_action`) still charges none. `GET /ui/reauth` and `GET /ui/mfa` belong here because the admin-write floor is non-GET only, and so does `GET /ui/oidc/start` while its interstitial is shown. So do `POST /ui/logout` and `POST /ui/csp-report`, which carry no `require_ui` gate (the sign-out's `nothing_to_revoke` audit rows are bounded, not the request, as [Session inventory](#session-inventory--targeted-revocation-wp-10) states), and the passkey-first refusal branch of `POST /ui/reauth` (control 8). The console's WebAuthn **staging** POSTs do **not** — see control 8. The list is at least these |

The console calls the ceremony gate directly. It used to resolve it through a `getattr` shim that
fell back to the **sign-in** budget on an engine without the method. The console pins one engine
seam digest, so no such engine mounts it; the shim was unreachable, and BACKLOG #3293 removed it.

### Business-logic limits (ASVS 2.1.3)

Every enforced limit, with both dimensions stated even where one is hard-coded off, because "per-user
**and** globally" is the requirement's own wording. **Enforcement scope is stated per row, because it
is not uniform.** The five sliding-window limiters (sign-in, credential ceremony, PHI read,
monitoring read, admin write) and the two pending-flow caches are **in-process, per API process** — N engine shards multiply
*those* budgets by N. So are at least the three audit-row budgets of the 6.1.1 set (controls 10 to 12),
which this table does not list. The account lockout and the concurrent-session cap are
**store-backed** (`increment_login_failure` / `enforce_session_cap` against the one unified store), so they are **shared** by every API process and are **not** multiplied by N. For
the lockout, shared is not by itself enough and the second half is what makes the first half true: the
count, the lapsed-window reset and the lock decision are **one atomic call** per attempt, so parallel
attempts — from one process or from N shards — cannot each read the same pre-increment count and lose
an increment between them. The
per-uploader file/byte quota is also **not** multiplied by N: it is scoped to the `uploads_dir` (an
uncached sidecar scan) with its check-then-write held as an atomic reservation on that same unified
store, so shards sharing one dir enforce one budget between them. The request-body cap, the
remote-file retrieve bound and the egress response bound are **stateless** — a per-request, a per-file
and a per-response test that carry no budget at all. An exposed or multi-host deployment must
additionally front the API with a proxy/WAF limiter and TLS.

| Limit | Setting(s) | Default | Window | Per-user | Global | Per-IP | Scope | On breach |
|---|---|---|---|---|---|---|---|---|
| Sign-in attempts | `[auth].login_rate_limit_enabled`, `login_rate_limit_per_ip`, `login_rate_limit_global`, `login_rate_limit_window_seconds` | on / 10 / 60 / 60.0 s | 60 s | no | **yes** (60) | **yes** (10) | **in-process** — 3 JSON + 5 console entry routes (`POST /ui/login` (a paid passkey sign-in POST is counted as [WebAuthn passkeys](#webauthn-passkeys-wp-14b-adr-0068), *The combined passkey sign-in*, states), `POST /ui/login/passkey`, `GET /ui/sso`, `POST /ui/oidc/start`, `GET /ui/oidc/callback` on a sign-in return), plus `GET /ui/oidc/start` when its interstitial is skipped (see the [Route → limiter map](#route--limiter-map)) | logged, **not** audited. **429 + a `Retry-After` of the whole sign-in window on `POST /ui/login` and `POST /ui/login/passkey`** — the only *sign-in-window* routes that send the header (four **ceremony** routes, `POST /ui/reauth`, `POST /ui/reauth/webauthn`, `POST /ui/mfa` and `POST /ui/account/webauthn/verify`, send it too, see the row below); a **303 redirect to `/ui/login?e=rate_limited` (no 429, no `Retry-After`)** on the other console entry routes — `GET /ui/sso`, `POST /ui/oidc/start`, `GET /ui/oidc/callback` on a sign-in return (a refused step-up return answers 429 with the step-up page instead, see the row below), and `GET /ui/oidc/start` when it charges at all — because a browser navigation cannot render a 429 usefully; **429 with no `Retry-After`** on the three JSON routes |
| Credential ceremonies | *(shares* `login_rate_limit_per_ip` *and* `login_rate_limit_window_seconds`*, and the same enable flag)* | on / 10 / — / 60.0 s | 60 s | **yes** (`login_rate_limit_per_ip` per key): the user's id, which every other route here charges, and for an `oidc` session's IdP step-up a key of its own (`oidc-step-up-return:<user id>`), which only `GET /ui/oidc/callback` on a step-up return charges (BACKLOG #3374). So an `oidc` user's two keys admit 2 x `login_rate_limit_per_ip` charges per window (**20** by default), and every other user's one key `login_rate_limit_per_ip` (10). Each IdP step-up still starts at `POST /ui/reauth/oidc` on the user's id key, so no more than `login_rate_limit_per_ip` IdP step-ups start per window | no (`glob=0`) | no | **in-process** — 3 JSON + 7 console ceremony routes (`POST /ui/mfa`, `POST /ui/reauth`, `POST /ui/reauth/webauthn`, `POST /ui/reauth/oidc`, `GET /ui/oidc/callback` on a step-up return, `POST /ui/account/mfa/verify`, `POST /ui/account/webauthn/verify`; the fourth and fifth are registered only with federation on), plus `POST /ui/account/password`, which inherits the JSON handler's single charge | 429; `Retry-After: 30` on `POST /ui/mfa`, `POST /ui/reauth`, `POST /ui/reauth/webauthn` and `POST /ui/account/webauthn/verify`, none on the three JSON routes, `POST /ui/reauth/oidc` (its 429 re-renders the step-up page), `GET /ui/oidc/callback` on a step-up return (likewise), `POST /ui/account/mfa/verify` or `POST /ui/account/password`; logged |
| Account lockout | `[auth].lockout_threshold`, `lockout_minutes`, `lockout_max_minutes` | 5 / 15 min / 24 h | — | **yes** | no | no | **store-backed**, on **two counters** per account (ADR 0197). While the credential in force is engine-generated (an administrator's account creation and both resets set it), a sign-in failure is still counted and audited but arms no sign-in lock (`lockout_arms`, ADR 0197 Amendment A); the second-step lock arms as usual. The **sign-in** counter takes the local password leg, a combined sign-in (password and TOTP code in one request) with both factors wrong, and the step-up re-auth re-proof (AD re-binds included) + the password-change re-proof (local accounts only). The **second-step** counter takes the TOTP/recovery leg of any account with TOTP enrolled, directory ones included, and a combined sign-in with exactly one factor right. Each attempt is counted by one atomic `increment_login_failure` (SQLite under the store lock, PostgreSQL under `SELECT ... FOR UPDATE`, SQL Server under `UPDLOCK`), so concurrent attempts against one account serialize on the row instead of each reading the same pre-increment count | refuse + an audit row, named per leg — on the password leg the uniform `auth.login_failed` (`bad_credentials`) row and then `auth.login_locked`, which only `users:manage` reads (the sign-in lock does **not** refuse a combined sign-in on a local account with TOTP enrolled; the second-step lock does), `auth.mfa_failed` / `auth.webauthn_failed` with `reason=locked` on the factor legs (the second-step lock only; the sign-in lock refuses neither), `auth.directory_login_locked` with `reason=locked` on the Kerberos and OIDC sign-ins (which do not feed it), the re-proofs are not refused by either lock, and the failure that spends a session's cap revokes that session: `auth.reauth` (`session_revoked=true`) / `auth.password_change_failed` (`reason=session_revoked`) |
| PHI reads | `[auth].phi_read_rate_limit_enabled`, `phi_read_rate_limit_per_actor`, `phi_read_rate_limit_global`, `phi_read_rate_limit_window_seconds` | on / 120 / **0 = off** / 60.0 s | 60 s | **yes** (120) | off by default | no | **in-process** — 8 JSON routes via `require_phi_read`, 4 bulk-PHI step-up GETs charged at admission, 11 `/ui` views via `require_ui(phi=True)`, 1 further `/ui` GET that inherits the charge by delegating into the handler body, and the `reveal` act on the monitoring JSON routes that carry one (at least `GET /events`, `GET /connections/{name}/events`, `GET /alerts/active`, `GET /connections` and `GET /connections/{name}/metadata`), charged at admission (BACKLOG #2443) | 429 + a `Retry-After` naming the actor's wait (the whole window while the global count is spent); logged on the JSON API, not by `require_ui` (see *The console's refusal differs from the JSON floor's*) |
| Monitoring reads | `[auth].monitoring_read_rate_limit_enabled`, `monitoring_read_rate_limit_per_actor`, `monitoring_read_rate_limit_global`, `monitoring_read_rate_limit_window_seconds` | on / 600 / **0 = off** / 60.0 s | 60 s | **yes** (600) | off by default | no | **in-process** — the 6 JSON routes gated by `require_monitoring_read`, charged at admission; the console's in-process calls into the same handlers are not charged (*Monitoring-read pacing* below) | 429 + a `Retry-After` naming the actor's wait (the whole window while the global count is spent); WARNING-logged, and an `auth.gate_refused` row with reason `throttled` while `[diagnostics].audit_all_authz` is on (the default) |
| Admin writes | `[auth].admin_write_rate_limit_enabled`, `admin_write_rate_limit_per_actor`, `admin_write_rate_limit_window_seconds`, `admin_write_min_interval_seconds` | on / 12 / 15 s / 0.15 s gap | 15 s | **yes** (12, and a 0.15 s minimum gap) | no (`glob=0`) | no | **in-process** — **non-GET only**, via `require_step_up`, `require_step_up_action` **and** `require_paced`, plus the one read `GET /me/step-up` (`step_up_status`); `/ui` re-applies it in `require_ui` | JSON API: 429 + a `Retry-After` naming the actor's wait, logged. `/ui`: the same 429 + `Retry-After`, no WARNING line (see *The console's refusal differs from the JSON floor's*) |
| Concurrent sessions | `[auth].max_sessions_per_user` | 5 (`0` = unlimited) | — | **yes** | no | no | **store-backed** — every login and every completed second factor | the user's oldest live session is revoked; sessions past the idle or absolute limit do not count and are revoked; see the *Concurrent session count* signal row for sign-ins that still owe a second factor |
| Request body | `[store].max_upload_bytes` (the upload routes only; control 5 names them) | 1 MiB elsewhere | per request | no | no | no | **stateless** — every route, in ASGI middleware | **413** over the cap, **400** or **411** on framing; control 5 above gives the rule |
| Uploaded files retained, per uploader | `[store].max_upload_files_per_user`, `max_upload_total_bytes_per_user`, `uploads_retention_days` | 100 files / 250 MiB / 30 days | cumulative (no window; the retention age is what releases budget) | **yes** — a **cumulative** count *and* byte total, so the single-file cap above is not the only upload bound | no | no | **store-backed** — scoped to the `uploads_dir` via an uncached sidecar scan, with the check-then-write held as an atomic `reserve_upload_quota` on the unified store, so shards sharing a dir share one budget (separate dirs get separate budgets by construction) | **409** before any write, audited `upload.reject_quota`; over-age blob+meta pairs are pruned and audited `upload.prune`. Defaults-**on** with a `ge=1` floor once `uploads_dir` is set — the control cannot ship disabled |
| Remote-file retrieve | `max_file_bytes` (the `File(...)` and `Sftp`/`Ftp` inbound connections) | 16 MiB | per file | no | no | no | **stateless** — a per-file test carrying no budget, applied in the connector | the file is quarantined to `error_subdir` and WARNING-logged. A move that completes is also offered to the connection-event log as `file_oversize` (BACKLOG #1621), which keeps it only where connection events are captured (`docs/PHI.md` row 7); a failed move is logged only. It never becomes a received message, so there is no store disposition. **Charged twice on a remote source, and the second charge is the one that binds** (BACKLOG #1191): once against the size the partner server reported in its own directory listing, then again against the **bytes actually read**, streaming in 1 MiB chunks so a share that lists a small file and delivers an arbitrarily large body is cut off mid-transfer. That second charge is the only bound that can see this surface at all — the connector consumes the body *before* an ingress row exists |
| Egress response body | *(module constants in `transports/bounded_read.py`: `DEFAULT_MAX_RESPONSE_BYTES`, `MAX_TOKEN_RESPONSE_BYTES` — no knobs)* | 16 MiB; 256 KiB on a token endpoint | per response | no | no | no | **stateless** — a per-response test carrying no budget, applied at every outbound HTTP read: REST, SOAP, FHIR write, the `fhir_lookup` live read, DICOMweb STOW-RS, the OAuth2 and SMART token endpoints, the AI broker and the alert webhook, plus each of their reachability probes | the read stops at the bound plus one byte and raises `ResponseTooLargeError`, a `DeliveryError`. Where that surfaces inside a delivery, as it does when a delivery mints its token, the message retries and then dead-letters like any other reply the engine could not read. At least a probe and the AI broker report it to their own caller instead, and nothing retries those. The alert webhook counts an over-cap body after a 2xx as delivered and logs a WARNING that carries no reply byte, because nothing reads that body (owner ruling 2026-10-12, vault BACKLOG #3040 item 1). **A REST, SOAP, FHIR or DICOMweb delivery that already holds a 2xx does not retry either** (vault BACKLOG #2180, owner ruling 2026-10-05): a retry would send again a request the partner answered 2xx, so an over-cap body there is either dropped or refused for good with the code `reply-too-large`. The table under REST in [`CONNECTIONS.md`](CONNECTIONS.md) says which destination and mode does which. The ruling names the principle, which is to judge the body by who reads it, and not the FHIR cases that refuse; refusing those is a reading of it made when this was built, which the owner may reverse, and the note under that table says which rows it covers. A 2xx body cut short of its declared length, or misframed, follows the same rule with the code `reply-truncated` or `reply-misframed` (BACKLOG #2989; ADR 0095 Amendment B.1 records who decided it). A reply body in a content coding other than `identity`, which the engine does not decode, is never read as text on at least these paths (BACKLOG #5910): a REST, SOAP, FHIR or DICOMweb delivery, where a coded 2xx body counts as misframed and is dropped or refused as the CONNECTIONS.md table says; the SMART and OAuth2 token reads, which on a coded 2xx token reply, as `smart.request_token` scopes it, raise a permanent `NegativeAckError` with the code `token-reply-coded` marked as a configuration fault, so a delivery that mints its bearer first does not retry ([ADR 0095](adr/0095-connection-lifecycle-scheduler-and-credential-fault-stop.md) Amendment B.2 says what the lane then does), and a probe that mints its bearer first fails; a `fhir_lookup` read or probe that mints its bearer gets the refusal as a `FhirLookupError`; the OIDC token and JWKS reads, with their own refusal; the AI broker's read; and the `fhir_lookup` read. ADR 0095 Amendment B.1 covers neither the drop nor the refusal of a coded delivery body. Both were decided by the batch 227 Manager as a reviewed class B decision ([`AUTONOMY-PLAN.md`](AUTONOMY-PLAN.md) section 3), vault decision log record d20261113T161330930-f37653; the owner has ruled on neither and may overturn either. The replies the coding check skips on the delivery, token, OIDC, AI broker and `fhir_lookup` reads, at least a `204` and a `Content-Length: 0` reply, are listed on `reply_framing_fault` in `transports/bounded_read.py`. At least the REST, SOAP, FHIR, DICOMweb and `fhir_lookup` probes drain their own reply (`drain_bounded`), and the alert webhook drains its reply (`drain_2xx_reply`, which wraps it), without the coding check, so a passing probe does not show that the partner's delivery replies are uncoded. A `fhir_lookup` refusal is a `FhirLookupError` the Handler sees directly, and the SOAP and FHIR delivery error-body reads WARNING-log a coded non-2xx body and classify on the status alone. 16 MiB is not a new number — it is `parsing/peek.DEFAULT_MAX_MESSAGE_BYTES`, the engine's existing one-message ceiling, so no honest clinical reply is refused. **Egress only:** this bounds a reply to a request the engine made, never a received message, so it cannot drop one (BACKLOG #1191) |
| OIDC pending flows | `[auth].oidc_flow_cache_max` (global), `DEFAULT_PER_IP_CAP` (per-IP, no knob), `oidc_flow_ttl_seconds` | 512 / 16 / 300 s | 300 s TTL | no | **yes** (512) | **yes** (16) | **in-process** — `POST /ui/oidc/start`, and `GET /ui/oidc/start` when its interstitial is skipped, and the step-up start `POST /ui/reauth/oidc` (`begin_oidc_step_up`) — reject-when-full, never evict | 303 → `/ui/login?e=rate_limited` on the sign-in start; 429 re-rendering the step-up page, no `Retry-After`, on `POST /ui/reauth/oidc`; WARNING-logged, **never** audited |
| WebAuthn pending ceremonies | `GLOBAL_PENDING_CAP`, `PER_USER_PENDING_CAP`, `CHALLENGE_TTL_SECONDS` (module constants, no knobs) | 4096 / 16 / 120 s | 120 s TTL | **yes** (16) | **yes** (4096) | no | **in-process** — every passkey registration + assertion ceremony | per-user: evicts that user's **own** oldest pending ceremony (silent); global: `ChallengeCacheFullError` naming the cause + the `admin_reset_mfa` recovery path |
| **Ingest plane** | `max_messages_per_second`, `message_burst` (MLLP, raw-TCP, X12 and HTTP inbounds) | **off** (unset = no rate bound) | per message | no | no | no | **in-process** — one bucket per MLLP / raw-TCP / X12 **connection** and one per HTTP **listener**, so it neither coordinates across engine shards nor aggregates per peer | **Ships OFF, and the off default is ruled rather than accidental** — a rate on a clinical interface is only safe at a number taken from a real feed profile. **So a default install has NO message-RATE bound on the ingest plane**, and that is a deliberate posture, not a gap in the control. Both keys are parameters of the `MLLP()`, `Tcp()`, `X12()` and `Http()` factories, so **the code-first surface expresses them on all four**. `connections.toml` desugars through those same factories, so **the TOML surface expresses them on three of the four**: `X12` is absent from that loader's `_TRANSPORTS` map entirely, so **no** X12 setting is expressible in `connections.toml` and the pacing keys are not a special case of that. Closing it means adding the transport, which is a separate decision from this control; the gap is pinned with its own positive control at `tests/test_ingress_message_pacing.py::test_x12_has_no_toml_surface_at_all_which_is_a_separate_gap` (BACKLOG #1249 for MLLP, BACKLOG #1114 for the other three — until #1249 landed the pacer was built and no documented configuration could turn it on, and until #1114 landed the other three intakes had no rate control in **any** configuration, which is a different and worse thing than being off). *What it does when set:* the listener **pauses reading before its next read** so TCP back-pressures the sender; no message is dropped, refused, NAK'd, 429'd or reordered — the count-and-log invariant forbids accept-and-drop, so a discarding limiter was never available. **The HTTP bucket is listener-wide, not per-connection**, because that connector answers one request per connection; a `GET`/`HEAD` probe waits behind an outstanding debt but charges nothing. **Two SIBLING intake bounds on different units, added by BACKLOG #1114 — read them as separate controls, not as this row's keys reaching further.** (1) `max_associations_per_second` / `association_burst` bound the **DICOM C-STORE SCP**, and the unit is an **association**, not a message: `pynetdicom` owns the read loop, so by the time a C-STORE reaches the engine the object has already been read and decoded, and a pace after decode would delay a message the count-and-log invariant has already obliged us to account for. The pacer waits before reading the association request and never refuses one itself. A waiting connection does hold one of the SCP's slots for connections with no association yet, and a connection over those caps is closed ([DICOM.md](DICOM.md) section 3). The engine-wide intake pause is a separate control that does refuse a new association as busy while it holds (BACKLOG #290; the `[inbound].max_staged_depth` row of [CONFIGURATION.md](CONFIGURATION.md) says how). An established association is still **unbounded in the objects it may push** (`max_object_bytes` and `timeout_seconds` bound those instead). It **ships OFF**, for the reason in bold above, so it does not soften the sentence about a default install. (2) `poll_max_files` (the `File`, `Sftp` and `Ftp` sources) and `poll_max_rows` (the `DatabasePoll` source) cap how many items one **poll tick** takes, not how many it lists, and both **ship ON at 500**. That is the opposite default, deliberately, because a poll source has no sender to back-pressure. The excess is **deferred, not refused**: it stays in the drop directory or the table for a later tick. That holds on the Database source only under conditions, and a file source can still spend the cap on a file it leaves in place; [CONNECTIONS.md §*Per-tick poll ceilings*](CONNECTIONS.md#per-tick-poll-ceilings) states both, with what spends the cap on each source, why 500 and when to raise it. A negative or non-numeric value is **refused when the connection is built**, before it starts. **Still not covered even when set:** any **per-message** bound on the DICOM SCP, and any **per-peer MESSAGE-RATE** bound (MLLP, TCP and X12 peers are unauthenticated, so the only key would be source IP, which NAT collapses). **A per-peer CONNECTION bound does now ship on the MLLP, raw-TCP and X12 listeners** — `max_connections_per_host` (32). BACKLOG #1725 added it to MLLP, and vault BACKLOG #2606 to the other two. It is a different unit: it caps concurrent sockets from one address, refusing pre-ingress, and never bounds how fast an admitted peer may send. It keys on source IP, so the NAT objection still applies to it and is recorded at its constant; behind a source-NAT proxy set it to `None`/`0`. The HTTP listener takes the same key but **ships it off**. Behind a reverse proxy every partner arrives from one address, so a cap there would be the listener's whole capacity. It does ship `max_handshakes_per_host` (32) on. That is not a per-host connection cap: it counts only the sockets one address holds while their TLS handshake runs, and only with `tls = true` (vault BACKLOG #4888; [DEPLOYMENT.md](DEPLOYMENT.md#per-address-listener-caps-behind-the-vip)). The DICOM intake has no such key. It caps only connections with no association yet, per host and per listener, by constant, and it gives each one a deadline ([DICOM.md](DICOM.md) section 3). **Resource bounds that DO ship on** — at least `max_connections` (256), the MLLP, raw-TCP and X12 listeners' `max_connections_per_host` (32) and `max_frame_seconds` (60.0 s), the HTTP listener's `max_handshakes_per_host` (32, with `tls = true` only), `receive_timeout` (60.0 s), `max_frame_bytes` (16 MiB), per-connection `max_message_bytes`, `poll_max_files` and `poll_max_rows` (500, on the poll sources), `source_ip_allowlist`. On the MLLP, raw-TCP and X12 listeners `receive_timeout` resets on every byte received, so it bounds only silence; `max_frame_seconds` bounds the frame. Bytes outside a frame count toward that deadline too (vault BACKLOG #2847 brought MLLP into line). [CONNECTIONS.md](CONNECTIONS.md#resource-management--limits-asvs-1312--1313--1326) states when its clock starts and stops. |

**What these limits defend, and what they do not.** The full inventory of resource-demanding
functionality — including the surfaces that remain **unbounded** at this release — is
security/THREAT-MODEL.md §Resource-demanding functionality (ASVS 15.1.3).
Read the two together: the table above is the operator-surface half, and that section is the whole
picture including the ingest plane. That document is maintainer-internal;
[SECURITY-DOCS-POLICY.md](SECURITY-DOCS-POLICY.md) explains what is withheld and what you can request.

**The rate limiters' floors refuse a negative value, not a weak one.**
Every count among the fifteen `*_rate_limit_*` fields must be `0` or more: the sign-in and PHI-read
counts (BACKLOG #5318), `admin_write_rate_limit_per_actor` (BACKLOG #3293) and the two
monitoring-read counts (vault BACKLOG #1191). The sign-in and PHI-read windows must be `0` or more,
and `admin_write_rate_limit_window_seconds` and `monitoring_read_rate_limit_window_seconds` above
`0`; the windows' other validators refuse NaN, infinity and a very long window, not a small one. And
neither `lockout_threshold` nor `lockout_minutes` carries one. So a `per_key` or `glob` of `0` disables that
dimension, and a sign-in or PHI-read `*_window_seconds` of `0` ages every recorded hit out
immediately — disabling enforcement while the limiter still reports as "enabled". Treat these as
security-relevant values, not tuning knobs. **These limits are no longer silent about it**
([BACKLOG #1131](BACKLOG.md), ASVS 6.1.1). While sign-in is on, `security_loosenings()` names any
value **looser than its shipped default** for the sign-in limiter, the lockout
(`lockout_minutes`, `lockout_threshold`, `lockout_max_minutes`), the PHI-read limiter, the
monitoring-read limiter, the admin-write limiter and its minimum gap, `max_sessions_per_user`, and, with OIDC on,
`oidc_flow_cache_max`. That covers an off switch, a zeroed count and a window of `0`, and
also a weak but non-zero value: a `1e-6` s window or a count of `1e9` is named. A value at or stricter
than the default is not. The two counts with no looser value are `phi_read_rate_limit_global` and
`monitoring_read_rate_limit_global`, which ship off. Each named value reaches the `serve` loosening warning, `messagefoundry security show` and
`GET /security/posture`; see [SECURITY-LOOSENING.md](SECURITY-LOOSENING.md) for the table of values.
The BACKLOG #2301 time floors are named the same way: `admin_write_min_interval_seconds`,
`mfa_verify_min_elapsed_seconds` and, with OIDC on, `oidc_callback_min_elapsed_seconds`, each when
below its default, and as off at `0`. The `[approvals].min_dwell_seconds` floor and
`[approvals].expiry_hours` can be named too (BACKLOG #2489);
[SECURITY-LOOSENING.md](SECURITY-LOOSENING.md) says when.

**Throttle observability.** A rate-limited auth attempt is written to the rotating general log at
WARNING with a route label and the client address, deliberately **not** to the hash-chained
`audit_log`, so a sustained flood cannot amplify into unbounded DB growth (ASVS 16.3.3); the durable
trail is the per-account `auth.login_failed` / `auth.login_locked` / `auth.directory_login_locked` rows, plus `auth.mfa_failed` and
`auth.webauthn_failed` for refusals on the factor legs (a lockout hit while proving a second factor
is audited under those names, not `auth.login_locked`), `auth.reauth` and `auth.password_change_failed`
for the post-session re-proofs, and the two 6.3.5 events, `auth.account_locked` and
`auth.login_after_failures`. Not every factor-leg refusal writes a row: `verify_mfa`'s docstring
names at least the code it refuses before any `auth.mfa_failed` row, for example one on an account
it finds with TOTP off at its first read. PHI-read and admin-write
throttles on the JSON API log at WARNING with actor + path; the console's `require_ui` refusals do
not (see *The console's refusal differs from the JSON floor's* under
[Anti-automation](#admin-password-reset-wp-l3-12-asvs-646)).

**Per-IP limiter caveat (SEC-024).** The per-client-IP sign-in window is in-process and keyed on the
caller's source address, so an attacker who can rotate source addresses creates a fresh empty per-IP
bucket each time and is bounded only by the **global** ceiling. The source IP is already proxy-aware —
uvicorn runs with `forwarded_allow_ips` built from `settings.api.trusted_proxies` (defaults to `[]`
= trust nothing; the [`trusted_proxies` row](CONFIGURATION.md) says what is added), and an off-loopback proxied bind is gated to require a declared trusted proxy — but an
in-process per-IP limiter inherently cannot stop pure IP rotation by a **directly-reachable** attacker.
The sign-in window and the repeated-credential audit budget fold a client address as the
new-address signals do (BACKLOG #3764 item 3): an IPv4-mapped address such as `::ffff:203.0.113.5`
draws the bucket of `203.0.113.5`, and every loopback address, `127.0.0.1` and `::1` among them,
draws one shared bucket, so local callers share one budget. Any other two addresses draw two
buckets. At least these still split one host: an IPv6 host that moves between addresses in its
prefix, a zone id on an address that is neither loopback nor IPv4-mapped (`fe80::1%eth0` apart
from `fe80::1`), and the IPv4-compatible form `::203.0.113.5`. At least the sign-in failure-burst
signal and the HTTP listener's intake limiter key the raw address text, with no fold.
The anti-guessing controls that survive rotation are the **global sign-in ceiling** plus the
**per-account argon2 lockout (5 / 15 min)**, applied to **both** the password and the MFA
second-factor paths, so guessing of a specific *local* account stays well-bounded **at the login
route**. One case arms no sign-in lock: while the credential in force is engine-generated, its 192
bits bound the guessing instead (ADR 0197 Amendment A). The credential re-proof surface is bounded by a per-session cap instead (BACKLOG #1138), and
the global ceiling does **not** reach it: `POST /me/reauth` and `POST /me/password` feed the lockout
without being refused by it, draw the per-actor ceremony budget, which has no global dimension, and
revoke a session at `lockout_threshold` failures. At the defaults a stolen session gets 5 password
guesses in total. That count is per engine process: a restart resets it, and each engine shard serving its own
API port keeps a separate one. The default
`127.0.0.1` bind makes IP rotation moot; for an off-loopback bind without a fronting WAF, deploy a
global limiter / WAF in front (a modest unconditional global login/second-factor ceiling independent of
IP is a backlog follow-up).

#### Monitoring-read pacing

Vault BACKLOG #1191 (ASVS 15.2.2). `require_monitoring_read` gates six `monitoring:read` GETs:
`GET /graph/edges`, `/status`, `/stats`, `/metrics`, `/metrics/history` and `/connections`. Five of
them cost work per call: `/graph/edges` rebuilds the wiring graph, and `/status`, `/stats`,
`/metrics` and `/connections` read aggregates whose cost grows with the store. `/metrics/history`
copies the in-memory metrics ring and reads no store; it was put in the set because the console's
Flow and trends page reads it beside `/graph/edges`, but the console is not charged (below), so
its pace bounds only JSON clients. The gate charges a per-actor sliding window at
admission, before the route's own work. On `GET /connections` with a valid `reveal` value, a
429 is held until the route has run its channel-scope check and the reveal's own refusals: its
`messages:view_summary` check, the PHI-read serve-hop refusal and the new-address refusal (vault
BACKLOG #2620). So with the budget spent those refusals still answer with their own status and
record what the pre-pacing route recorded: an `auth.channel_denied` or `auth.permission_denied`
row, or the new-address refusal's deduped `auth.new_address_reverify_required` row; the serve-hop
refusal writes none of its own. Unlike
that route, they then write no `monitoring:read` grant row. A held 429 the route never raises,
at least because one of those checks refused first, writes no log line. The scope and permission
refusals write no throttled row either. When the serve-hop or new-address refusal answers with an
HTTP refusal, it writes the held 429's `auth.gate_refused` row (reason `throttled`) before that
refusal is answered, so such a request leaves a decision row even when the refusal writes none of
its own. Any other exception those checks raise, such as a store fault, writes no throttled row.
That row, where written, also records what the caller was answered, as `answered_status` and `answered_reason`: for those two refusals, 403 with
`serve_hop`, or 403 with `step_up`, which on this route is the new-address refusal and not a stale
step-up window. `record_deferred_monitoring_refusal` in `messagefoundry/api/security.py` says how
the fields are filled. Like every gate decision row, it is not
written for a GET while `[security].audit_all_authorization_decisions` is off. A
reveal value that will fail validation is charged and refused at the gate like any other read.
The limiter records no refused attempt, so once the budget is spent a reveal those checks refuse
spends nothing more: that path is not paced. The six routes share ONE budget per account: a read of any of them spends
it. The budget is in-process, per API process, so N engine shards multiply it by N
(*Business-logic limits* above).

**Key.** `identity.user_id` of the bearer session the request presents. A Prometheus-style scraper
on `/metrics` authenticates the same way, so it draws the bucket of the account its token belongs
to, shared with that account's reads of the other five paced routes. A verified mTLS client
certificate does not reach these routes: the certificate plane is `require_service_cert` alone, and
these six use the bearer ladder. With `allow_no_auth` there is no actor, so nothing is charged.

**Who is charged, and how the default was set.** The web console is not charged (below). The
charged clients in this repository are at least:

- the standalone test harness's monitor (`harness/monitor.py`), which reads `GET /stats` and
  `GET /connections` every 1.5 s (`_POLL_INTERVAL_MS`), at most 80 charged reads per minute per open
  monitor window. Its third read, `GET /dead-letters`, is not charged here: it rides
  `require_phi_read`, so it spends the PHI-read budget (`phi_read_rate_limit_*`, 120 per 60 s by
  default) at 40 a minute per window, and that budget binds first;
- a scraper on `/metrics`, 4 per minute at a 15 s scrape;
- the load harness's poller, 3 charged reads per sample as one account, 720 per minute at the
  0.25 s interval two of its profiles use. The engines it spawns therefore run with the pace off
  (`harness/load/failover.py`, `EngineNode`); an engine it attaches to by URL keeps the pace.

The 600 per 60 s default was sized from the console's own polling, measured at this release from
`messagefoundry_webconsole/static/app.js` and the pages that set its timers, as the bound a future
charge on the console path would need. The console is not charged today, so this sizing is of an
uncharged path. One console tab shows one page: the nav poll of `/ui/nav-status` every 15 s, on
every page, calls the `GET /status` handler; the Connections page's poll of `/ui/connections` every
5 s calls the `GET /connections` handler (paused while `/ws/stats` is open; the measurement counts
it running); and the Flow and trends page's `/ui/monitoring/live` every 5 s calls the
`GET /graph/edges` and `GET /metrics/history` handlers. The worst page is Flow and trends: 24 + 4 =
28 handler calls per minute per tab. Five tabs plus a 15 s `/metrics` scrape is 144 per minute;
four times that is 576, and 600 is a round figure chosen above it. The tab count of five and the
margin of four are judgments, not measurements. The count leaves out the Connections page's
`/ws/stats` socket, which this pace never charges and whose per-frame work is described below. Against
the charged clients above, 600 per minute admits seven harness monitor windows (560) on one account.
On the PHI-read default, three windows spend that whole budget with their dead-letter reads; past
that some dead-letter reads are refused, while each window's `/stats` and `/connections` reads keep
spending this budget. The
global count ships off, as `phi_read_rate_limit_global` does.

**What it does not charge.** The console calls these handlers in process, through `require_ui`,
so the route's own dependency does not run and a console tab spends none of this budget; a console
tab makes no HTTP request to the six routes. So a signed-in console session that loops
`/ui/monitoring/live` or `/ui/connections` drives the same work with no 429.

Other `monitoring:read` reads that cost work are not charged either. At least `GET /events`,
`GET /connections/{name}/events` and `GET /config/provenance` stay on plain `require`, and the
`/ws/stats` socket, a frame a second, runs `store.stats()` (the outbox counts by status, not the
whole `/stats` aggregate) on every frame and, where
the web console is served, the connections-dashboard read (`_dashboard_rows`, the work behind
`GET /connections`) too, with no charge here. The socket cap of 64 is per API process, not per
account, so one account may hold all 64: about 3,840 of each such read a minute, with no 429.

A value looser than the default is named by `security_loosenings()`;
[SECURITY-LOOSENING.md](SECURITY-LOOSENING.md) has its row.

## Audit

Every authentication and authorization event is written to the durable `audit_log` with the acting
user: `auth.login_success` / `auth.login_failed` / `auth.login_locked` / `auth.directory_login_locked` / `auth.logout` (an unauthenticated sign-out that ends nothing, past its bound, is counted in a row rather than written as its own; see [Session inventory](#session-inventory--targeted-revocation-wp-10)) /
`auth.login_new_ip` / `auth.login_address_unevaluated` (the first-seen sign-in address, BACKLOG #288;
on a directory sign-in the row's `mech` names the leg, `kerberos` or `oidc`) /
`auth.permission_denied` / `auth.channel_denied` / `auth.gate_refused` / `auth.self_target_refused` / `auth.session_revoke_missed` / `auth.step_up_status_read`, the 6.3.5 events `auth.account_locked` /
`auth.login_after_failures`, the re-proof rows `auth.reauth` / `auth.password_change_failed`, plus `user.created` / `auth.ad_user_created` (a directory sign-in that creates the account's row, committed with it; BACKLOG #6589) / `user.roles_changed` /
`user.channel_scope_changed` / `user.channel_scope_change_refused` / `user.deleted`, `ad_group_map.updated` / `ad_group_scope_map.updated`,
and `auth.ad_scope_resynced`. Most reads narrowed to the caller's channel scope write no row
that records the narrowing. The alert-rules read is an exception. When it withholds a rule, it
writes `alert_rules_withheld`. So do the console pages that read the rules through its handler
(BACKLOG #3403). PHI access (viewing a raw message or displaying patient summaries) is recorded
with the viewer. Read the trail via `GET /audit` (`audit:read`). **Credentials, tokens, and PHI bodies
are never logged** (only ids/counts land in `detail`).

**Some local account writes commit their row in the write's own transaction (BACKLOG #2221).**
`user.created` (with the account and its roles), `user.roles_changed`, `user.deleted` and
`user.updated` (with a profile edit, or with a disable) commit with the write they record, so a
store refusal of the row fails the request and leaves that write undone. A save that re-enables an
account commits its `user.updated` row with the profile edit and the re-enable after it, in a
transaction of its own, so the row can stand for a re-enable that then failed. A save that disables an account edits its profile first, in a
transaction of its own with no row, so a failure before the disable commits, a refused
`user.updated` row or a crash among them, can leave the profile edit in place with no row. The row
does not prove the sessions ended: the revoke runs after it, and one given up on fails the request
with the row in place. A disable refused because a racing removal left this the last enabled
Administrator writes its row, with `disable_refused`, after the profile edit has committed. Not every local account write
works this way: at least an administrator's password reset and MFA reset write `auth.password_reset`
and `auth.mfa_reset` after the change has committed, so a refused row there leaves the change with
no row.

**A directory account's enrolment code writes five actions** (ADR 0207): `auth.enrolment_code_issued`
under the issuing Administrator (`cli:<osuser>` from the host command),
`auth.enrolment_code_revoked` under the Administrator who revoked the code, who need not be
its issuer, `auth.enrolment_code_used` and `auth.enrolment_code_refused` under the account whose
session acted, and `auth.enrolment_code_spent_notice`. **That last one is the one audit row whose
actor did not act**: it is written under the ISSUING Administrator's name, as the notice's
recipient, so the issuer's own `GET /me/security-events` returns it. Its detail says so
(`actor_role: recipient`) and names the account that spent the code and the client address the
spend came from. An investigator filtering the log by actor must not read it as the issuer's act.
None of the five carries the code or its digest.

**Lock rows are read only with `users:manage` (owner ruling 2026-09-28, BACKLOG #1131).** The engine
still writes every lock row (ADR 0197 AC-10), and an Administrator reads them all. A reader without
`users:manage`, the built-in Auditor included, does not see these rows in at least `GET /audit`,
`GET /audit/export`, the console's `/ui/audit` and its `/ui/audit/export`:

| Hidden row | Why a reader could use it |
|---|---|
| `auth.account_locked` | a lock landed, which in a combined campaign under a live sign-in lock only a right candidate causes |
| `auth.lock_notice` | the lock mail's throttle row, whose detail names the counter |
| `auth.lock_notice_undelivered` | a lock mail the relay's queue dropped or the send lost, written only when a lock landed (BACKLOG #2383) |
| `auth.login_locked` | a sign-in refused by a live lock, where a wrong candidate is refused as a plain wrong password |
| `auth.directory_login_locked` | a Kerberos or OIDC sign-in refused by a live lock, with any `callback_floor_exempt_amr` marker it carries (BACKLOG #3726) |
| `auth.admin_unlocked` (the whole row) | its detail records both lock expiries and both cycle counts |
| `auth.mfa_failed` and `auth.webauthn_failed` with detail `{"reason": "locked"}`, and `auth.login_failed` with detail `{"provider": "ad", "reason": "locked"}` | the lock refusals of the factor legs, which say a lock is live only in their detail; the directory text is no longer written (BACKLOG #3726) and stays hidden |
| `auth.login_failed` with `provider: local` and reason `session_mint_contended`, each exact detail `audit_visibility.LOCAL_MINT_CONTENDED_DETAILS` names | a local sign-in whose session insert met contention on every attempt; only a right password reaches that insert, so the row says the password was right (BACKLOG #5653). The directory leg's contended rows are not hidden |

In their place, every refused sign-in on an existing, enabled local account that reaches the engine
writes one `auth.login_failed` row with reason `bad_credentials` (plus `combined: true` for a
combined sign-in), whether a wrong credential or a live lock refused it. A sign-in refused at the
sign-in length bounds never reaches the engine and writes no row: the JSON route's 422, and the
console refusal [Off-loopback browser console](#off-loopback-browser-console-l5b-adr-0068-8)
describes, which measures the authenticator code with surrounding space stripped, so a padded code
within the bound does reach the engine (BACKLOG #5397). At least three refusals keep their own rows: an unknown or
disabled name (`reason: unknown_or_disabled`, also written for an account deleted before the
sign-in's session was written, BACKLOG #2733; a directory sign-in whose row is gone at its session
insert writes `reason: account_deleted`, BACKLOG #5624), a right password on an expired temporary
credential (`auth.temp_password_expired`), and a right password whose session insert met contention
on every attempt (`reason: session_mint_contended`, BACKLOG #5653), which the table above hides
from a reader without `users:manage`. Such a sign-in first writes the same `bad_credentials` row a
wrong password writes, byte for byte, as a refusal by a lock does, so that reader sees one row
whichever it was; an administrator reads both rows. The sign-in burst signal counts such a
sign-in once. The `auth.temp_password_expired` action also records a session ended because its
temporary credential lapsed, with at least these `at` values: `"session"` with no sign-in attempt
behind it, `"logout"` at a sign-out, and `"superseded"` at another sign-in on the same browser,
which may be another account's (BACKLOG #2298, #3749; see [Admin password reset](#admin-password-reset-wp-l3-12-asvs-646)). The permission decides, not the role name; no custom role can grant
`users:manage` (ADR 0045 D1). The store applies the filter in the query before `limit`, so a page
never comes back short. The account holder's own `/me/security-events` feed is not filtered this
way, and it can show another account's rows. Whose rows it shows is the `GET /me/security-events`
bullet under *Single-route data rules*, in [The `/ui` console plane](#the-ui-console-plane-serve_uitrue),
with the store-side name-compare residuals that `_security_events_where` in
`messagefoundry/store/store.py` lists.
**The cost, accepted in the ruling: the Auditor can no longer review lockouts.** The list and its
reasons are in `messagefoundry/auth/audit_visibility.py`.

**Such a reader is told rows were withheld, and never which (BACKLOG #2446).** `GET /audit` returns
`withheld: true`, the console's `/ui/audit` says lock entries are left out of its list, count and
export, and `GET /audit/export` sends `X-Audit-Withheld: true` and records `withheld` in its
`audit.export` row. Each is decided by the reader's permission alone. It shows whether or not a
hidden row falls in the range read, so it cannot tell the reader that a lock happened.

**Seven security signals also raise an operator alert (vault BACKLOG #2613).** A small rule
layer (`messagefoundry/pipeline/security_signals.py`) watches the audit stream, and the listeners'
peer refusals, and raises one alert type per detector through the `[alerts]` notifier, or the log
when no transport is set. It is on by default. What each one counts is stated once, in the
`[alerts]` table of `docs/CONFIGURATION.md`.

| Alert | Setting | Subject |
|---|---|---|
| `signin_failure_burst` | `security_signin_failures` | `signin:<address>` |
| `access_denied_burst` | `security_denials` | `account:<username>` |
| `body_view_burst` | `security_body_views` | `account:<username>` |
| `bulk_export` | `security_export_messages` | `account:<username>` |
| `peer_refused_burst` | `security_peer_refusals` | `inbound:<name>` |
| `log_level_debug` | none | `logging:debug` |
| `posture_loosened` | none | `posture:start`, plus `@node:<id>` or `@shard:<id>` where several engine processes share the store |

The layer is an observer on the off-box audit tee, which at least `record_audit` and every
in-transaction audit append call after their commit. So it adds no commit and no store read to the
request path. A row the tee misses, such as one whose commit a cancellation follows, is missed here
too. It holds its counts in memory, so a restart starts them again, and an engine shard counts only
its own rows. Past five subjects alerting from one detector inside one window, it raises under one
shared `<prefix>:*` subject, so a spread of addresses cannot open an alert, and send a page, per
address. Each detector counts at most 4096 subjects one by one (`MAX_SUBJECTS`). A subject pushed
out of that full table carries its count inside the window into one shared sum, which raises under
the same `<prefix>:*` subject at the detector's threshold, so a burst spread over more addresses
than the table holds inside one window is still counted (BACKLOG #5508). That alert's count is the
carried sum alone, so the burst was at least that large: the refusals of addresses still in the
table are not in it. At least these spreads still raise nothing: every address below the threshold
inside the window while the table holds them all; addresses that age out of the window before they
are pushed out; and a carried sum that stays below the threshold. The notifier still keeps a little
state per subject that did alert, as it does for every alert key. An alert carries a count and a fixed sentence. It never carries a message body, a message
id, an audit row's detail or a typed username, which can be a password typed into the wrong box. The
sign-in detector counts `auth.login_failed`, which is written once per refused local sign-in in every
lock state, and leaves out the withheld directory lock refusal, so its count does not reveal a lock.
**An account lock raises no alert**, by the 2026-09-28 ruling above: the alert list is readable
under `monitoring:diagnose`, and a lock alert there would show lock state to a reader the ruling
withholds it from.

A listener's refusal of a peer at its source allowlist or a connection cap writes no audit row, and at most a
`connection_event` row, only while capture is on. So at least the MLLP, raw-TCP, X12 and HTTP
listeners and the DICOM server tell the layer directly, with the inbound's name and never the
peer's address. Once a listener's burst raises, its refusals are not counted again for the window,
or for five minutes when the window is longer. A refusal at a connection cap counts too, so a
listener held full by ordinary load raises it as well.

**Switching the layer off is a loosening.** `[alerts].security_signals = false`, or with the layer on
a detector count of `0` or above its default, or a window shorter than its default while any
count is above `0`, is named in `GET /security/posture` and in the start's `config_loaded` row.
With the layer off, every detector stops but the posture one, so that start still raises
`posture_loosened`. A later start that records no loosening raises the
`posture_restored` inverse, which resolves the open `posture_loosened` alert for the same engine
process and pages nobody. A row marked `superseded` or `baseline_unchecked` raises no inverse,
even with an empty list: the list is read off the graph the start's snapshot took, and a reload
may have replaced that graph. A start whose baseline read failed, or that took no digest, carries
the same mark and raises none either. The alert stays open until a later start's unmarked row
lists none and the live posture reads clean, as the next paragraph says.
An unpinned cluster node's identity changes on every start, so that node raises the inverse for
its own alert once its graph has stopped during shutdown, with no live read. That alert can stay
open after shutdown, at least after a hard kill, a stop that fails before its graph has stopped, or
a resolve that did not land. An alert also stays open when no later start comes back
under its identity, at least after an engine shard is removed from the config or a pinned
`[cluster].node_id` changes. In each of these cases, resolve it by hand with
`POST /alerts/{alert_id}/resolve` or in the web console's alert list, which goes through the same
scope check, so both need an account that is not channel-scoped and holds `monitoring:diagnose`. `posture_loosened` does not fire, and nothing resolves, on a start whose `config_loaded` row
records its loosenings as unknown, such as one whose config snapshot could not be taken.

**A resolved `posture_loosened` does not prove the engine runs clean.** A clean, unmarked row
resolves the alert only after a read of the live posture, the reading `GET /security/posture` takes,
names no loosening. A read that fails, that cannot see the graph, or that is still running at
shutdown resolves nothing. So a reload that swaps the graph before the row commits leaves the alert
open. The detector reads `config_loaded` rows and no `config_reload` row, so at least these go
unseen. A reload whose swap lands after that read leaves the alert resolved while the loosened graph
runs. A reload onto a loosened graph after a clean start raises nothing until a later start. A
reload onto a clean graph resolves nothing either. `GET /security/posture` reads the live graph, so
read that for the current posture. A cluster convergence reload's `config_reload` row, under
`system:cluster-convergence`, carries a `loosenings` key read off the graph that reload loaded,
as a start's row does, and the detector does not read it either (vault BACKLOG #3814). The key is
`null`, which says unknown, at least when the list could not be read and when the reload ran
before the start had put in place the settings it reads, as one inside the start's own
convergence does. A convergence whose row is lost writes no list at all. An operator reload's row
has no such key. So on a single node, no row names the loosenings an operator reload brings in
until a later start's row lists them; on a cluster, the other nodes' convergence rows can.

**`posture_loosened` may not name a given switch, the layer's own included.** Its sentence gives the
count of every loosening, then their names, cut at 200 characters and ending in `...`. The
`alert_instance` reason then cuts the whole sentence at 200 characters. A name late in a long list
is therefore missing, and at least some `[security]` switches come ahead of
`alerts.security_signals`, so the cut can reach it. In one measured list of that shape, with many
`[security]` booleans and hop loosenings set, 309 characters of names came ahead of it, and the
alert's list ended in `...` without it. How many entries a list holds depends on the environment.
With 116 characters of names ahead of it
the stored reason still named it, and with 145 it did not. The count always includes it. The start's
`config_loaded` row holds the whole list, and so does `GET /security/posture`, which narrows only
the per-connection entries for a channel-scoped reader. Read one of those when the alert's list is
cut.

**The console exports too, for an auditor with no bearer session (BACKLOG #2446).** `GET
/audit/export` reads only an `Authorization` bearer, and an account that signs in only through OIDC
gets a console cookie and never a bearer. `GET /ui/audit/export` streams the same handler from the
console session under the same `audit:export` permission, so its CSV, exclusion, `audit.export` row
and header are that route's.

**The general log no longer names lock events.** `GET /logs/tail` serves the application log to
`logs:view`, which the built-in Operator holds without `users:manage`, so the ruling reaches it too:

- **An undeliverable lock notice writes no per-event log line.** With no mail relay, no address on
  the account, a full queue or a failed send, the engine used to log a WARNING naming the
  `account_locked` notice and the username, once per lock. It logs nothing for a lock notice now.
  An administrator can still read each case in the audit trail, with the gaps listed below. No
  relay (`mailed: false`, `reason: no_notifier`) and no address (`mailed: false`) are on the
  `auth.lock_notice` row. A full queue and a failed send are on an `auth.lock_notice_undelivered`
  row (BACKLOG #2383), and a full queue also reads `mailed: false` on the `auth.lock_notice` row
  (vault BACKLOG #3120). So does a notice the relay refused because it had begun to close. A relay that is down still shows, on every other notice kind. An instance with no relay at all is reported at
  startup by the serve gate, except under `[security].enforcement = "warn"` with
  `[alerts].security_notifications_required = false`. Every other notice kind keeps its per-event
  line (BACKLOG #1139); none of them fires on a refused sign-in. The list is
  `LOG_SILENT_EVENT_TYPES` in `messagefoundry/auth/notifications.py`.
- **The audit copies in the log are withheld from a reader without `users:manage`.** The off-box
  tee writes a copy of each audit row it is handed into the application log, the lock rows
  included, each with its row number and its sequence number; which committed rows it is not
  handed is stated under the off-box audit forwarding below. `GET /logs/tail` drops all of those copies for such a reader before it pages, so
  `total_lines` does not count them. Dropping only the lock rows would leave numbered gaps. That
  reader reads the trail, if it may, through `GET /audit`.

**The visible row's timestamp does not separate them either.** A refused local sign-in's audit rows
are written at a fixed point inside the failure pad, half a budget after the attempt's turn in the
queue, so a refusal by a lock and a verified refusal land at the same offset from the request, and
the answer still goes out on its padded slot. This holds while a branch's work fits in half a
budget and its writes fit in the other half; the second condition is an open channel, below. The failure is still counted before
that point, and a caller who drops the request before it does not drop the rows.

**What the ruling does not reach.** At least these channels still differ between a right and a
wrong candidate, and are open:

- **The owner's own later activity.** A live second-step lock refuses the owner's own sign-in, which
  then shows as a refusal where it would have shown as `auth.login_success`. That follows from the
  lock refusing the owner at all.
- **Store write counters.** Every audit row is one committed transaction, and the attempt that
  arms a lock writes more rows than any other. `GET /stats` (`committed_txns`) and `GET /metrics`
  (`messagefoundry_store_committed_txns`) report that count to `monitoring:read`, which the Viewer,
  the Auditor and the Operator hold. On an idle instance the count separates the lock-arming attempt
  exactly; message traffic only adds noise to it.
- **The database's size.** `GET /status` reports `db.size_bytes` (the file plus its write-ahead
  log) to `monitoring:read`. On SQLite each commit appends to the write-ahead log, so between
  checkpoints the size is close to a commit counter and moves like the one above. The log volume's
  `disk_free_bytes` moves too, in whole clusters and with every other write on the volume.
- **The answer's time, when the store is slow.** The refusal rows are written at a fixed point half
  a budget in, and the answer goes out on its slot. That holds while a branch's work fits in the
  first half of the budget and its writes fit in the second. The lock-arming attempt writes the
  most rows, so under heavy store contention it alone can spill into the next slot, and the answer
  shows it.

**Closed on the same channel (Manager decisions 2026-09-28).** `GET /status` returns the log
directory's `size_bytes` and the database's `audit` row count as null to a caller without
`users:manage`: the first counted the tee's copies of the hidden rows, and the second minus the
rows `GET /audit` returns was their exact number. Four rarer log lines no longer carry the bit: a
failed lock-notice throttle read names neither the account nor the notice; a broken tee sink is
logged once per process without the row's action; SMTP with `tls_verify = false` is logged once per
process for each relay, by the security notifier when it is built rather than at its first send; and
a failed TLS key-exchange pin is logged once per process. **The cost of the tee line:** a sink that
stays broken, or recovers and breaks again, is reported only by that first line.

**The forwarder's audit lane (vault BACKLOG #2612) leaves at least these on the channel.**
[CONFIGURATION.md](CONFIGURATION.md) describes the lane under `[logging]`, and this paragraph
states only what it leaves a `logs:view` or `monitoring:read` reader without `users:manage`.
`queued` on `GET /status` counts both lanes, capped at the smaller lane bound, so once either
lane is full it is pinned there and does not move with audit rows; an uncapped depth over
both lanes would have risen by one per row. The two shutdown lines in the engine log, which
`GET /logs/tail` serves, take the same cap: the count of records moved to the spool at the drain
deadline and the count left undelivered are capped together at that bound, the undelivered count
first, as a single queue's never passed it. Each line says "at least". At least `queued` and those
two lines read the queue only through `_published_counts` in `messagefoundry/logging_setup.py`.
**Not closed:** when the spool fills part way through the shutdown drain, how the capped total
splits between the two lines depends on how many records, and how many bytes, the spool took
before it filled, and both can move with audit rows below the cap. **The cost of the cap:** past
the cap, neither line counts every record, so each is a floor and not a total. **Not closed, as on the single queue:** below the cap,
`queued` rises by one per audit row waiting, the same reading a single queue of that bound gives.
Counting the audit lane is what lets a collector that stalls while only audit lines arrive show a
rising depth. While the general lane is draining but not full, audit lines are served ahead of it,
so each audit row can delay one general line.
The drop warning, which `GET /logs/tail` serves, and the `log_forward_failed` alert never say which
lane dropped; what they carry is stated once, in CONFIGURATION.md under `[logging]`.
**Not closed:** the drop counts on `GET /status`, in the warning and in the alert include dropped
audit tee lines, as the single queue's did. At least these let them track audit rows. While only
the audit lane drops, they rise by one per audit row written. `queued` then reads the cap, as it
does while the general lane drops, so it does not tell that reader which lane is dropping. While only the general lane drops, each audit line the forwarder
sends takes a turn that would have freed a general slot, so they rise by about one more per audit
row sent. And the forwarder sits on the root logger, so a drop warning written while the general
lane is full is itself dropped and counted, while one written for an audit-lane drop fits: the
same drops give totals one apart by lane.

**A notice the relay loses is audited (BACKLOG #2383).** The `auth.lock_notice` row is written
when the notice is handed to the relay. It reads `mailed: true` only when the relay queued the
notice: one its full queue dropped, or one it refused because it had begun to close, reads
`mailed: false`, so the next lock of the kind mails again (vault BACKLOG #3120). When the relay's queue is full, the relay refuses the notice because it has
begun to close, a cut close leaves the notice queued or cuts its send, or the send fails, the
engine tries to write one more row, with the notice's recipient as the actor; when that write
can fail is under *Still open* below. A lock
notice writes `auth.lock_notice_undelivered`, hidden as above. Every other notice kind writes
`auth.security_notice_undelivered`, which every all-channels `audit:read` reader sees; a
channel-scoped one is refused the trail (BACKLOG #4346). The detail names the
notice kind and the `reason`, at least `queue_full`, `closing`, `abandoned`, `interrupted` or
`send_failed`. An issuer's reminder also names the
holder. The row never carries the address, the rest of the notice's detail, or the error. The
source of record is `SecurityEventNotifier._record_undelivered` in
`messagefoundry/pipeline/security_notify.py`. At least the offline commands `provision-admin` and
`admin-reset-totp` record it the same way (BACKLOG #5634). `provision-admin` writes it into the
store it holds open, so a takeover notice whose `auth.first_administrator_provisioned` row reads
`holder_notice: dispatched` and whose send failed gets its own undelivered row too, except in at
least these cases: that write fails, or an interrupt ends the run before it lands. An interrupt
mid-send can instead leave a `reason: interrupted` row (BACKLOG #6832). The command's own result
says so as well: `holder_notice_send_failed` in `--json`, and a WARNING line in text. Both say
the notifier requested to record the notice as undelivered, that is, its send raised, so delivery is
unconfirmed; a send can raise after the relay has queued the mail. That row can
come before the provision row in the chain, because the notice is sent while the provision runs.
`admin-reset-totp` has closed its store by the time the notice is sent, so it opens the store
again for the row, and only when a send failed. **Still open, at least:**

- At shutdown the notifier closes while the store is still open (BACKLOG #3191), so a send that
  fails in its final drain is recorded. That close is one bounded step of the shutdown, and it
  sets no bound of its own, so the drain mails for the whole of the step's bound. When the step
  is cut, the close cancels the drain and records the send it cut with `reason: interrupted` and
  each notice still queued with `reason: abandoned` (BACKLOG #6832). A send still waiting for a
  worker thread at the cut is skipped, so it never mails, and is recorded `abandoned` too. A send
  that ended just before the cut reached the drain is read as it ended: a sent notice gets no
  row, and a failed one gets `reason: send_failed`. A cut send whose thread began runs on to its
  own timeout, so that notice may still go out. Those writes run one at a time and are not
  bounded. The shutdown stops waiting for them at the step's bound plus its cut grace; the rest
  go on beside `engine.stop()`, competing with its writes, until the store closes, and those still
  to run then fail. Under a full queue that can be most of them. A cut logs at least the
  teardown's ERROR line for the cut and, from the close, a WARNING line counting the queued
  notices before their writes, only when a notice other than a lock notice is queued, and,
  when any of those writes fail,
  one counting them after; that one does not count the writes a cancel stopped before they ran.
  Neither count includes a lock notice, and the first does not count the cut send. A lock
  notice among them keeps its `auth.lock_notice` row
  reading `mailed: true`, so the throttle holds back that account's next lock notice of the kind
  for the rest of its 24 hours.
- A notice that reaches the notifier once it has begun to close is refused and recorded with
  `reason: closing`. The close waits only for records started before it finishes. One started
  later can meet the closed store, and is then lost like any failed record write.
- `admin-reset-totp` loses the record of a failed notice in at least these cases: its reopen of
  the store fails, or the write fails. The run being interrupted can lose it too. The command waits
  for the reopen and the write together for at most `_OFFLINE_NOTICE_RECORD_SECONDS` in
  `messagefoundry/__main__.py`, and then logs that the outcome is unknown. While the command
  still runs, a record past that limit may land or fail, and what it does is logged when it does,
  unless the wait was interrupted rather than timed out. A failed write is answered before the
  close, and the close comes after any answer, so a slow close never costs the row or reports it
  missed. A committed row is reported missed only where the
  write itself raised, which can happen after a server-side COMMIT. The reopen and the write run
  on their own loop in a daemon thread, so the limit covers a synchronous key-provider hop inside
  the open too. A record still running at the time limit is not guaranteed either way: the process
  exit may wait for it, or it may be lost with no log line.
- Under a long overload a queue-full drop, or a notice refused once the close has begun, is
  recorded only while fewer than 64 record tasks are in flight, a failed send's record among them,
  and drops past that are not recorded. A cut close's rows run as one such task.
- A lock notice whose send fails still leaves its `auth.lock_notice` row reading `mailed: true`,
  because the send fails on the relay's own task after that row is written. So the throttle holds
  back the next lock notice of the kind for the rest of its 24 hours. The failure is on the
  `auth.lock_notice_undelivered` row, which the throttle does not read. *Kept as a residual (vault
  BACKLOG #3120): closing it would need that row to carry the lock kind and the throttle to read a
  second action.*

**Residual: the background task adds one way to lose a notice** (BACKLOG #2216). At shutdown the
engine waits at most two seconds for pending notices, then cancels any still pending, each with one
line. A cancelled notice may be neither mailed nor recorded. The API lifespan's shutdown budget
(BACKLOG #3191) can cut that wait short before it cancels anything, whenever the lock-notice step's
bound falls below those two seconds. A pending notice is then not cancelled and runs on. One that
reaches the security notifier before that notifier begins to close is queued and drained like any
other. One that reaches it later is refused, since nothing would send it (vault BACKLOG #3120), so
no mail goes and its `auth.lock_notice` row says `mailed: false`, which holds back no later notice.
If the store has closed by then, that row write fails and is logged. The notice still went
unmailed, and a missing `mailed: false` row costs nothing at the next lock. A failed `auth.lock_notice` row write also changes: it used to fail
the request, and now it is logged instead. The mail goes before its row, so that failure costs at
most a duplicate mail at the next lock. Each such line names no account and no lock. It still tells
a `logs:view` reader when some notice failed.

**Declined, each with its residual (vault BACKLOG #3120).**

- **Two mails across engine shards.** The per-account queue and the one-read-at-a-time limit are
  each per API process. Engine shards serving their own API ports would each keep their own, so two
  locks of one kind landing on two of them at once could each read the throttle before the other
  wrote its row, and the owner would get two mails. A duplicate mail is the cheap failure here.
- **The timing of the failure lines.** The paragraph above states it: a line that names nothing
  still tells a `logs:view` reader, by when it appears, that some lock's notice failed.
- **No cap on pending notice tasks.** Each lock that lands with a relay wired starts one task, and
  nothing bounds how many wait. A task follows a lock, not an attempt, and a lock takes
  `lockout_threshold` failures on its counter, so the count grows with the accounts being locked at
  once rather than with the attempts against them. Under locks on many accounts the
  tasks wait behind the one-at-a-time read, so mails arrive later, and any still pending at
  shutdown meet the residual above. A cap would have to drop a notice or run it on
  the request path, which is what the task exists to avoid.

**Client attribution ([ADR 0150](adr/0150-client-address-on-audit-entries.md)).** Every row also
carries a `client` column — the caller's network address, stamped at write time from the request via
the same `client_ip()` the new-client-IP risk signal uses (so behind a declared `trusted_proxies`
both see the real client, not the proxy). It answers *where from*, which the trail previously could
not: `actor` said who, but nothing said which host pulled a bulk PHI export. `NULL` means **no client
was in scope** — an engine-internal/background/`system` write — never "unknown" and never a value
inherited from another caller. It is surfaced on `GET /audit` and in the `audit:export` CSV.

> Do **not** attribute an action by joining to `sessions.client` instead. That address is captured at
> **login**, so on a **replayed token** it names the original victim's host — actively misleading
> rather than merely lossy. `audit_log.client` is the per-action address and is the one to trust.

**Tamper-evidence (AUDIT-INTEGRITY).** Each `audit_log` row carries a `row_hash` that chains the
previous row's hash with this row's content, so a deleted, edited or reordered row no longer fits
the chain. What that proves depends on the key. On a keyed row the digest is HMAC-SHA-256 under a
key derived from the store key. Someone who can write rows but does not hold the key cannot
recompute it. Under `cipher_provider = "vault_transit"` the MAC is computed inside Transit instead.
On a keyless row the digest is plain SHA-256, which anyone who can write the table can recompute.
So a keyless chain shows corruption or a careless edit, not a rewrite by someone who can write the
table. **A store that holds a key requires every audit row keyed, from the first.** Row 1 of its
chain is a genesis row, written at the store's first start, that names the key the chain begins
under. Every row carries its position in the chain, `seq`, inside its MAC: `seq` starts at 1 and
rises by one, so a missing, repeated or renumbered row is a reported break. Nothing in the database
says where keying starts, so nothing there can be changed to move it. A row written without a key
is a reported break on a keyed store, and no command re-keys one (ADR 0193 and ADR 0194, both
amended 2026-10-01). [ASVS-L2-PHASE0-CHANGES.md](ASVS-L2-PHASE0-CHANGES.md) section 4, the *Audit
chain* row, describes the digest and the key it uses. **CORRECTED 2026-10-01:** this read "(SHA-256)", which is the keyless
digest only, and it said any such change is detectable without that condition. It then read *"A
store that has a key can still hold a keyless chain, or one keyed only from a later row on"*; that
was true until the keyed-from mark was removed. Verify the chain with
`messagefoundry audit-verify` — exit 0 means at least that no surviving row was edited or
reordered by someone who could not recompute the chain. Run it with the key settings and environment
the engine runs with, which under `cipher_provider = "vault_transit"` include the Transit settings
listed under `cipher_provider` in [CONFIGURATION.md](CONFIGURATION.md). A keyed chain cannot be
verified without them. With no store key available, on a chain whose first row names a key,
the verify prints a `NOT CHECKED` line and exits 4, unless the shell's settings allow running
keyless (see below). Under `vault_transit` with the Transit settings missing, or with a key file it
cannot read, it stops while the store opens, before it reads the chain, and exits 2. With the key,
exit 0 also means every row is keyed. With no key, exit 0 covers a keyless chain and says no more
than the paragraph above. It does so only where the shell's settings allow the store to run
keyless; exit 5 below covers the rest. A store that has a key and opens
onto keyless rows fails the verify, and is also reported as
[`audit_chain_unkeyed`](SECURITY-LOOSENING.md#audit_chain_unkeyed--the-store-has-a-key-but-its-audit-chain-is-keyless).
**A scheduled job reads the exit code and nothing else, so these six are kept distinct:**

| Exit | Meaning |
|---|---|
| `0` | A clean walk, either with the key or, in a shell that holds no key, under settings that allow the store to run keyless. It covers at least one row, unless `--allow-empty` or an expected anchor of `0:` accepted an empty log (see exit `3`). |
| `1` | The chain did not verify. It covers at least a broken chain, a mismatch with `--expected-anchor`, an expected row (`--expected-row`, `--expected-rows-file`) that is gone or whose hash differs, a chain checked with a key that is not the chain's, and a chain that names a key in a shell that holds no key and whose settings allow the store to run keyless. Those print a `FAIL` line that says which. A key, key-provider or database error that stops the check part way prints one too, such as a Transit outage or a row that is not UTF-8. That line names the error's class and its cause's class, never its text. It says the rest of the chain was not checked. Before vault BACKLOG #3054 these exited 1 or 2 with no `FAIL` line. Under `key_provider = "host"`, the store id pin refusing the chain's first row itself also exits 1 with a `FAIL` line, which says the rest of the chain and any expected anchor or rows were not checked: at least when the row is not a genesis record, the walk refuses it, there is none at sequence number 1 while the log holds rows, it fails its MAC (its action included) under a key the host blob holds, or it names this store's id under a key the blob does not hold. Before vault BACKLOG #3411 these exited 2. An error the command does not classify still exits 1 with none. |
| `2` | The command could not start. It covers at least an absent path, a zero-byte file, a file carrying no `audit_log` table, a path that is not a SQLite database at all, settings that cannot be read or fail validation (a `--service-config` path that is a directory or unreadable included, which exited 1 before vault BACKLOG #2725), a store key the settings name that cannot be resolved, a store key that is not base64 of 32 bytes (which exited 1 before vault BACKLOG #3054), an expected row the parser refuses as malformed (it passes a `vault:v` head unchecked, so a `vault:v` row or anchor with a valid count and a malformed head exits `1`, not `2`; the `_audit_head_shape` docstring in [`store/store.py`](../messagefoundry/store/store.py) states that cost), two expected rows giving one `seq` different hashes, or an `--expected-rows-file` that cannot be read, is not UTF-8, is over its bound or holds no pair (vault BACKLOG #2612), and an empty log in a shell that holds no key and whose settings require one. |
| `3` | A clean walk over an **empty** log. |
| `4` | The chain's first row names a key, this shell holds no key, and its settings do not allow the store to run keyless. No row was checked against its MAC. It prints a `NOT CHECKED` line. This is not a pass. |
| `5` | The chain is keyless and walked clean as plain SHA-256. This shell holds no key, and its settings require one. So the chain was not checked to their standard. It prints a `NOT CHECKED` line and a `WARNING` on stderr. This is not a pass. Before vault BACKLOG #3054 it exited 0. The paragraph on the setup where this goes wrong, below, says what a move between 4 and 5 means. |

For exit 2 the verifier refuses each case rather than creating or migrating the evidence it was asked
to check, and it opens read-only so it cannot write to that file either way. It never spends `1` on
any of them. A store key that cannot be resolved, or that is not base64 of 32 bytes, is refused
while the store opens, before it reads a row.

**A check stopped part way stays exit 1, deliberately.** Under
`cipher_provider = "vault_transit"` each row goes to Transit for its MAC. So a row's own content can
make Transit refuse in a way the walk cannot tell from an outage, for example a row too large for
one request whose refusal reaches the engine as a dropped connection rather than as Vault's HTTP
413 (a 413 reads as a break at that row; see the planted-version paragraph below). A row the driver
cannot read does the same. A code that read as "not checked" would let a writer plant such a row and hide every
break. The walk reports a break only when it finishes, so a break it had already met is lost too.
The cause's class on the `FAIL` line is a hint, not a diagnosis: a refused row can also surface as
a connection error. The open reads some of the chain's rows too, such as row 1 and the newest row.
A driver, connection or decode error raised during those reads gets the same line and exits 1. So
a lock or an outage at that moment also exits 1. The store marks those errors, so the split is
by where the error arose. A driver or connection error raised anywhere else in the open is
"could not start", exit 2. That covers at least a refused connection, a failed login
and an unreadable path. One exception holds in the open and in the walk: a table, column,
type or grant the read needs that is missing exits 2. It says the store does not match this
build, not anything about a row. A failed close of the store never changes the exit code; it prints a warning
naming the error's class. A server driver's error that carries a SQLSTATE is shown as its
class, SQLSTATE and native error number, not its text, because a server message can quote a
stored value. Other errors, at least a refused connection, go through the log's PHI redaction,
which works by pattern and cannot promise to catch every value.

At least one older case also exits 2 and is not a finding about the chain. An audit log emptied
out of band, verified in a shell that holds no key and whose settings require one, exits 2: the
store open refuses it, as the paragraph on that setup below says. A writer can cause it, so a 2
from a job that ran clean before is worth the same look as a 1. A store-open error that quotes a
row's text has that text cut from its line.

Under `key_provider = "host"`, the store id pin also exits 2 when the chain's first row names a
store id the host blob does not, or names none, and that row does not fail its MAC under a key the
blob holds: the blob may be another store's, or the store may have been made under another key
provider. Where the row names a key the blob does not hold, the pin cannot tell that from an altered
row, so a writer who edits the row's text to name another key, and another store id or none, can
still turn it into this 2. Read a 2 that names a store id like a 1 when the blob and the store are
the ones the engine runs with.

Exits 4 and 5 are each decided by a flag the store's verify sets only in a process that holds no
key, so nothing a database holds can turn a verify run with the key into either (vault BACKLOG
#2725, #3054). Without a key,
though, the chain's own first row says whether the chain is keyed, and a writer can rewrite that row.
So the verify reads the shell's settings too. Where they allow the store to run keyless (the
audited opt-out), a chain that names a key exits 1. That includes a store keyed under the opt-out
and verified from a shell missing its key, and the `FAIL` line names both explanations. Run the job
with the settings and environment the engine runs with, the opt-out included. Without a key
the verify still makes the checks that need none: at least the sequence numbers, each key-range
row's digest and link, and an expected anchor if one is passed. A break there exits 1, not 4. A
range row's digest catches an edit inside its range only while the range row itself is left as it
was, and a row hash passes as long as it is non-empty text.
**Treat 4 as unchecked, never as clean.** Without the key an edited row is invisible. Re-run with the
settings and key the engine runs with.

**A keyless store verified from a shell whose settings require a key is the setup where this goes
wrong.** There, a writer who rewrites the first row to name a key turns every later edit into a 4.
Before vault BACKLOG #2725 the same edit exited 1. So since vault BACKLOG #3054 a keyless chain that
walks clean in a shell whose settings forbid keyless running exits 5, not 0. The settings say the
check is keyed, and a plain SHA-256 walk is not that. It prints a `NOT CHECKED` line, and a
`WARNING` on stderr naming the mismatch. Neither quotes a row. In this setup 5 is the steady state,
and a matching `--expected-anchor` does not change it. **A move from 5 to 4 means the first row was
changed to name a key.** On a keyed store the same shell sits at 4, and **a move from 4 to 5 means
the chain was rewritten as keyless.** Treat either move as a sign of tampering until a run with the
engine's settings and key says otherwise. The split catches only a writer who changes whether the
first row names a key: one who rewrites a keyless chain as plain SHA-256 stays at 5. A job in this
setup can never report a pass: give it the engine's key, or the keyless opt-out the engine runs
under.
The warning is a sign, not a diagnosis: a clean keyless walk cannot tell a store that runs keyless
from a keyed chain rewritten as keyless. Run the job with the settings and key the engine runs
with: a keyless store then passes with exit 0 and no warning, and a keyed chain rewritten as
keyless fails with exit 1. Do not clear the 5 by giving the job the keyless opt-out unless the
engine runs under it too: under the opt-out, in a shell with no key, a keyed chain rewritten whole
as keyless exits 0 with no warning, because a keyless chain is what those settings expect. Only a
run with the key shows that rewrite. An expected anchor that matched rules out a rewrite only
since the anchor was taken, because a rewrite changes the head. `audit-anchor` verifies nothing, so
an anchor taken after a rewrite matches it, and the warning names that cause. A job that moves from 0 to 4 or 5 has at least one of these causes: it
lost the key it ran with, it lost the opt-out, or it moved from a build before #3054. Neither move
comes from the database alone, but the database may have changed too. So find out what changed the
job, then re-run it with the engine's settings and key. An empty log in this setup
exits 2. The store open refuses it for every command, the read-only verify included, because the
handle's next append would start a keyless chain (BACKLOG #1916). A log emptied after the open has
no first row naming a key, so it exits 5. Exit 3
exists because "there was nothing to verify" is not a
pass; pass `--allow-empty` to accept it as one on an instance that has not logged anything yet, or
pass an expected anchor of `0:`, which asserts the same thing and is checked. `audit-anchor` keeps
exit 0 on an empty log — sealing a fresh instance as `0:` is the point of it — but refuses the same
non-audit-database paths and an unresolvable key with exit 2. It needs no key to read a keyed chain's
anchor, so it has no exit 4 or 5: it exits 0 on a chain the verify reports as 5. A clean verify does **not** mean nothing was removed: deleting the *newest*
rows leaves a prefix that still chains cleanly, so a bare verify is clean after a tail-truncation.
The sequence number does not change that: it shows a row missing from the middle, not rows missing
from the end. A log emptied altogether is the same case, since the next start writes a new genesis
row. Only a value held outside the database shows either. For
that, snapshot `messagefoundry audit-anchor` (`COUNT:HEAD`) and pass it back as `messagefoundry
audit-verify --expected-anchor`. `COUNT` is the newest row's sequence number, which on an intact
chain is the row count, and the off-box audit record carries the same pair as `seq` and `row_hash`.
It is an exact point-in-time seal, which fixes what it is for: it
seals a chain **at rest across a gap** — quiesce the engine, anchor, hold the value off-box, re-verify
while the chain is still quiesced (a maintenance window, a DB move, a backup/restore, a custodian
hand-off). Anchoring and re-verifying in one breath compares a value to itself, and a held anchor
re-checked against a **running** engine alarms on every boot, because a running engine writes audit
rows; for continuous coverage the off-box tee is still the control ([BACKLOG #328](BACKLOG.md); the
`[retention].audit_days` row in [`CONFIGURATION.md`](CONFIGURATION.md) is the source of record).
To check the store against that tee, pass the pairs it forwarded back as `messagefoundry audit-verify
--expected-row SEQ:ROW_HASH` (repeatable), or `--expected-rows-file PATH` with one pair per line, in
a UTF-8 file within the size bound its `--help` states (vault BACKLOG #2612). Each pair asks whether the row at `seq` is
still in the chain with that `row_hash`. Each row hash chains in the one before it, so a pair that
matches also vouches for every row below it, and unlike the exact anchor a pair stays valid as the
chain grows. Once the store opens and the walk finishes, a pair whose row is gone, or whose hash
differs, is a broken chain, exit 1; a pair set the command refuses is exit 2. The exit table above
is the source of record for both, and still governs a store that does not open. Key the pairs on `seq`, never on the record's `row_id`,
which can skip numbers. All the pairs are checked in one walk of the chain, which matters under
`vault_transit`, where each row costs a Transit round trip. **The pairs witness only as well as the
copy they came from.** A pair is only as authentic as the collector's record of it, and a forwarder
hop that drops lines loses witnesses. The forwarder counts some losses on `GET /status` and in
`log_forward_failed`, at least what its queue and spool drop and, over TCP or TLS, what a failed
send costs, and over UDP what a send that raises an error on this host costs (BACKLOG #5923). At least these are counted nowhere there: a UDP datagram lost after its send returned, bytes a TCP
collector's reset loses after a send returned, and, with no spool configured or with the spool
full, records still queued at the shutdown drain deadline, which only a log line reports. With a
spool that has room they are kept and sent after the next start, and a log line gives a floor on
how many, capped at the smaller lane bound. `audit-verify` does not say which rows had no pair; read the tee's own limits, in
`messagefoundry/store/audit_tee.py`, before resting a control on an export. Every audit row carries a
`row_hash` from the moment it is written: the column is `NOT NULL` on all three backends and the
startup backfill that used to chain pre-feature rows was deleted with it (BACKLOG #1198), because a
row it could repair can no longer be written. The `client` address is folded **inside** the chained
payload — deliberately, since attribution an attacker could rewrite without breaking tamper-evidence
would be worse than none. The payload is a fixed list of eight named, typed fields: `seq`, the
previous row's hash, `ts`, `actor`, `action`, `channel_id`, `detail` and `client`. A `NULL` and an
empty string encode differently. No earlier `audit_log` layout is converted: a store whose table
lacks `seq` is refused at open. This is in-DB tamper-*evidence*, not prevention —
restrict the store/file ACL (and run least-privilege; see [SERVICE.md](SERVICE.md)) so the log can't
be rewritten in the first place.

**Off-box forwarding (sec-offbox-log; ADR 0080).** The hash chain detects on-host tampering but lives on
the same host as the data it protects; if that host is compromised, local evidence can be tampered with.
The **general log** can therefore be shipped **off-box** to a syslog/SIEM collector
(`[logging].forward_host` + `_port`/`_protocol`/`_format`; structured JSON via `[logging].format = "json"`),
so an independent copy survives a host compromise. The same PHI-redaction + control-char-scrub filters apply
to the forwarded stream as to stdout (see [PHI.md §7](PHI.md#7-logging--phi-redaction)).

- **Default-on-when-configured (ADR 0080).** `forward_enabled` is unset by default and *derived* from whether
  a collector is named: pointing `forward_host` at a SIEM turns forwarding **on**, `forward_enabled = false`
  is the explicit opt-out, and with no `forward_host` forwarding stays **off** (byte-identical stdout-only
  startup). So an operator who configures a collector can't silently forget the enable flag.
- **Native TLS transport (`forward_protocol = "tls"`; RFC 5425, ADR 0080).** The hop can be encrypted
  **without a local agent** — an `ssl`-wrapped TCP socket, sending RFC 5425 octet-counted frames
  (BACKLOG #5924; the framing is stated in [`CONFIGURATION.md`](CONFIGURATION.md), `forward_protocol`). The collector's certificate is verified against an
  explicit PEM trust anchor (`forward_tls_ca_file`; **only** that CA is trusted, not the system bundle) with
  hostname checking on by default; `forward_tls_verify = false` is the documented insecure opt-out and
  `forward_tls_client_cert` adds mutual TLS. The handshake is bounded by the same socket timeout as a plain
  TCP send, so a stalled collector can't block the engine. At startup a collector certificate that
  **fails verification**, or a host name that does not exist, is a **permanent** failure: the engine logs
  it at ERROR and runs without the forwarder, spool or not (BACKLOG #1966). An unreachable collector, a
  temporary DNS failure, or a "not yet valid" certificate (a clock not yet synced) is transient: with
  the on-disk spool below it is retried, and with the spool off it is skipped with a warning. At
  runtime a failed send backs off and retries. `udp`/`tcp` remain available, but on a PHI instance
  under `enforce` the forwarding start gate below refuses anything short of verified TLS to a
  collector on another host, so a local forwarding agent on 127.0.0.1 no longer satisfies it.
- **On-disk spool (BACKLOG #1966, ADR 0200).** With `[logging].forward_spool_max_bytes` above 0 (the
  default), a record the collector does not take is kept on disk and sent in order when it answers,
  so an outage no longer loses evidence up to the cap. It is **best effort, not at least once**: after
  a collector reset the first send on the dead connection can be lost, a restart can resend up to one
  segment (12.5 MB at the default cap), and over UDP only a send that raises an error on this host is detected
  (a datagram to a collector that is down is not; ADR 0200, BACKLOG #5923). With a spool, a collector down at
  start is retried rather than skipped. The spool is fed after the PHI, credential and
  control-character filters, so it holds only filtered text. It is plaintext, PL-1 like the app log.
- **Forwarding start gate (owner ruling R4 (a), ASVS 16.4.3).** A PHI instance under
  `[security].enforcement = "enforce"` refuses to start unless `[logging]` forwards over verified TLS
  (`forward_protocol = "tls"`, verification on) to a `forward_host` that is not loopback; under `warn`
  it warns. It opens no connection to the collector and resolves no name, so a down collector never
  blocks a start. `forward_hop_attested` does not satisfy it, and neither does a local agent on 127.0.0.1. It
  keys on forwarding, not the spool: `forward_spool_max_bytes = 0` turns off loss protection, not the
  gate. A host NAME that resolves to loopback does pass, because the check never resolves DNS; that residual belongs to #1199's collector-separation probe.
  The gate also refuses a `forward_host` that is this host's own OS name, or an IP literal that is
  one of its own addresses (vault BACKLOG #2375). For that it reads the OS host name and asks the
  routing table for a source address; it still sends no packet and resolves no name. If that local
  read fails, the gate logs a WARNING and passes as before. At least two forms still pass: an alias
  that resolves to this host, and the fully qualified name on a host whose OS name is short. One
  form is refused although the collector is separate: a virtual address the routing table treats
  as local, such as a Kubernetes Service address under IPVS read from the node's own network
  namespace. ADR 0200, Amendment A, records the reasoning and what to do; the owner accepted it
  as built on 2026-10-08.

The **`audit_log`** rows *themselves* are **also** forwarded off-box (sec-offbox-log #361/#363): an
audit row `serve` or `supervise` commits is teed as metadata, with only best-effort PHI redaction
([PHI.md §7](PHI.md#7-logging--phi-redaction)), through the `messagefoundry.audit` logger to the same
forwarder — so it inherits the TLS transport automatically — across all three store backends, so the
copies a collector has received survive a host/DB compromise.

**The tee is best-effort: not every committed audit row reaches it, so the off-box copy can have
gaps, and the hash-chained `audit_log` in the store stays the record** (vault BACKLOG #5234). At
least these committed rows are teed nothing:

- a row whose write raises after its commit, such as a cancellation while the pool takes the
  connection back, or a connection-flag write cut off by its time bound after its commit landed:
  each backend's `record_audit` (`store/store.py`, `store/postgres.py`, `store/sqlserver.py`) and
  `AuditedWrite` in `store/store.py` tee only once the write returns cleanly;
- a row whose tee line fails to log: `emit_audit_tee` in `store/audit_tee.py` catches that, so the
  committed write is not failed, and logs only the first such failure in the process;
- a row committed by a process that stops before its tee runs.

The forwarder can also lose a line it was handed, as `emit_audit_tee`'s docstring states. So a gap
in a collector's copy does not show on its own that the store lost the row. A row any other CLI
subcommand commits, such as `admin-unlock`'s, is **not** forwarded: those processes install no
forwarder, so the row reaches only their stderr, and a collector would see a gap in the anchor
chain on a first deployment. [PHI.md §7](PHI.md#7-logging--phi-redaction) row 18 states it, and
BACKLOG #3767 holds it.

**Clock-sync gate (ASVS 16.2.2; ADR 0080).** Cross-host log/audit correlation assumes the engine host's
clock tracks a reference. `[logging].require_time_sync` + `ntp_peer` arms an **opt-in**, fully-bounded SNTP
probe at startup (before listeners begin): it **warns loudly** when the local clock skews past
`time_sync_max_skew_seconds` (default 2 s) or the peer is unreachable, and with `time_sync_fail_closed`
it **refuses to start** instead. It is opt-in rather than default-on because the engine cannot verify
synchronization without an operator-chosen peer; the default is a no-op.

### Outbound TLS trust anchor — pinned internal CA (`[tls]`, #190, ADR 0093)

A hop that verifies a downstream **server** certificate and reads `[tls]` (the
[`[tls]` section of CONFIGURATION.md](CONFIGURATION.md#tls--outbound-client-trust-anchors) names at least
which hops do) anchors
trust in the **OS trust store** by default. A hospital estate whose internal endpoints present certs
from a **private / internal CA** not in the box-global store can pin that CA once via the small opt-in
`[tls]` section rather than installing it box-wide or repeating a per-connection `tls_ca_file`:

- `[tls].internal_ca_file` — a PEM **path** (NOT a secret) to the org internal CA.
- `[tls].trust_anchor_mode` — `system` (default; OS trust store only — **byte-identical**, the internal
  CA is ignored), `augment` (OS roots **plus** the internal CA — a mixed public + private estate), or
  `pinned` (**only** the internal CA, not the public bundle — a fully-private estate; the same
  single-anchor posture as the off-box syslog `forward_tls_ca_file`).
- `[tls].crl_check_chain` — opt-in, default off (vault BACKLOG #5511): `[tls].crl_file` is checked against
  the server's whole chain, so a revoked intermediate CA refuses the servers under it, though not
  against the partner on a REST connection's ECH sidecar hop, where the sidecar makes the TLS connection to the partner,
  or on a connection whose url is `http`, which sends to the partner without TLS. A hop that verifies against the OS
  trust store (under `system` or `augment`, with no CA of its own) refuses at build. So does an `http`
  connection, or an ECH sidecar hop, whose trust anchor is that store, though it checks no CRL against the partner. So does a CA file holding a CA that does not
  chain to a self-signed root in that file; [CONFIGURATION.md](CONFIGURATION.md#tls--outbound-client-trust-anchors) says what it
  takes. Off, each hop keeps the leaf check.

A connection that names its **own** `tls_ca_file` always **wins verbatim**; a loopback (on-box) hop is
exempt (it needs no org-PKI anchor). The anchor **supplies which roots verify the peer** — it **never
disables verification** — so it composes with, and never weakens, the existing fail-closed refusals: a
`tls_verify=false` hop is still refused (an internal CA cannot silence it), and a plaintext hop is still
governed by the posture-keyed cleartext refusal (ADR 0092). It is **not** applied to the API server
context (`build_api_ssl_context`), which verifies **client** certs for opt-in mTLS (ADR 0083) — a
different trust role. With no `[tls]` block the built SSL context is byte-identical to before.

A connection's own `tls_ca_file` is checked as an inbound listener's CA is (vault BACKLOG #2371): an
optional `tls_ca_pin`, a refusal under `enforce` for a file another account could replace, and an
`auth.trust_anchor` row when the file changes. A refused CA fails only its own connection at start,
or at an operator start of that connection. It refuses a whole reload that builds or keeps that lane running ([ADR 0031](adr/0031-startup-connection-fault-isolation.md),
amended 2026-10-06). One gap remains. The hop reads the file again by path when it builds its
context, so a file swapped after the check would be trusted until that connection is built again.
A matching pin is no escape for a file whose permissions the engine cannot read.
[CONNECTIONS.md](CONNECTIONS.md#the-engine-checks-the-file-at-every-start-and-reload-tls_ca_pin)
states the checks once.

At least three settings name a CA that an engine hop dials with, and each takes the permission and
change checks too (vault BACKLOG #3188): `[tls].internal_ca_file`, `[alerts].email_tls_ca_file` and
`[logging].forward_tls_ca_file`. The engine checks each one at start and at every reload, but only
while its hop reads it. That means the internal CA under `augment` or `pinned`, the email CA while
an alert or security-notice sender verifies over TLS, and the syslog CA while logs are forwarded over
verified TLS. Under `enforce`, a file another account could replace, or one whose permissions the
engine cannot read, refuses the start or the reload. These settings take no pin.

**A trust-anchor file that holds a private key refuses** (BACKLOG #3745, a Manager decision to
refuse rather than warn). Every anchor the engine checks at start and reload takes it, the dialling
CAs above and a connection's own `tls_ca_file` included, and so do at least the SQL Server
`[store].ssl_root_cert` pin, a generic DATABASE connection's `odbc_params` `sslca` file and a Vault
hop's CA text. The PostgreSQL `[store].ssl_root_cert` takes it in `serve`'s settings check, at
least at start, reload and DR activation, after the store has opened with the file, as a paragraph
below says. Not covered: at least
the Vault CA files (`MEFOR_STORE_VAULT_CA_FILE`, `MEFOR_SECRETS_VAULT_CA_FILE`), which their hops
load by path with no such check. The check refuses a PEM label ending in `PRIVATE KEY` anywhere after the file's first
`-----BEGIN `, of any kind: plain, PKCS#8 encrypted, `RSA` or `EC`. A TLS load skips a key block and
trusts the certificate beside it, so before this a key passed every check and sat in a file the
engine treats as public trust material. The refusal names the setting, never the content. For an
anchor whose hop reads the file again by path, the swap gap above holds for a key too: a key
swapped in after the check reaches the hop unchecked, and a reload does not catch it for a
connection it does not read or rebuild. For a generic DATABASE connection's `sslca` the gap
is narrower but not closed: each new pool connection checks the file again first and refuses a
key it finds (vault BACKLOG #3090, step 7), but a key swapped in between that check's read and the
driver's own open of the file still reaches the hop, and a connection already open is not closed;
[CONNECTIONS.md](CONNECTIONS.md), Generic ODBC, says what that check leaves.

**The engine finds a swapped file at the next start or reload, not when a hop reads it.** Each hop
reads the file again by path, on its own schedule. The SMTP hop reads it at every send, so a file
swapped between reloads would be trusted by the next send. A connection that falls back to the
internal CA reads it when the connection is built, and the syslog forwarder reads it once, at start.
Those keep the old bytes until they are built again, and a reload writes a `changed` row but no
`restart_required` row for them. A changed syslog CA takes effect only at a restart.

**The SQL Server `[store].ssl_root_cert` pin is checked at the next start or reload too, but its
change check reads its baseline from, and writes its rows to, the store that pin secures, so it
cannot vouch for its own hop.** Item 11 of the
[trust anchors module](../messagefoundry/auth/trust_anchors.py) docstring says what a swapped pin
can hide, and which checks refuse there and which warn with an audited row instead.

**The PostgreSQL `[store].ssl_root_cert` CA is checked in `serve` too, at least at start, reload and
DR activation, but only after the store has opened with it** (vault BACKLOG #4203). It takes at
least the permission, path and change checks, the private-key refusal and a refusal of a file
larger than 16 MiB. Under `enforce`, a file or folder a broad principal can write, or one whose permissions the engine cannot read,
refuses the start, the reload or the DR activation. The store runs none of these
checks when it opens, so a start may already have trusted the file and sent the store login, and a
command that opens the store without this check does not check the file at all. Item 11 of
the same docstring says what else the check does not cover.

**What a reload's `restart_required` list covers (BACKLOG #3015).** An empty list in the reload
response says that no settings anchor with a recorded load changed in the engine process that
answered, including when none is configured. It does not say that no restart is needed. At least
these sit outside the list:

- the dialling settings CAs named above. Their hops load the file by path and record no fingerprint
  to compare with, so a changed one is never listed, and it can still need a restart or a rebuild
  of the connections that use it;
- another engine shard. A reload is per process with no fleet coordination (ADR 0073). An engine
  shard logs a changed anchor with a recorded load at least when a reload or a DR activation on it
  runs the settings check and every anchor passes. Only a reload's response carries the list;
- another cluster node, converging on the reload. It has no response to carry a list, and the
  `auth.trust_anchor` row names no node, so it says so only in its own log, and only once its
  convergence reload reaches this check.

**The hops built before that check take the same checks first (BACKLOG #3470).** At least four
are covered:

| Hop | When its CA is checked | What a refusal does |
|---|---|---|
| The `serve` syslog forwarder | Before the forwarder is built | Builds no forwarder and logs that forwarding is off. The audited check then refuses the start before any listener binds. It writes its rows when it can read the file. A start refused before the API lifespan writes no audit row for it. For at least this CA, such a start logs a WARNING with the refusal's reason; at least the exits `messagefoundry/auth/trust_anchors.py` module item 10 lists may log nothing |
| The `supervise` syslog forwarder | Before the forwarder is built | Refuses the start on stderr before any engine shard spawns, with no audit row: that process has no audited check |
| The `serve` alert notifier, when it sends email | Before the notifier is built, for the email CA or the internal CA it falls back to | Builds no email transport, and no alert is suppressed for it (module item 10 says how). The audited check then refuses the start. It writes its rows when it can read the file |
| The offline recovery commands' security notices | Before the SMTP hop is built | Drops the notice with a WARNING. The recovery goes on |

Under `warn`, each warns and goes on, as the start check does. A file that cannot be read refuses
at either setting. When `serve` defers a refusal to the audited check, some start work runs
first. At least the API TLS pair is minted or renewed, the store is created and migrated, and the
startup attestation runs. When the refused CA is the collector's, their log records reach stdout
and the log file but no collector.
Each hop still reads the file by path after its check, the gap the paragraph
above describes. The [trust anchors module](../messagefoundry/auth/trust_anchors.py), item 10,
holds the detail.

Two gaps stay open by decision. The internal CA is checked under `augment` or `pinned` even when
no hop reads it, because every hop is loopback or names its own `tls_ca_file`. The check runs
before any graph is loaded, so it cannot tell. A reload can also add a hop that reads the CA. It
errs toward refusing. And each check restates its hop's enable conditions rather than sharing one
predicate with the hop's builder, so the two could drift apart. Tests pin each check's conditions,
not the agreement.

### PHI data-plane integrity residuals — scope-outs (#190, ADR 0093)

BACKLOG #190 bundled three integrity residuals; #190 closes with **one built** and **two scoped out**:

- **Detached-JWS message signing — shipped (ADR 0018), scoped out.** A detached RFC 7515 JWS over the
  exact outbound body is already built (`transports/signing.py`, opt-in per REST/SOAP outbound). #190's
  ask was a *runbook decision* (does the exposure runbook mandate it), not new engine code. Every
  PHI-plane surface already carries integrity: outbound bodies (ADR 0018), the audit trail (the HMAC
  hash-chain), and data at rest (AES-256-GCM AEAD).
- **ECH (Encrypted Client Hello) for outbound SNI — buildable, deliberately not owned; accepted
  residual (12.1.5).** The destination hostname is visible in the outbound TLS ClientHello. CPython's
  stdlib `ssl` cannot hide it — ECH is an **OpenSSL 4.0** feature and the bundled OpenSSL 3.5.x
  exports no ECH symbols (CPython PR #135435 is still open) — but it **is** buildable off-stdlib (Go
  `crypto/tls`, rustls, sing-box), and one such terminating re-originator was written here and proven
  against a real ECH endpoint. So "infeasible" is **not** the reason and must not be offered as one.
  The reason is that it would hide nothing: a 2026-07-20 DoH probe found **no** partner endpoint
  publishing an `ECHConfig`. The engine therefore ships only the opt-in, fail-closed **routing** half
  (per-connection `ech_egress` / `ech_sidecar`, refused at least when the sidecar is non-loopback,
  carries a credential in its URL, is not listed in `[egress].allowed_ech_sidecar` (BACKLOG #5528),
  or is paired with `proxy_url` or `verify_tls = false`), and the re-originator was retired from the tree on 2026-08-10 rather than carried
  as a second language nothing builds, tests or pins. Evidence, the retrieval SHA and the re-score
  trigger: [ADR 0139](adr/0139-ech-egress-sidecar-sni-hiding-for-asvs-12-1-5-demand-gated.md);
  operator contract: [`samples/ech-sidecar/`](../samples/ech-sidecar/README.md). The residual is
  metadata only — which partner, how often — with at least these compensating conditions: on-prem, a
  trusted network segment, an operator-configured `[egress]`-allowlisted destination or, on the LDAPS
  hop, the operator-configured `[auth].ad_server`, and TLS still protecting the payload. That LDAPS
  host is not `[egress]`-gated. Since BACKLOG #6879, a bind to a hostname `ad_server` sends that
  name as cleartext SNI. The form sent, and the hosts that send none, such as an IP literal, are
  [`_sni_name`'s](../messagefoundry/auth/ldap_tls.py). Where the engine resolves the host through
  unencrypted DNS, an observer on that path already sees the name. An observer only on the
  engine-to-DC path learns it from SNI. On a TLS 1.2 handshake, whatever `ad_server` holds, the DC's
  certificate travels in cleartext and names the DC to that observer too. Re-open when a
  destination begins publishing an `ECHConfig`, or when CPython ships a first-class ECH API.

### In-use memory protection — best-effort partial + deployment requirement (13.3.3 / 11.7.1 / 11.7.2, #198)

The store cipher holds an unwrapped 32-byte DEK and transient plaintext PHI in process heap while it
runs bulk AES-256-GCM. #198 closes the **application-code-feasible** half and accepts the rest:

- **Built (best-effort partial).** Every key/plaintext buffer the cipher owns as a *mutable* `bytearray`
  — the unwrapped DEK, retired decrypt-only keys, and the `encrypt`/`decrypt` plaintext buffers — is
  best-effort `mlock`/`VirtualLock`-pinned (not paged to swap) and `memset`-zeroized the moment the AEAD
  has copied it ([store/crypto.py](../messagefoundry/store/crypto.py): `_lock_memory`/`_secure_zero`/
  `_install_key`). Both are fail-safe — a lock or wipe failure is swallowed, never raising, logging, or
  corrupting — and `mfenc:v1` ciphertext stays byte-identical. This is a **documented partial of ASVS
  13.3.3, not a full close.**
- **Accepted residual (application layer).** CPython **immutable** `str`/`bytes` have no wipe hook, so
  the caller plaintext, the returned marker (ciphertext-only), `cryptography`'s `decrypt()` output, the
  transient `bytes(dek)` copies its constructors consume, and **OpenSSL's internal `EVP` key copy** are
  **unreachable** to scrub. This residual is signed off in
  ASVS-L3-RISK-ACCEPTANCE-REGISTER.md theme 5 (owner as
  system + security owner), not hidden.
- **Deployment requirement (11.7.1).** Full in-use memory *encryption* (Intel TME/SGX/TDX, AMD SEV,
  confidential VMs) is a **host/hypervisor capability no pure-Python application library can provide**.
  It is carried as a **stated deployment requirement** — disabled/encrypted swap, restricted local
  admin, and a confidential-compute host where memory forensics is in scope (see
  [PHI.md §10](PHI.md#10-secure-deployment--operations-checklist)) — accepted via the same register
  entry rather than enforced by the engine.
- **11.7.2 is a recorded partial.** A Router and a Handler receive the decrypted message, and the
  engine never encrypts that body again while it is in memory.
  [ADR 0202](adr/0202-a-handler-receives-the-whole-decrypted-message-so-asvs-11-7-2-is-recorded-as-partial.md)
  records the decision and its one off-by-default exception. The store cipher encrypts PHI only as
  it writes it to the store, and only with a key set;
  [PHI.md §3, *Data minimization during processing*](PHI.md#data-minimization-during-processing-in-use-posture-asvs-1172)
  says what that does and does not cover. A PHI instance can still start keyless through the
  audited opt-out that `[security].allow_unencrypted_phi` sets. PHI.md §3, under *Fail-closed*,
  states the second flag that strict enforcement adds and the other settings involved.
  **CORRECTED 2026-10-10 (BACKLOG #1174):** the 11.7.1 bullet above ended *"11.7.2's
  encrypt-after-use guarantee is active only on a keyed instance (a key must be configured), which
  is already the case for any PHI-bearing deployment."* No such guarantee covers the body in memory,
  and the opt-out lets an instance carry PHI with no key.

### On vault_transit, a recorded attestation stands in for the AES-GCM count (BACKLOG #2337)

Under `[store].cipher_provider = "vault_transit"` the engine counts no AES-GCM encryptions. The
bound is the operator's rotation of the Transit data key, which must happen before any one key
version seals 2^32 values ([ADR 0138](adr/0138-transit-bulk-crypto-provider-dek-out-of-engine-heap-for-asvs-13-3-3-demand-gated.md),
amendments of 2026-09-28 and 2026-10-07). So the engine requires a record of who vouched for that
rotation, and when.

1. An operator runs `messagefoundry store attest-transit-bound --reason "<the rotation policy>"`
   on the host. It writes one row in the store: the Transit data-key name, the reason, the actor
   `cli:<OS user>` and the time. Its `store.transit_bound_attested` audit row commits in the same
   transaction, on all three backends.
2. At every start, `serve` compares that row with the key named by `MEFOR_STORE_TRANSIT_KEY`. With
   no row, or a row for another key name, it **refuses to start** under
   `[security].enforcement = enforce` and logs a warning under `warn`.
3. `messagefoundry store withdraw-transit-bound` deletes the row, with a
   `store.transit_bound_withdrawn` audit row in the same transaction. The next start under enforce
   refuses until a new attestation is recorded.

The record binds to the key **name**, and to nothing else. Rotating versions inside one key
keeps it, because that rotation is what the operator attested. Pointing the store at another key
name voids it. Pointing it at **another Vault, or another Transit mount, that holds a key with the
same name keeps it**, under the owner ruling of 2026-10-07. Whoever moves the store there must
withdraw and re-attest by hand if that key's rotation policy differs. Only the CLI writes the row:
there is no API endpoint and no permission for it, and no settings key stands in for it.
`GET /security/posture` reports it in `transit_bound_attestation`, with `gap` saying why it does not
count. `messagefoundry check` does not, because it reads configuration and never opens the store.

**The row is bound to its audit row, so DML on the table alone forges nothing.** The row stores the
sequence number and chain hash of the audit row its write appended. Every read checks that audit
row: it must exist, be the newest attest or withdraw row, name the same key, reason, actor and time,
carry the recorded hash, and verify under the audit key of its range. On `vault_transit` that key is
inside Transit, so a writer with database rights and no Transit access cannot seal a new one. A row
that fails any check counts as no attestation, and the start log and the posture say which check
failed. The check is Transit's own verify call on the stored MAC, at the key version it names,
so rotating the key, which is what the operator attests to, keeps the attestation. The audit chain
walk checks every row the same way, so a rotation does not read as a chain break either.

**A planted key version is a break at its row.** A writer can plant a version Transit does not
hold. Transit refuses it with HTTP 400 while it still answers under the latest version. The walk
then reports a break at that row and keeps going. A 400 not read as naming a version refusal,
such as a proxy's page in front of Vault, can read as a break at that row too, with a text saying
its cause is unknown (`AuditKeyVersionUnverifiedError`, vault BACKLOG #6707); ADR 0193's
2026-10-27 amendment, item 3, and 2026-11-11 amendment, item 4, say which replies and probe answers
do. `audit-verify` names the row and exits 1. With
`[integrity].audit_verify_on_start` on, the startup check also raises its `audit-chain` alert.
So is a row whose own request Transit refuses, such as one Vault answers with HTTP 413 past
`max_request_size`; ADR 0193's 2026-11-11 amendment, item 4, as its 2026-11-13 amendment, item
1, amends it, says how a refusal is told from the service failing. Other failures still stop the
walk as a check that could not run. Those include at least an outage, a dropped connection, and an
HTTP 408 or 504 on both asks of a row's verify, in the walk only.

**Retiring an old version of the audit key breaks the chain.** Transit's verify also refuses a
version below the key's `min_decryption_version`, or one trimmed away. Every audit row sealed under
that version then reads as a break, `audit-verify` exits 1, and the attestation counts as none. The
audit key is the data key unless `MEFOR_STORE_TRANSIT_AUDIT_KEY` is set to the name of a different
Transit key; set empty, or to the data key's own name, it is still the data key. So raising the data
key's `min_decryption_version` breaks the chain too; ADR 0193's 2026-11-11 amendment says which
floor applies and what that rests on. Rotating is safe; retiring is not. The break text names both
causes, a planted version and a retired one.

**What this check does not catch: a replay after a deleted withdraw row.** A writer can delete the
withdraw row and re-insert the old attestation row. This check does not see that. If other audit
rows follow the deleted one, the chain breaks, and `messagefoundry audit-verify` reports it. So does
the start-up walk, when `[integrity].audit_verify_on_start` is on. If the withdraw row was the
newest row, the rest of the chain still verifies. Only an external anchor taken after the withdraw
catches that cut: `audit-verify --expected-anchor`, or `[integrity].audit_anchor_file`, which the
engine reads only when `audit_verify_on_start` is on.

**What it does not do.** The engine still counts nothing on this path, so passing 2^32 on one key
version would still be silent. The record says that someone named took responsibility for the
rotation schedule. It does not check that the schedule exists or keeps up with the real encrypt
rate.

### Remote debugging of the engine process (PEP 768)

Python 3.14 lets another process run a script inside a running interpreter, if the operating
system lets that process write the target's memory. On a first deployment, code running as the
service account could be such a process. It would then run Python inside the engine, with
everything the engine holds.

The first control is a start refusal under `enforce`, which `[security].allow_remote_debugging`
lifts (vault BACKLOG #2700). Which commands make that refusal, and when it fires, are stated
in
[SECURITY-LOOSENING.md](SECURITY-LOOSENING.md#remote_debug_enabled-and-remote_debug_unguarded-the-interpreter-accepts-a-script-from-another-process).
Three further controls answer it, and they differ in strength:

- **The engine's Python children start with the interface off.** `messagefoundry/childenv.py` is
  the one place that says which children and how.
- **The shipped service launches start the engine with the interface off.** The Windows installer
  and the container image run the interpreter itself, with `-X disable-remote-debug`, and no
  longer the console-script launcher, which cannot pass an option
  ([the next section](#isolated-mode-and-start-up-code-of-the-engines-interpreter)).
- **The engine process refuses the script where the interface is still on.** A start through the
  console script, such as a developer's `messagefoundry serve`, leaves it on unless
  `PYTHON_DISABLE_REMOTE_DEBUG=1` is set. So the command line installs an audit hook as it
  starts, for every command (`messagefoundry/remotedebug.py`): the interface can be on in any
  command, and `serve` or `supervise` runs with it on wherever the start refusal does not stop
  it. The
  interpreter raises an event before it runs an injected script, the hook raises on it, and the
  interpreter drops the script. A refusal is logged. Under `serve` the engine also writes a
  `remote_debug_refused` audit row and raises an alert of that name (vault BACKLOG #2742).

The hook is the weakest of the three, so an engine that starts with the interface on reports it
as the loosening `remote_debug_enabled`. What the hook leaves open, what a refusal records, where
the entry is reported, which starts report it and how to clear it are stated once, in
[SECURITY-LOOSENING.md](SECURITY-LOOSENING.md#remote_debug_enabled-and-remote_debug_unguarded-the-interpreter-accepts-a-script-from-another-process).

### Isolated mode and start-up code of the engine's interpreter

Two things put code inside a Python process before its first line runs: the `PYTHON*`
environment variables, and the interpreter's start-up code (a `.pth` line that begins with
`import`, and a `sitecustomize` module). On a first deployment either would run inside the
engine, with everything the engine holds.

Three controls answer it:

- **The shipped service launches are isolated.** The Windows installer registers the install's
  `python.exe` with `-I -X disable-remote-debug -m messagefoundry serve ...`, and the container
  image's entry point is the same command with `-u -B` added. What the options do is stated once,
  in [SERVICE.md](SERVICE.md#the-service-launch). `tests/test_isolated_launch.py` holds both
  launches to one list of options, and each smoke leg reads the flags off the running engine.
- **`serve` and `supervise` inventory the start-up code** (`messagefoundry/startupcode.py`).
  Isolated mode does not stop it. Under `[security].enforcement = "enforce"` they refuse to start
  on a file no installed package records. This is detection: start-up code runs before the check.
- **The directories start-up code is read from should not be writable by the service account.**
  That is the prevention, and it is a deployment requirement the engine checks and reports. The
  container image meets it: its virtual environment is owned by root and the engine runs as
  another user.

What each control leaves open, what counts as expected start-up code, which entries a development
start reports and how to clear each are stated once, in
[SECURITY-LOOSENING.md](SECURITY-LOOSENING.md#interpreter_not_isolated-startup_code_unexpected-and-startup_directory_writable-what-runs-in-the-interpreter-before-the-engine-does).

**The engine's Python children repeat its isolation.** The sandbox worker and each engine shard
start with `-P -X disable-remote-debug`, after the engine's own `-I`, or its `-E` and `-s`
(`messagefoundry/childenv.py`, vault BACKLOG #2701). Under the shipped service launch they are
isolated, so a `PYTHONPATH` in the service's environment reaches neither the engine nor a child.
An engine that reads the `PYTHON*` variables, such as `messagefoundry serve` from a prompt, hands
its children the same variables by name, and the absolute `PYTHONPATH` entries it imports from
itself. That is a stated limit: a child gets no `PYTHONPATH` entry its parent lacks, so the
start-up code inventory searches the engine's own import path and covers the children's with it.

### HIPAA §164.312 alignment

- **Unique user identification** (required) — every user is a distinct account; no shared logins.
- **Person/entity authentication** (required) — local argon2id; directory accounts by Kerberos or OIDC; lockout on brute force.
- **Audit controls** (required) — durable, user-attributed audit trail (append-only via the store API).
- **Automatic logoff** (addressable) — idle + absolute session timeouts.
- **Emergency access** (required) — **not applicable to this component.** Break-glass exists so a
  clinician can reach a *patient's record* when normal authorisation would refuse it. This engine
  holds no point-of-care record: it routes and transforms messages in transit, and the record of
  authority lives in the systems on either side, which is where an emergency-access path belongs.
  `messagefoundry provision-admin` is **not** a patient-record break-glass either. It is a
  host-gated way to regain *administrative* access to the engine: it creates a local
  Administrator, and refuses once an enabled local one with a usable password exists. It also
  runs during a directory or identity-provider outage (see
  [Provisioning the first administrator](#provisioning-the-first-administrator-asvs-632) and
  *Keep a local Administrator*).

---

## Private-key passphrase wraps (ASVS 11.4.4, BACKLOG #1352)

Decrypting a passphrase-protected key file derives a key from a password, so the engine holds that
derivation to ASVS Appendix C (owner ruling R1 of 2026-09-24). At every private-key loader it reads
the wrap first and refuses a weak one: the TLS listeners and client hops, outbound signing and the
SMART assertion, the DIRECT signing key, `cert import`, the SFTP key, and a database driver's
`sslkey`. Refusal is the default and has no setting. Weak wraps include legacy `Proc-Type` PEM
(MD5), SHA-1-based derivations, PBKDF2 under 600,000 iterations over HMAC-SHA-256 (the common tools
write 2048), and a PKCS#12 MAC keyed by the PKCS#12 KDF rather than PBMAC1, whether or not the
bundle's bags are encrypted. An encrypted key with
no passphrase is refused before any library can prompt at a terminal. SSH keys cannot reach an
approved derivation, so the SFTP connector takes only an unencrypted key.

What passes, what is refused and the re-wrap commands are stated once, in
[CONNECTIONS.md, *Encrypted private keys must meet the wrap floor*](CONNECTIONS.md#encrypted-private-keys-must-meet-the-wrap-floor).

## Web console sign-in

The browser web console (`/ui`) shows a sign-in page when the engine requires auth. Its one form
takes a **local** username and password, plus an optional **authenticator code** field shown to every
caller. A local account with TOTP enrolled can send the password and a TOTP code in one request.
That is the **combined sign-in** (ADR 0197), and the sign-in lock does not refuse it. It takes a
TOTP code only, never a recovery code. Left blank, the sign-in asks for the second factor on the
next page; on any other account a code changes nothing. Windows SSO and OIDC appear as links when each is available,
and there is no Active Directory password form, because that sign-in is retired (see *Browser AD
login (L5b)* above). The console holds the session in a cookie, gates UI actions by permission, exposes a
**Users** admin page to `users:manage` holders, and offers **Sign out** (clears the session). The
former PySide6 desktop console was retired (BACKLOG #103).

---

## Configuration

The engine-API authentication knobs live in three sections of `messagefoundry.toml`, not one; HTTP
intake authentication is set per connection instead (`intake_auth`). Most are in `[auth]`. `[security]` holds at least the MFA requirement
and its scope (`require_mfa`, `require_mfa_scope`, rejected under `[auth]`), the session timeouts, the
console switch and the network allow-list. `[api]` holds the TLS settings and the mTLS identity map
(`tls_client_cert_identities`). The AD bind password should come from `MEFOR_AUTH_AD_BIND_PASSWORD` or a
`[secrets]` reference (`ad_bind_password_secret`). A value in the file is still accepted, with a
WARNING at load naming the key. See
[CONFIGURATION.md](CONFIGURATION.md).

## Supply-chain & CI security

Automated security scanning runs in CI ([`.github/workflows/security.yml`](../.github/workflows/security.yml)),
so the enforced set lives there rather than in the per-author `messagefoundry check` gate. Read that
workflow for what each job does and whether it blocks;
[`.github/required-contexts.txt`](../.github/required-contexts.txt) is the authority on which checks
branch protection requires. At least these run:

- **pip-audit** — audits the **committed lockfile** (`requirements.lock`) for known-CVE dependencies,
  so the audit is reproducible rather than auditing a fresh latest-resolve.
- **bandit** — Python SAST over `messagefoundry/`.
- **gitleaks** — the secret scan, in the job named `gitleaks (secret scan)`. Its step is *Scan the ref
  under test for secrets*, and that step's comment states the scan's scope and the reason for it. Read
  it there; this page does not restate it. A `gitleaks` hook in
  [`.pre-commit-config.yaml`](../.pre-commit-config.yaml) runs the same tool before a commit. That hook
  is a local aid, not a second gate: a fresh clone lacks it until `pre-commit install` runs, and
  `git commit --no-verify` skips it.
- **SBOMs** — CycloneDX bills of materials for the Python engine, the VS Code extension, and the
  container image, kept as build artifacts, so "are we exposed to CVE-X?" is answerable from a recorded
  bill of materials rather than a fresh resolve. Advisory, and generated on a cron rather than per pull
  request. How they are built, scored, and used: [SUPPLY-CHAIN.md](SUPPLY-CHAIN.md) and
  [ADR 0149](adr/0149-multi-ecosystem-sbom-vex-and-sbom-quality-gate.md).
- **Dependabot** (`.github/dependabot.yml`) — weekly PRs for `pip` and `github-actions` updates.
- A private vulnerability-disclosure policy lives at [`.github/SECURITY.md`](../.github/SECURITY.md).

**CodeQL** runs from [`.github/workflows/codeql.yml`](../.github/workflows/codeql.yml). This repository
is public, so CodeQL is free here and needs no GitHub Advanced Security licence. GitHub's own **secret
scanning** and push protection are repository settings rather than files in the tree. Read the settings
for their current state; this page does not track them.

**What this section used to say, named so a reader who believed it can recognise the shape.** Until
2026-09-07 it filed the gitleaks and SBOM jobs under "Planned CI additions", called pip-audit and bandit
advisory, and told the reader to turn CodeQL on through Advanced Security. Every job it named was already
built, and pip-audit and bandit had stopped being advisory. The gitleaks entry also said the scan was kept
in CI "rather than a per-author pre-commit hook", while that hook sat pinned in the same tree, and it
described the scan as covering the full git history, which BACKLOG #1479 changed. Corrected under
BACKLOG #1485.

### Dependency lockfile (DEP-1)

`pyproject.toml` carries mostly lower-bound (`>=`) ranges. Some carry an upper bound too. At least
uvicorn and websockets are pinned exactly, because the protocol header floor depends on the
versions it was measured on. The comment beside each pin in `pyproject.toml` gives the full reason
(BACKLOG #1120). The **pinned, hashed** resolution lives in
**`uv.lock`** (the source of truth) and its exported view **`requirements.lock`** (cross-platform,
with per-package hashes), both committed. CI verifies they're in sync (`uv lock --check` + an export
`diff`) and audits `requirements.lock`. Refresh after any dependency change:

```
uv lock                                                              # update uv.lock from pyproject
uv export --all-extras --no-emit-project --format requirements.txt -o requirements.lock
```

For a fully reproducible, tamper-resistant install, `pip install --require-hashes -r requirements.lock`
(the SQL Server extra also needs the OS-level Microsoft ODBC Driver 18, which isn't pip-installable).
Before installing the engine wheel itself, **verify its release provenance** (`gh attestation verify`
SLSA + the Sigstore identity check) per [INSTALL-GUIDE.md](INSTALL-GUIDE.md#verify-the-release-before-you-install-supply-chain-integrity)
— hash-pinning proves bytes-match-lockfile, not who built the artifact.

### Nothing on the server refuses a push by content, so the private-docs guard is client-side and bypassable

Do not rely on the push guard. It is the only thing that can refuse a push carrying the
maintainer-internal `docs/security/` corpus to this public remote. It runs on the client,
`git push --no-verify` skips it, and a fresh clone does not have it at all. The owner accepted that
posture on 2026-09-03 (BACKLOG #1056). It is recorded here so that no later document describes the
arrangement as stronger than it is.

**GitHub offers this repository no content-based push control.** That was measured on 2026-08-05,
not inferred. A `file_path_restriction` push ruleset for `docs/security/**` is refused:

```
gh api -X POST repos/MEFORORG/MessageFoundry/rulesets -f name='block-private-docs' \
  -f target='push' -f enforcement='active' \
  -f 'rules[][type]=file_path_restriction' \
  -f 'rules[][parameters][restricted_file_paths][]=docs/security/**'
-> 422  "Source public repos cannot have push rules"
```

`enforce_admins` is not a substitute, whether or not it is enabled. It governs protected branches, so
it never sees an ordinary feature branch, and a feature branch is the ref a leak rides on. It is a
separate control with its own merits, and it does not answer this question. Read branch protection
directly if you need its current state; this document does not track it.

**What stands, and where each layer stops.** Read this as a floor rather than a full list. At least
these limits hold, and a reader should assume there are others:

- **Prevention runs on the client only.** `scripts/hooks/push_guard.py` refuses a pushed tip tree
  that carries `docs/security`, on every ref it is offered, branches and tags alike. A clone or
  worktree where `scripts/coord/install-git-hooks.ps1` has never run does not have it. It reads the
  tip tree, so it is not a history check, and it matches paths, not content. Its own module
  docstring lists the ways it is skipped or fails open. A client hook is advisory by construction:
  treat it as a way to catch your own mistake, never as a boundary.
- **Commit-time coverage is partial.** `scripts/security/scan_forbidden.py` refuses a *staged* file
  under `docs/security`. It does not see the vector that matters, where those files arrive inside a
  commit **tree** taken from another ref and never pass through the index.
- **Detection runs after the push.** `.github/workflows/branch-leak-scan.yml` scans every branch
  push. It exists because the `forbidden-content` job in `security.yml` triggers on pull requests,
  on merge-queue entries and on a daily cron (read that workflow's `on:` block for the live set), so
  a branch pushed with no pull request is scanned by none of them. On a public repository the
  content is public the instant the push completes, so this layer reports a leak and cannot prevent
  one.
- **A pull request's description is scanned for record content, after it is public.**
  `.github/workflows/pr-body-leak-scan.yml` runs `scan_forbidden.py --pr-body-event` when a pull
  request is opened, edited, reopened or pushed (BACKLOG #3364). It flags a requirement identifier
  beside its verdict, its gap, or a code path, in the phrasings it was measured against; a green run
  means none of those was found, not that the body states no record content. It reads nothing else:
  not titles, comments or commit messages, and not the bodies of pull requests left unedited since
  it landed. That workflow's header names at least two limits: a run it never starts, and a run that
  uses the pull request's own copy of the detector. It is not a
  required context. Like the branch scan, it tells an author to edit; it cannot unpublish.

**What to do with this.** If you keep the private corpus beside this checkout, run
`scripts/coord/install-git-hooks.ps1` in every clone and worktree, and never reach for `--no-verify`
here. If you are assessing the repository, score the arrangement as detection with a client-side
aid, not as prevention. A leak is found by a scan minutes later, by which time the content is
already public, so the response is deleting the ref and assessing exposure, which limits reach
rather than undoing publication.

## Not yet built (deliberate follow-ups)

The remaining `code:edit` / `config:validate` / `service:configure` endpoints those permissions will
gate. (**OIDC federation is now built** — see "Federated sign-in" under *Local vs Active Directory* — and **custom roles shipped**
in 0.2.10; both were listed here after the fact.) **Transport TLS is built** — API/WS (WP-13a), the reverse-proxy / forwarded-header path (WP-15), and MLLP-over-TLS (WP-13b, per-connection `tls`/`tls_*`), per [ADR 0002](adr/0002-phase2-transport-security-and-strong-auth.md) (*Accepted*). The §0 **exposed-gate is enforced**. The API rule is stated once under [Enforcement model](#enforcement-model). A non-loopback *plaintext* MLLP bind is refused at startup, and `serve --allow-insecure-bind` relaxes that only under `[security].enforcement = warn`. ADR-0002 **MFA (WP-14) is now built** — native TOTP and passkeys for every account, directory ones included (see "Multi-factor authentication" above). The **DICOM C-STORE SCP inbound** (ADR 0025 Phase 1) carries the same posture: it accepts only allowlisted calling AE titles + peer IPs, supports **DICOM-over-TLS**, and a non-loopback bind is refused unless explicitly overridden. **Outbound egress auth** for the FHIR/REST connector is built as a **SMART Backend Services token provider** (ADR 0024) — OAuth2 `client_credentials` with a signed-JWT (RS384/ES384) client assertion (extending the ADR 0018 signing core, no new dependency), opted in per connection via `with_smart_backend()`; it mints a per-request bearer and re-mints on `401`, and the token endpoint is gated by `[egress].allowed_http`. It is **client-only** — no App Launch flow and no authorization-server facade. **SMART trust boundary (BACKLOG #204, ASVS 10.4.16):** the engine *presents* a `private_key_jwt` client assertion (RFC 7523) to the token endpoint, but *enforcing* that method — validating the assertion signature/audience/expiry, refusing a weaker `client_secret_post`/`client_secret_basic` for this client, and replay-protecting the `jti` — is the **authorization server's responsibility**, a boundary the client engine does not and cannot police. MessageFoundry assumes an AS that mandates private_key_jwt for Backend Services clients; an AS that *also* accepts a weaker authentication method is an AS-side misconfiguration, not a client-engine defect. (Encryption at rest, audit hash-chaining,
**per-channel RBAC** — including the web console scope editor and AD-group→scope mapping — and the
**committed dependency lockfile** are now built; see [PHI.md §3](PHI.md#3-encryption-at-rest),
*Audit*, the per-channel-scoping note, and *Dependency lockfile (DEP-1)* above.)
