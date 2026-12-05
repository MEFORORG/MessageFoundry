# MessageFoundry — A Mental Model of the Project

*Open-source healthcare integration engine · Python · v0.3.2 · prepared 2026-06-18, revised 2026-07-30*

This document is an orientation map, not a manual. It builds the **mental model** you need to reason about MessageFoundry: what it is, the four building blocks, how a message flows, the invariants you must not break, and where everything lives. Read it top to bottom once; afterwards the codebase and CLAUDE.md will make sense.

## 1. What it is, in one breath

MessageFoundry is an **open-source, Python** integration engine for healthcare — a modern alternative to legacy interface engines like Mirth and Corepoint. It receives, routes, transforms, and validates clinical/business messages between systems. It handles **HL7 v2.x by default** and is payload-agnostic for other formats (JSON, XML/SOAP, X12 EDI, DB records).

What sets it apart: **you can set it up visually** — guided wizards scaffold connections and routes, validate your config as you save, and let you test against sample messages — **or write the routing and handling in plain Python** when you want full control. Either way the logic is ordinary Python you own and version-control — not a legacy engine’s embedded scripting language, and not a locked-in low/no-code GUI. Connection setup in particular can be pure data (a TOML file edited by hand or in a VS Code GUI). *Python is the power tool, not the price of entry.*

> **The pitch in one line:** *The best of the legacy interface engines — their proven reliability, deep connector catalogs, and battle-tested handling of HL7 v2 plus JSON, X12, and other formats — with none of the lock-in: configuration you own and version-control (set up with guided wizards or in Python), a durable, broker-free queue (SQLite by default, or Postgres/SQL Server), and auth, RBAC, audit, and encryption-at-rest built in rather than bolted on.*

**Stack:** a built-in tolerant HL7 parser (ADR 0054) + hl7apy (strict validation), FastAPI/uvicorn (localhost engine API), SQLite/aiosqlite (message store; Postgres & SQL Server also supported), a browser web console (`/ui`, `messagefoundry_webconsole`) as the operator UI, and PySide6 (the standalone test harness). Python 3.14+, asyncio core.

## 2. The core model: a graph of four building blocks

There is **no “channel” object**. Where a legacy engine gives you a single “channel” that bundles a source, filters, transformers, and destinations, MessageFoundry has **no such bundling element**. The configuration is a **graph wired by name** — a set of nodes connected by edges, like boxes joined by arrows in a flowchart. The nodes are the Connections, Routers, and Handlers; the edges are the by-name links between them: inbound Connections name a Router; Routers name Handlers; Handlers send to outbound Connections. (“Channel” and “route” are fine as casual prose for a wired path — there’s just no built element that constructs one.)

| **Building block** | **What it is** | **Authored as** | **Lives in** |
|----|----|----|----|
| **Connection** | An endpoint that receives (inbound) or sends (outbound) messages — MLLP, file, TCP, HTTP/REST, SOAP, database, SFTP/FTP. Every message in or out is counted and logged. | inbound() / outbound() factory, or connections.toml | transports/ |
| **Router** | A pure Python function bound to ONE inbound. Sees every received message; returns the name(s) of Handler(s) to forward to. May filter (return none). | @router function | config modules |
| **Handler** | A pure Python function taking a message from a Router: filter → transform → return Send(s) to one or more outbound Connections. | @handler function returning Send | config modules |
| **Message store** | Durable persistence + the staged queue for received/processed/errored messages. SQLite (WAL) by default; Postgres & SQL Server for production. | *(infrastructure)* | store/ |

**The wiring, drawn:**

```
inbound Connection ──names──► Router ──names──► Handler ──Send──► outbound Connection
   (MLLP :2600)              (@router)         (@handler)          (MLLP host:port)

         every hop is by NAME; the whole config is a flat, by-name graph —
         not a nested 'channel' that owns its pieces.
```

### Why “wired by name,” and why it’s a graph

“Wired by name” means the links between pieces are just **strings, resolved when the config loads**:

- An inbound names its Router (router="acme_adt_router").

- A Router returns its Handlers’ names (\["acme_adt_handler"\]).

- A Handler returns Send("OB_ACME_ADT", msg) naming an outbound.

No piece holds a direct reference to another — the loader looks each name up and assembles them into a Registry the engine runs. The shape that falls out is a **graph**: nodes (Connections, Routers, Handlers) joined by named edges, with fan-out (one Router → many Handlers) and fan-in (many Handlers → one outbound) for free.

**That’s not just bookkeeping — the by-name graph is what makes this project’s goals reachable:**

- **Reuse instead of duplication.** Define a destination, a shared transform, or a router once and reference it from anywhere. A bundled “channel” would force you to copy a shared transform or destination into every channel that needs it (the exact pain ADR 0007 calls out); a name graph just adds an edge.

- **Each node is small, independent, and testable.** A Router or Handler is a tiny pure function with a contract — message in → names/Sends out. You can write, test, and reason about one without loading the rest, which is what lets people (and AI agents) build different parts in parallel without colliding (the modularity standard, §10).

- **Names let code and data mix.** Because an edge is a name resolved at load, a Connection can come from Python or be desugared from connections.toml through the same factories into the same Registry — identical either way. *(Desugaring here means translating a convenient, readable shorthand — “syntactic sugar” — into the fuller, equivalent form the runtime actually works with. The term comes from that metaphor: sugar makes something easier to consume, and desugaring strips it away to reveal the raw mechanics. So a TOML connection entry is sugar that the loader rewrites into the same factory calls you’d have written in Python.)* A wizard or the VS Code GUI can add or rewire a connection by name without touching router/handler code.

- **The graph maps straight onto the runtime.** Each node becomes its own supervised asyncio worker, and the edges are the staged-queue handoffs (ingress → routed → outbound, §5). A slow or failing node doesn’t block its siblings; you restart or scale one node, not a monolith.

- **It’s checkable and drawable.** Because the wiring is just names, the loader catches mistakes loudly at load / check time — an unknown router, a dangling handler, a duplicate name or port are errors, not silent surprises — and tooling can render the whole wiring graph (docs/architecture-diagram.md).

- **Rewiring is a one-line change.** Add a second destination with one more Send (or one outbound + edge); reroute a feed by changing a name. No “channel” surgery, and every change is a small version-controlled diff.

> **Mental model:** picture the config as a wiring diagram, not a stack of self-contained channels. The boxes (Connections / Routers / Handlers) are each defined once; the arrows are names. To understand a feed, follow the names; to change it, change an arrow.

### The simplest real route (from samples/config)

Receive ACME ADT over MLLP and forward it to an environment-specific downstream. This is a complete, runnable MessageFoundry config module:

```python
from messagefoundry import MLLP, Send, env, handler, inbound, outbound, router

inbound("IB_ACME_ADT", MLLP(port=2600), router="acme_adt_router")
outbound("OB_ACME_ADT", MLLP(host=env("acme_adt_host"), port=env("acme_adt_port", cast=int)))

@router("acme_adt_router")
def route(msg):
    return ["acme_adt_handler"]        # decide where it goes

@handler("acme_adt_handler")
def handle(msg):
    # filter / transform here
    return Send("OB_ACME_ADT", msg)    # deliver to the outbound
```

Note env(): the downstream peer differs per environment, so it’s resolved from environments/\<env\>.toml at load — the **same module runs unchanged in dev, staging, and prod**. Naming convention is \[TYPE\]\_\[PARTNER\]\_\[MESSAGE\] — e.g. IB_ACME_ADT (inbound) / OB_ACME_ADT (outbound).

## 3. The architecture: engine-as-library + web-console-over-API

This is a **client/server split, not a monolithic GUI app**. Internalize these two halves and the directory layout falls into place:

- **Engine** — a headless asyncio service (FastAPI/uvicorn). It owns the store and supervises one runner per inbound connection. **No GUI imports** — it is testable headless and runnable as a Windows service.

- **Web console** — the operator UI, a browser SPA the engine serves same-origin at `/ui` (`messagefoundry_webconsole`, mounted in-process — ADR 0065). It talks to the engine ONLY over the localhost HTTP/WebSocket API, never importing the engine or touching the DB directly. It is the **sole operator console** — the former PySide6 desktop console was retired (BACKLOG #103); PySide6 now backs only the standalone test harness.

> **Dependency direction (one-way — never violate):** pipeline / transports / parsing / store / config never import api. The API depends on the engine; the clients (web console, harness) depend on the API. One carve-out: parsing/ is a pure HL7 library a client may import for client-side rendering (e.g. the harness's Parse Tree view). Importing any other engine package from a client is forbidden. [`tests/test_dependency_boundaries.py`](../tests/test_dependency_boundaries.py) statically enforces this for direct imports of `config`, `pipeline`, `store` and `transports`, excusing only the paths its `_CLIENT_ALLOWED` names, each for just the packages its entry lists.

Why it matters: the deployment split (in-process / local daemon / remote host) becomes a **config choice, not an architectural fork**. The same API path serves all three. The database holds runtime state and messages only — **never configuration.**

### What this split buys you

Splitting a headless library from its clients, with a single API contract between them, isn’t architectural purity for its own sake — it pays off in concrete ways:

- **One contract, any number of clients.** The HTTP/WebSocket API (api/app.py) is the engine’s only external surface, so anything can drive it — the browser web console (`/ui`), the VS Code extension (stage/promote), the messagefoundry CLI, the PySide6 test harness, your own scripts, a monitoring system. You’re never locked to one UI: the API is the product boundary, and a new front-end is a new client, not new engine code.

- **One code path for every deployment shape.** Embed the engine in your own Python app (import it), run it headless as a Windows service, or point a browser at a local daemon’s `/ui` — and, later, at a remote host over TLS. The deployment split is a config choice, not a fork: no hand-rolled IPC to maintain, and no “embedded vs server” editions to keep in sync.

- **Headless means testable, automatable, and serviceable.** Because no engine package imports the GUI, the whole engine runs with no display — in CI, in a container, as an unattended service with nobody logged in. The GUI can never become a hidden runtime dependency, and message flow never depends on a window being open.

- **The security boundary is explicit and unbypassable.** Authentication, RBAC, audit, and TLS all live at the one API choke point. The console has no privileged backdoor — it authenticates and is authorized like any other client, and every PHI access is audited with the acting user. Because the console can’t import the engine or touch the DB (the one-way dependency rule above), there is simply no path to bypass that boundary, by accident or by design. A monolithic GUI would hold in-process access to PHI with no enforceable line.

- **Engine and console are developed independently.** The contract decouples them: the engine and the web console can be built and tested by different people (or agents) as long as the API holds — each keeps its own internal model without imposing it on the other (the modularity standard, §10). The web console even builds as a separate wheel the engine mounts. Releases are not independent: the console is released with every engine release, at the engine's version ([WEBCONSOLE-PACKAGE.md](WEBCONSOLE-PACKAGE.md)).

- **Clients attach and detach freely.** Reload the web console without touching the engine (and vice versa); run several observers against one engine; receive live push updates over the WebSocket stats feed (WS /ws/stats) — all without interrupting message flow.

> **Mental model:** the engine is a service with a published contract, and every UI — including the operator web console — is just a client of it. That single boundary is where reliability (headless, testable), security (auth / RBAC / audit in one place), and flexibility (embed / daemon / remote) all come from.

### Configuration lives in files, not the database

That last point is a deliberate choice with real consequences, so it’s worth expanding. A deployment is two cleanly separated things — and configuration is never one of the database’s jobs:

|  | **Configuration (files)** | **Data (the store)** |
|----|----|----|
| **Where it lives** | An org-owned, version-controlled **config repo** (the --config dir), plus a per-instance messagefoundry.toml and MEFOR\_\* env vars for operational settings. | The **store** — SQLite, PostgreSQL, or SQL Server. |
| **What it holds** | The message graph and operational settings: Connections / Routers / Handlers, connections.toml, code sets, and environments/\<env\>.toml — what connects to what, and how messages route and transform. | Mutable runtime state *only*: received/processed messages, the queue’s stage rows, audit, and delivery bookkeeping. |

The database never holds configuration; the config repo never holds PHI or secrets — secrets come from MEFOR\_\* environment variables, injected per instance.

**Why that’s the safer, better design:**

- **Every change is reviewable, attributable, and reversible.** Config is text, so it lives in git: each change is a diff with an author and full history, and rolling back is one command. Engines that keep their channels inside the database leave you an opaque blob that’s hard to diff, review, or revert — and that drifts silently between environments.

- **A data-layer breach can’t become a logic-layer breach.** Routers and Handlers are executable Python. If that lived in the DB, anyone who could write to it — via SQL injection, stolen credentials, or a rogue admin — could inject code the engine would then run: a direct path to PHI exfiltration or silent misrouting. Because logic only reaches production through a reviewed pipeline (PR review, the messagefoundry check gate, a signed pinned wheel — ADR 0017), the database is never a source of executable logic. Reading or even compromising the store exposes data (already encrypted at rest, RBAC-gated, and audited) but cannot change what the engine does.

- **State and logic have independent blast radius and restore paths.** Restore or corrupt the database and you haven’t touched routing; promote new config and you haven’t touched a single stored message. Disaster recovery is two clean, independent operations: redeploy config from git, restore data from a DB backup.

- **One source of truth, identical across environments.** The same modules run unchanged everywhere; only environments/\<env\>.toml differs (dev vs prod peers and hosts). Git is the source of truth — no “someone changed it in the prod GUI, and now staging ≠ prod” drift.

> **Mental model:** treat the database as disposable state you could rebuild, and the config repo as the source of truth you deploy. Configuration is code — reviewed, versioned, and deliberately kept outside the data store — which is what keeps the engine auditable and stops a breach of the data layer from rewriting the integration logic.

## 4. The tools: what’s in the box

MessageFoundry isn’t one program — it’s a small toolkit arranged around the engine and its API (§3). Each tool is its own process you run separately, and every UI is just a client of the engine’s localhost API. Here is the whole set:

| **Tool** | **How you run it** | **What it’s for** |
|----|----|----|
| **Engine service** | messagefoundry serve *(as a Windows service via NSSM)* | The headless runtime: owns the store, runs the Connection/Router/Handler graph through the staged queue, and exposes the localhost HTTP/WebSocket API. Everything else talks to this. |
| **Command-line tool** | messagefoundry \<cmd\> | One binary, many jobs: serve, init (scaffold a config repo), validate / graph / dryrun / check (the commit/CI gate), connection (edit connections.toml), generate (synthetic HL7), plus key/audit security ops. The introspection commands touch no network — git hooks and the VS Code extension shell them. |
| **Admin & monitoring web console** | browse to the engine's `/ui` (`[api].serve_ui`; `messagefoundry-webconsole` wheel) | The operator GUI, in the browser: connection dashboard, message browser with per-message disposition + delivery/audit trail, HL7 parse-tree viewer, dead-letter queue with replay, and user/session/MFA management. A pure API client — it never touches the DB. (The former PySide6 desktop console was retired — BACKLOG #103.) |
| **VS Code configuration extension** | the ide/ extension (open in VS Code, press F5) | The authoring surface: a New Route Wizard, validate-on-save, a Test Bench that dry-runs .hl7 files with before/after diffs, Stage → Promote to a running engine, and an HL7-aware @messagefoundry AI chat participant. Shells the CLI’s introspection commands. |
| **Test harness** | python -m harness *(standalone PySide6)* | Exercises a running engine with synthetic, PHI-free traffic: Send / Receive / File / Compose / Monitor tabs (inject ACK faults, malformed messages, delivery failures), headless CI scenarios that assert dispositions, and a separate asyncio load-testing engine with tunable profiles (warmup → ramp → soak) and an SLO report. |
| **Tee relay** | python -m tee *(standalone; no engine imports)* | A migration de-risking tool: sit in front of a legacy engine and a shadow MessageFoundry, ACK on receipt, and forward the same bytes to both so you can compare output before cutover (rollback = stop the relay). *Test/synthetic data only — not PHI-hardened.* |

> **The throughline:** the engine is the only long-running service and the only thing that touches the store. The web console (in a browser), the extension, and the harness drive or observe it over the one API; the tee relay sits in front of it. That’s the “one contract, many clients” split from §3, made concrete.

## 5. How a message flows: the staged pipeline

The store is a **generic staged queue** with a stage discriminator, and it runs on the database you choose: **SQLite in WAL mode by default** — a single file, nothing to install — or **PostgreSQL or Microsoft SQL Server** for a production server database. A received message moves through three persisted stages, each drained by its own asyncio worker (ADR 0001):

| **Stage** | **Row meaning** | **Produced by** | **Drained by** |
|----|----|----|----|
| ingress | The raw message, committed before the ACK. | listener *(decode/parse/validate, sync)* | router worker *(1 per inbound)* |
| routed | One row per Handler the Router selected — carries the raw, awaiting transform. | router worker runs route_only | transform worker *(1 per inbound)* |
| outbound | One row per destination, ready to deliver. | transform worker runs transform_one | delivery worker *(1 per outbound)* |

The point of splitting routing from transform: a slow or failing transform can **no longer block routing**, and a slow/hung router or transform can no longer stall intake — or each other. Each outbound drains independently, so a slow destination never blocks its siblings.

### The reliability invariant (do not break)

> **At-least-once, broker-free:** The transactional staged queue (SQLite in WAL mode, or PostgreSQL / SQL Server) gives at-least-once delivery, retries, replay, and dead-lettering WITHOUT a separate message broker. The inbound is ACKed only after the raw message is durably committed to the ingress stage (ACK-on-receipt). Every stage handoff (ingress→routed, routed→outbound) is a single committed transaction: claim → produce next-stage rows → complete this stage. A crash before commit rolls back and re-runs; each handoff is idempotent — meaning safe to repeat: re-running it lands the same result with no extra effect.
>
> **Therefore — purity is mandatory:** Because a re-run must re-derive identical output, Routers and Transforms MUST be pure (message in → message out, no external side effects), and outbound connections must be idempotent. The sanctioned exception is a Handler making a live, **read-only** lookup for enrichment/gating — either db_lookup(connection, statement, params) against a database (ADR 0010, gated by \[egress\].allowed_db) or fhir_lookup(connection, query) against a FHIR API (ADR 0043, gated by \[egress\].allowed_http, GET-only). Its result may differ per pass, accepted by design. Both run off the event loop and are unavailable to a Router or in dry-run (they raise).

### “At-least-once” does not mean routine duplicates

“At-least-once” is precise engineering vocabulary, and for an interface engine it deserves a plain-English translation — it sounds like “we spray duplicate ADTs and orders downstream,” and that is *not* what it means. It names a deliberate trade-off. Any durable queue, when a crash interrupts it mid-delivery, must choose which way to fail:

| **Guarantee** | **On a crash mid-delivery** | **The risk it accepts** | **MessageFoundry** |
|----|----|----|----|
| **At-most-once** | Never re-sends. | A message can be silently **LOST**. | **Rejected** — losing clinical data violates count-and-log. |
| **At-least-once** | May re-send the one in-flight message. | A rare, *detectable* duplicate. | **Chosen** — never lose; re-deliver only in a crash window. |
| **Exactly-once** *(to an external system)* | — | Provably impossible across a boundary the engine can't transactionally coordinate with. | **Not achievable** at the delivery seam — true of every interface engine. |

So the engine would rather deliver a message twice than drop it once — the same promise as count-and-log (§6). But a duplicate is the rare exception, not steady state. In normal operation every message is delivered exactly once. The internal stage handoffs (ingress → routed → outbound) are transactional and idempotent — once a stage’s row is consumed it is gone, so a re-run is a no-op — so the *only* seam where an external duplicate can surface is the final delivery: the engine sends to the downstream successfully, then crashes before it records that success, and on restart re-sends that one message.

**Three things keep that rare duplicate manageable:**

- **Stable identity.** Transforms are pure, so a re-delivered HL7 message carries the **same MSH-10 message control ID**. A downstream keyed on MSH-10 sees a retry of a known message, not a new clinical event. (Caveat: a SOAP/WS-\* re-send mints a fresh wsa:MessageID — that is transport-envelope identity and correct retry semantics; the clinical identity is still the body / MSH-10.)

- **Explicit contract.** Every outbound connector documents that its **receiver must be idempotent** — and the receiver is the right place to dedup, because only it knows business identity.

- **Bounded & observable.** Retries back off, persistent failures dead-letter, and replay is operator-driven. The duplicate window is just “crash after send, before commit” — never normal flow.

> **Bottom line:** never lose a message; re-deliver only in a narrow crash window; and make that re-delivery a no-op by giving the receiver a stable key (MSH-10) to dedup on. “At-least-once” is the safe choice for PHI precisely because the unsafe alternative is silent loss.

## 6. Count-and-log: every message has a disposition

A core promise: **nothing is ever silently dropped**. Every received message is persisted before the ACK (status RECEIVED), so inbound counts reflect true received volume. The ACK means receipt-and-persistence — *not* a final disposition. The store finalizer is the single authority on the final status (only it sees every stage’s rows):

| **Disposition** | **Meaning** | **Set when** |
|----|----|----|
| RECEIVED | Durably persisted at ingress; ACK sent. | On receipt, before routing. |
| ROUTED | Router selected ≥ 1 Handler. | After the router runs. |
| UNROUTED | No Handler matched (still counted + logged). | After the router runs. |
| PROCESSED | Every Handler transformed and delivered. | After transform + delivery. |
| FILTERED | Every Handler ran but delivered nothing. | After transform. |
| NOT_DEPLOYED | Every destination the Handlers chose is present in the config but marked deployed = false — the Sends were **declined**, not filtered. | After transform (the finalizer reads the recorded decline). |
| ERROR / dead-letter | A stage failed (parse/validate/route/transform/deliver). | At whichever stage failed. |

About NOT_DEPLOYED: a Connection can be declared deployed = false — it stays in the graph (validate / check / graph still see it) but the engine never builds it, so a Send to it is declined and logged rather than queued. It gets its own disposition so that outcome isn’t silently collapsed into FILTERED, which would read as “the Handler chose not to send.”

ACK vs NAK timing: decode/parse/strict-validate failures **NAK synchronously** at the listener (AR/AE) and record ERROR before any ingress row. But routing/transform/delivery failures happen *after* the ACK — they do NOT NAK the sender. Operators rely on the message’s ERROR/dead-letter disposition and the AlertSink, not the ACK, for post-ingress failures.

## 7. Parsing: two tiers, payload-agnostic

- **Tolerant peek (hot path).** The built-in parser does fast, forgiving field peeks for routing/filtering. Real-world HL7 is frequently non-conformant, so the hot path tolerates it.

- **Strict validation (opt-in, slow path).** hl7apy does version-aware validation, enabled per inbound (validation.strict). Don’t route everything through the hl7apy object model.

**Payload-agnostic ingress (ADR 0004).** An inbound’s content_type (default hl7v2) selects the path. HL7 gets the peek/validate/ACK flow and Routers/Handlers receive a Message; any other value skips HL7 parsing and they receive a RawMessage (.raw / .text / .json()). **X12 EDI** rides this path (ADR 0012) with a pure codec at parsing/x12/ — Routers/Handlers call it on demand against the RawMessage.

### Transforming HL7 vs. other formats

A fair question: can you do more with HL7 than with the rest? The honest answer — you can transform *every* format with the full power of Python, but only HL7 v2 comes with a structured, standard-aware transform model built in. What a Router/Handler receives depends on the format:

| **Format** | **Router/Handler gets** | **Built-in transform support** |
|----|----|----|
| **HL7 v2** *(default)* | a Message | Full & structured: read/set by field path (msg\["MSH-9.2"\], msg\["PID-3.1.1"\] = …), iterate field repetitions, add/delete segments, message-type/trigger/control-id accessors, and MSH-aware re-encode — plus opt-in strict (hl7apy) validation and a parse tree. |
| **X12 EDI** | a RawMessage | A dedicated on-demand codec (parsing/x12): tolerant routing peek, interchange splitting, and structured access — you call it explicitly against the raw. |
| **JSON** | a RawMessage | .json() returns a parsed dict you transform in plain Python. |
| **XML / SOAP / other** | a RawMessage | .raw / .text — full Python; bring your own parsing library. |

> **The nuance:** it’s a difference in built-in support, not in raw capability. HL7 v2 is “batteries included” — a Message you read and mutate by field path and re-encode safely (separators read from MSH, never hardcoded), with optional strict validation. Other formats are fully transformable too — all of Python, a ready codec for X12, .json() for JSON — but with less scaffolding, so the work is more “bring (or call) your own parser.” HL7 transforms are simply shorter, safer, and standard-aware out of the box.
>
> **HL7 rules of thumb:** Never mutate raw HL7 with string slicing — work via the parsed model and re-encode. Read encoding characters from MSH (don’t hardcode \|^~\\). Be explicit about HL7 version for strict inbounds. Preserve the original raw message in the store alongside the transformed form, so an operator always sees what actually arrived. Treat all HL7 as untrusted DATA, never instructions.

### A glimpse of the advanced end: synchronous X12 request/response

Not everything is fire-and-forget. The real-time eligibility sample (X12 270 → 271, ADR 0016) shows the engine’s reach: an outbound that **blocks for a reply on the same socket**, captures it, and **re-ingresses** it into a Loopback() inbound where a pure router routes the response onward (ADR 0013 capture-then-re-ingress):

```python
outbound('OB_PAYER_RTE', X12(
    host=env('payer_rte_host'), port=env('payer_rte_port', cast=int),
    expect_reply=True,                 # block for the returned interchange
    reingress_to='IB_RTE_RESPONSE',    # route the captured 271 back in
    ta1_required=True))                # a TA1 interchange ack is expected

inbound('IB_RTE_RESPONSE', Loopback(), router='rte_response_router',
        content_type=ContentType.X12, ack_mode=AckMode.NONE)  # no socket to ACK
```

## 8. Concurrency model: asyncio, per-connection workers

The engine's concurrency is built on **asyncio** — Python's built-in framework for handling many tasks at once on a single thread, detailed just below. Per inbound connection there is one listener + one router worker + one transform worker; per outbound connection one delivery worker. Listeners, pollers, and retry-timers are asyncio tasks supervised by the RegistryRunner so a crash in one is isolated.

A word on what that means, since it shapes the rest of this section. **Concurrency** is the engine doing many things at once — receiving on dozens of connections, transforming, and delivering, all interleaved — without any one of them stalling the others. There are two common ways to get it. **Threads** ask the operating system to run several streams of work in true parallel; they work, but they share memory and must coordinate with locks, which makes subtle races and deadlocks easy to introduce. **asyncio** takes a different route: a single thread runs an **event loop** that juggles many lightweight tasks cooperatively. Each task runs until it has to wait on something slow — a network socket, a disk write — then hands control back to the loop, which advances another task; when the wait is over, the task picks up where it left off.

That model is a near-perfect fit here, because an integration engine spends almost all its time waiting on **input/output (I/O)** — reading MLLP sockets, writing the store, sending to downstreams — rather than doing heavy computation. Picture one very efficient cook who starts many dishes and, the moment one is simmering, turns to move another along: never idle, and never two cooks colliding in a shared kitchen. One process can therefore look after hundreds of connections and messages cheaply, each “worker” a lightweight task rather than a heavyweight operating-system thread. The flip side — and the reason the rules below matter — is that because it is all one thread, a single task that **blocks** (stops to do something slow without yielding) freezes every other task at once.

- Never block the event loop — use aiosqlite and async connectors.

- Long loops/workers must be cooperatively cancellable (respond to the stop signal) and shut down cleanly via the ASGI lifespan calling engine.stop().

- Catch exceptions specifically (never bare except, never swallow silently). Route bad messages to the error/dead-letter path rather than crashing a connection.

The standalone PySide6 **test harness** is the deliberate exception. It’s a separate GUI process (§3), and graphical interfaces have their own established concurrency model: **Qt** keeps the interface responsive by running it on a main thread and pushing background work onto worker threads that report back via signals/slots. So the two halves each use the model that suits them — asyncio inside the engine, Qt threads inside the harness — and because they are separate processes, the two never mix. (The browser web console runs its own async model in the browser, likewise never mixed with the engine's.)

## 9. Security & PHI: first-class, on-premises by default

This engine carries PHI, so security is built, not bolted on:

- **Auth + RBAC** — local + AD (LDAP/Kerberos) users, built-in roles (plus custom roles, ADR 0045), deny-by-default per-route permissions, opaque sessions, native TOTP MFA **and** browser WebAuthn passkeys (ADR 0068, the \[webauthn\] extra) for local and directory accounts, full audit (auth/, api/, docs/SECURITY.md).

- **Encryption-at-rest** — message bodies are AES-256-GCM encrypted in the store.

- **Audit** — every PHI access (raw view, summary display, replay) is logged with the acting user.

- **On-premises by default** — the API binds 127.0.0.1 and requires authentication; no PHI leaves the local environment without explicit, reviewed config. Native transport TLS (HTTPS/WSS, MLLP-over-TLS) is built.

> **PHI hard rules:** Never log full message bodies at INFO or above — full payloads go only to the secured store. CLI dryrun/generate output can contain full bodies (stdout) — never run them against real PHI, never redirect their output to a committed file or CI log. Synthetic HL7 only in code, tests, and logs — never real PHI. Never read or write .env, secrets, keys, or the local store/\*.db; secrets come from MEFOR\_\* environment variables.

## 10. How you build and extend it

- **Guided tooling lowers the floor.** You don’t have to be a strong programmer to get going: the VS Code extension ships a New Route Wizard, validate-on-save, and a Test Bench (dry-run .hl7 files with before/after diffs), and the web console plus the connections.toml GUI let you add and edit connections without hand-writing config. Get a route running with wizards, then drop into Python only when you need custom logic.

- **Connections are pluggable via a registry.** Implement the inbound/outbound connector in transports/ and register it (transports/base.py); the pipeline resolves connections through the registry — never special-case a connection type inside pipeline/.

- **Routing/handling — visual or in Python.** A @router returns handler name(s); a @handler filters → transforms (via Message) → returns Sends. A wizard can scaffold these; for custom logic you edit ordinary Python functions, registered into a Registry by the loader (config/wiring.py) and run by the RegistryRunner (pipeline/wiring_runner.py). There is no separate declarative Filter/TransformStep language to learn — the logic is just Python when you need it.

- **Connections may also be data.** A connection’s transport config (type + settings + the inbound’s router binding + delivery knobs) may live in an optional connections.toml (ADR 0007), edited by hand or a VS Code GUI. The loader desugars each entry through the SAME inbound()/outbound() factories into identical Registry entries — a flat endpoint list, not a graph-bundling channel.

- **Author config as modular Python.** Put shared helpers in \_-prefixed files (the loader skips \_\*) and import them from siblings — don’t copy-paste boilerplate.

> **Governing standard:** Modular, loosely-coupled architecture with contract-defined boundaries (Parnas information hiding). Components can be built in parallel — by people or AI agents — without conflict. The future target is a read-only component SDK users fork to customize.

## 11. Where everything lives (repository map)

| **Path** | **What's there** |
|----|----|
| messagefoundry/\_\_main\_\_.py | CLI entrypoint: messagefoundry serve / check / generate. |
| config/ | Connector models (models.py) + code-first wiring (wiring.py) + service settings (settings.py). |
| pipeline/ | engine.py (Engine), wiring_runner.py (RegistryRunner), dryrun.py. |
| transports/ | Connector registry (base.py) + mllp.py, file.py, … — the pluggable connections. |
| parsing/ | peek.py + _builtin_hl7.py (tolerant hot path), tree.py, validate.py (hl7apy strict), x12/ codec. Pure library. |
| store/ | Store protocol + open_store factory; SQLite WAL store; Postgres; SQL Server. |
| auth/ | Authn + RBAC core (no FastAPI): permissions/roles, Identity, passwords, tokens, ldap, totp. |
| api/ | FastAPI app + models + auth — the engine's only external surface (serves the `/ui` web console same-origin). |
| apiclient/ | Qt-free / FastAPI-free engine-client library (ADR 0088) — the shared HTTP client. |
| messagefoundry_toolkit/generators/ | Conformant synthetic HL7 generators — messagefoundry-toolkit generate. The toolkit distribution, not the engine wheel (ADR 0201). |
| checks.py | messagefoundry check — commit/CI gate (validate + dryrun + advisory lint). |
| ide/ | VS Code extension (TypeScript): setup, promote, test bench, AI commands. |
| samples/ | Example Connection/Router/Handler modules + send_mllp.py sender. |
| harness/ | Standalone PySide6 send/receive + load-test harness (PHI-free synthetic traffic). |
| docs/ | ARCHITECTURE.md, ADRs (0001–0153), SECURITY.md, PHI.md, CONNECTIONS.md, and more. |

## 12. System requirements

Before deploying, here’s what the engine and its clients need. The engine is a headless Python/asyncio service; the operator console runs in a browser at `/ui`. Full detail and sizing tiers are in docs/SYSTEM-REQUIREMENTS.md.

### Hardware

|  | **Minimum (lab / pilot)** | **Recommended (single-node prod)** |
|----|----|----|
| **CPU** | 2 cores | 4+ cores (transform throughput is per-core) |
| **Memory** | 4 GB | 8–16 GB |
| **Disk** | 10 GB, any disk | SSD, 50+ GB (sized to your retention window), on a local volume |

Keep the message store on a fast *local* disk, not a network share — the staged pipeline writes about 3× per message.

### Platform, runtime & store

- **OS.** Windows Server 2022/2025 is the primary supported platform (Windows-service deploy via NSSM); Windows Server 2019 and Windows 10/11 are supported; Linux is [not supported for v1](SYSTEM-REQUIREMENTS.md#linux-is-not-a-supported-v1-deployment-target); macOS is development only.

- **Runtime.** Python 3.14+ (64-bit). Whether the default install needs a C compiler depends on the interpreter; see [SYSTEM-REQUIREMENTS.md](SYSTEM-REQUIREMENTS.md). The Windows service uses NSSM (registering it needs admin rights).

- **Store.** SQLite (WAL) is the bundled, zero-setup default for single-node; **PostgreSQL 13+** or **SQL Server 2022/2025** for production (run the server DB on its own host; SQL Server also needs the OS-level ODBC Driver 18, RCSI recommended). MySQL/Oracle aren’t supported.

- **Clients.** The **browser web console** served under `/ui` (`[api].serve_ui`; [ADR 0065](adr/0065-web-ops-dashboard.md)) is the operator UI, alongside the VS Code extension for authoring. The `/ui` console is **not** in the engine wheel: it ships as a separately released second distribution (`messagefoundry-webconsole`), at the engine's version, that the engine **mounts same-origin, in-process** — install it alongside the engine to use `serve_ui` ([WEBCONSOLE-PACKAGE.md](WEBCONSOLE-PACKAGE.md)). The former PySide6 desktop console was retired (BACKLOG #103); PySide6 now backs only the standalone test harness. A web browser is needed to use the `/ui` console; the engine itself operates headless.

- **Network.** The engine API binds 127.0.0.1:8765 by default (auth-required; in-process TLS for off-loopback exposure); inbound MLLP/TCP listeners use operator-defined ports on a trusted segment; outbound reachability (and, for a server DB, the DB host) as configured.

> **Sizing, in brief:** a single process runs all message work on one CPU core (asyncio + Python’s GIL), so throughput is bounded mainly by transform cost per message and durable-write cost. The measured per-interface bound is **~60 msg/s end-to-end** for one strictly-ordered feed against an *instant-acknowledging* partner, against **~450 msg/s at intake** (ACK-on-receipt) — about 16 ms of engine overhead per message (docs/THROUGHPUT.md §8). On the published reference config the sustainable single-node rates were **≥ 70 msg/s (SQLite) · ~50 (PostgreSQL) · ~30 (SQL Server)**, all conformance-clean, on a 4-vCPU runner with the database co-located (docs/benchmarks/TUNING-BASELINE.md — the canonical record for measured throughput). Two traps: per-interface ceilings do **not** add (a measured 16-lane run delivered **87 msg/s in aggregate**, where summing would have predicted ~960), and the higher intra-node tiers — many lanes draining one server DB concurrently via SELECT … FOR UPDATE SKIP LOCKED — are **projections, not demonstrated figures**. Measure your own feeds with the load harness (docs/LOAD-TESTING.md) before go-live; sizing tiers and their caveats are in docs/SYSTEM-REQUIREMENTS.md. To scale past one core, see §15 (engine shards); for multi-node failover, see §14.

## 13. Deployment & operations

- **Install:** the supported production artifact is the signed, version-pinned PyPI wheel (`pip install "messagefoundry==<version>"`); then messagefoundry-toolkit init scaffolds your own config repo (ADR 0017). Extras are opt-in: \[postgres\], \[sqlserver\], \[harness\] (the PySide6 test harness), \[sftp\], \[fhir\], \[dicom\], \[x12\], \[xml\], \[webauthn\], \[vault\], \[otel\]. The `/ui` web console installs alongside as the separate `messagefoundry-webconsole` distribution, published to PyPI on its own `webconsole-v*` cadence.

- **Run headless:** python -P -X disable-remote-debug -m messagefoundry serve --config samples/config --db ./messagefoundry.db --env dev — API on https://127.0.0.1:8765 (GET /connections, /messages, /stats, WS /ws/stats).

- **Windows service:** the engine runs as a Windows service via NSSM (scripts/service/, docs/SERVICE.md).

- **HA:** active-passive high availability is built (self-fencing leadership lease, leader-gated graph) on Postgres and SQL Server (§14). **Active-active HA** — the same graph running concurrently on every node — was dropped on 2026-06-18 and its code removed; it is not a planned milestone, and active-passive is the supported HA model.

- **Scale-out:** availability and scale are **different axes**, and dropping active-active decided only the first. To scale past one CPU core you run **engine shards** — N serve --shard processes partitioned by *connection* over one unified store (§15). That is built, and it is the scaling axis.

- **Verify (a task isn’t done until these pass):** ruff check + ruff format --check, mypy (strict), pytest (with QT_QPA_PLATFORM=offscreen for the PySide6 harness tests). No Black; Ruff only.

### Two repositories: the engine you install vs. the config repo you own

There are two separate git repositories in play, and your team works in only one of them (ADR 0017):

| **Repository** | **Who works in it** | **What it holds** | **How you get it** |
|----|----|----|----|
| **Engine source repo** | MessageFoundry contributors only | The engine’s own Python code. | Installed as a pinned, signed PyPI wheel — **not cloned or modified**. |
| **Your config repo** | Your integration developers & analysts | Connections / Routers / Handlers, \_-helpers, code sets, environments/\<env\>.toml, connections.toml, and test fixtures (the --config dir). | Scaffolded by messagefoundry-toolkit init; versioned in your own git. |

**Almost no one at an adopter site touches the engine repo.** You install the engine as a read-only, version-pinned dependency and leave it alone; your developers and analysts don’t fork it, patch it, or read its source to do their jobs. (Upgrades are deliberate: bump the pinned version and re-run messagefoundry check. The future read-only component SDK — §10 — is the sanctioned way to customize behavior, not editing the engine.) All of your work lives in the config repo instead, separately versioned, so engine upgrades and config changes never entangle.

**Your config repo is an ordinary git repository** — and, by design, it carries **no secrets and no PHI** (those come from MEFOR\_\* environment variables, never committed). That’s exactly why you can host it wherever your organization keeps git:

- **A self-hosted / on-prem git server** — GitLab CE, Gitea, Bitbucket Server, Azure DevOps Server, or even a bare repo on an internal file share. The right choice for air-gapped or strict on-premises sites: nothing leaves your network.

- **A cloud-hosted service** — GitHub, GitLab.com, Azure DevOps, Bitbucket Cloud. Safe precisely because the repo holds only non-secret configuration, and it gives you hosted pull requests, CI, and review out of the box.

The engine doesn’t care which — it only reads the --config directory on disk. Git is simply your version-control and review wrapper around that directory: clone the config repo onto each engine host (or bake it into a deployment artifact) and point serve at it.

```bash
git clone https://your-git-host/acme/mefor-config.git          # your config repo — any git host
python -P -X disable-remote-debug -m messagefoundry serve --config ./mefor-config/config --env prod # the engine just reads the files
```

>
> **Why the split matters:** pinning the engine and owning your config separately means upgrades are deliberate, your integration logic is reviewed and versioned like any code, and a change (or compromise) in one repo never silently alters the other. It’s the “config is code, kept out of the data store” principle from §3, extended to “the engine is a dependency, kept out of your repo.”

## 14. High availability (active-passive)

The built-in HA model is **active-passive failover** (the Corepoint/Rhapsody model): run N identical engine processes against one shared server database; exactly one — the leader — runs the whole graph, and the rest are warm standbys that take over on failure. Single-node is the byte-identical default; a cluster is opt-in. **Active-active HA** — the same graph running concurrently on every node — is not part of the product (dropped 2026-06-18, code removed). That is a decision about *availability*, not about capacity: adding capacity is a separate, built axis, and it is §15. Full guide: docs/CLUSTERING.md.

The diagram of this topology is in [CLUSTERING.md](CLUSTERING.md), under the heading "Deployment
topology (active-passive)". It shows the floating VIP or load balancer, the primary that alone
binds the listeners, the warm standby, and the shared server database that holds the leader lease
and the durable queue.

### How it works

- **One leader, warm standbys.** The leader binds all listeners and runs the router/transform/delivery workers; a standby binds nothing and runs nothing — it keeps a membership heartbeat, converges config/state caches, and brings the graph up the instant it wins leadership.

- **A self-fencing leadership lease (the split-brain guard).** Exactly one node holds the leader-lease row, renewed every heartbeat on the database’s own clock. A leader that can’t renew within the fence timeout self-fences — stops processing before its lease can expire and a standby acquire it — so a partitioned old leader never double-processes. The invariant: heartbeat \< fence \< lease TTL (defaults 10 s \< 20 s \< 30 s, ≈30 s crash failover).

- **No separate broker.** The durable queue, row leases, leader election, and config/state convergence all live in the shared DB — the same reliability substrate as single-node (§5).

- **Failover isn’t instantaneous.** A clean stop hands over in ≈one heartbeat; a crash or partition takes up to the lease TTL. In-flight rows are protected by row leases; on promotion the new leader immediately recovers the dead leader’s stranded rows, and per-lane FIFO order survives. At-least-once + idempotent re-runs mean a row interrupted mid-delivery is re-delivered, so downstream connections must stay idempotent (§5).

- **DB-tier HA is the database’s job.** MessageFoundry doesn’t replicate the store; pair the cluster with PostgreSQL streaming replication or SQL Server Always On.

### Setting it up

- **Use a shared server database** (PostgreSQL or SQL Server — SQLite can’t cluster) and set \[cluster\].enabled = true; every node runs the same config dir against the same DB, with \[store\].pool_size ≥ 2 (≥ 3 preferred).

- **Front it with a floating VIP / load balancer** (required): give each inbound port a VIP whose health check is a TCP connect — only the primary binds the port, so the VIP always lands on the primary, and on failover senders simply reconnect through it. Pin operator actions to the primary via GET /cluster/status (role) or GET /cluster/nodes (leader).

- **Keep clocks NTP-synced** (row leases use wall-clock) and apply config changes as a coordinated (not rolling) restart.

```toml
[store]
backend = "postgres"   # or "sqlserver"; SQLite cannot cluster
server = "db.internal"
database = "messagefoundry"
pool_size = 40         # default (ADR 0062); >= 2 (>= 3 preferred)

[cluster]
enabled = true
heartbeat_seconds = 10
leader_fence_timeout_seconds = 20   # self-fence within this if it can't renew the lease
leader_lease_ttl_seconds = 30       # a standby acquires only once the lease expires
# invariant enforced at load: heartbeat < fence < ttl
```

>
> **Mental model:** HA is the same engine and the same shared DB as single-node, plus a self-fencing lease that guarantees exactly one leader runs the graph at a time. Treat failover as minutes-class, not zero-downtime: front it with a VIP and keep downstream connections idempotent.

## 15. Scaling out: engine shards (multi-process)

One process runs all message work on one core (§8). When a node’s load outgrows that, the built answer is **engine sharding**: run N engine subprocesses — each an ordinary, complete engine — and partition the **inbound Connections** between them, all against **ONE unified store**.

> **Say which kind of shard you mean — and never write a bare “shard.”** An **engine shard** is what this section describes: N engine processes partitioned by *connection*, over ONE unified store. A **database shard** — splitting the store itself across several databases — is a different idea, and it is **declined**: the no-split-store rule is absolute, so reversing it would take a new decision record, not an exception. The two have opposite consequences (cross-shard reads span K stores only for *database* shards; engine shards share one), which is why conflating them causes real errors. Everything below means *engine* shard.

- **You tag connections, not messages.** An inbound carries a shard name — inbound(..., shard="a") in Python, or shard = "a" in connections.toml. Every untagged inbound belongs to an implicit "default" shard, so an untagged config is a single-shard deployment that behaves exactly like a plain serve. Partitioning by *message key* was rejected: it would fan one source across shards and break per-connection FIFO.

- **A supervisor runs the fleet.** messagefoundry supervise discovers the distinct shard ids in the config and spawns one serve --shard \<id\> subprocess per shard, each with its own API port (\<base\>+offset in sorted shard order, so a restart re-binds the same port). It monitors them, restarts one that exits (backing off, and leaving down a shard that keeps failing at start-up while the others run on), and stops them all cleanly on shutdown.

- **Intake is partitioned; the rest is shared.** A shard’s Registry holds only *its* inbounds but the **same** outbound Connections, Routers, Handlers, code sets and lookups — Routers and Handlers are pure, so sharing the definitions is sound. Delivery is the exception: each outbound lane is claimed by exactly **one** shard (a deterministic owner), because N concurrent claimers on a single FIFO lane could invert its order. A Handler on any shard may still Send to any outbound; the owning shard drains it.

- **One store, always.** More than one engine shard **requires a server DB** so every engine shard connects to the same database — a multi-shard config on a single-file store is refused at startup, before anything spawns. Today only PostgreSQL qualifies: SQL Server is refused above one engine shard too, because each engine shard holds its own transform-state cache and only PostgreSQL converges it (BACKLOG #5984; [CONFIGURATION.md](CONFIGURATION.md)). A store split into one file per shard was the original design and is now deprecated: it fragments search, dashboards, audit, dead-letter and replay across K databases.

- **Not the same thing as HA.** Engine sharding and \[cluster\] active-passive are mutually exclusive and refused together at startup — the leadership lease is store-wide, so leadership would transfer *across* shard ids.

```python
inbound("IB_ACME_ADT", MLLP(port=2600), router="acme_adt_router", shard="a")
```

```bash
python -P -X disable-remote-debug -m messagefoundry supervise --config ./config --base-port 8765   # one subprocess per engine shard id
```

**What’s measured, and what isn’t.** On a consumer 8-core test box, supervise scaled roughly linearly — 1 → 2 → 4 shards at ~50 → 88.7 → 165.5 msg/s aggregate, about η ≈ 0.85 of a core per added shard. The portable result is that **speedup shape**, not the absolute rate: multiply η by *your* measured single-shard rate. Two honest caveats — that run used the since-deprecated per-shard SQLite store, and N shards actively sharing one server DB, while built and tested in parts, is **not yet certified as a supported production topology** (it awaits a clean multi-engine no-loss bench). Until it is, size production multi-engine deployments as active-passive (§14). More than one engine shard over SQL Server is refused at start (BACKLOG #5984), and the local certification bench, `harness/load/shardcert.py`, opens only a SQL Server store. So, with that bench as it is, the engine-shard no-loss and kill-and-recover certification has no live run while that refusal stands. Detail: docs/SYSTEM-REQUIREMENTS.md and docs/benchmarks/TUNING-BASELINE.md.

### Engine shards split the inbound Connections and share one message store

This diagram shows how MessageFoundry scales past one process. `messagefoundry supervise` starts one
engine process for each engine shard id, each with `serve --shard <id>` and its own API port. Each
inbound Connection belongs to exactly one engine shard. Every engine shard reads and writes ONE
shared message store.

```mermaid
flowchart TB
  classDef io fill:#e3f2fd,stroke:#1565c0,color:#0d2b45;
  classDef deploy fill:#eceff1,stroke:#546e7a,color:#1c2429;
  classDef core fill:#e8f5e9,stroke:#2e7d32,color:#10240f;
  classDef store fill:#fff3e0,stroke:#ef6c00,color:#3a1d00;

  SUPERVISE["messagefoundry supervise<br/>finds the engine shard ids in the config<br/>restarts a process that exits"]:::deploy

  subgraph ES_A["Engine shard a"]
    IN_A["Inbound Connections tagged a"]:::io
    PROC_A["Engine process: serve --shard a<br/>API port: base"]:::core
  end

  subgraph ES_B["Engine shard b"]
    IN_B["Inbound Connections tagged b"]:::io
    PROC_B["Engine process: serve --shard b<br/>API port: base + 1"]:::core
  end

  subgraph ES_DEFAULT["Engine shard default"]
    IN_DEFAULT["Inbound Connections with no tag"]:::io
    PROC_DEFAULT["Engine process: serve --shard default<br/>API port: base + 2"]:::core
  end

  UNIFIED_STORE[("ONE message store<br/>one PostgreSQL database")]:::store
  OUTBOUND(["Outbound Connections, the same set in every engine process<br/>each has one owning engine shard, which delivers for it"]):::io

  SUPERVISE -.->|"starts"| PROC_A
  SUPERVISE -.->|"starts"| PROC_B
  SUPERVISE -.->|"starts"| PROC_DEFAULT
  IN_A ==> PROC_A
  IN_B ==> PROC_B
  IN_DEFAULT ==> PROC_DEFAULT
  PROC_A ==>|"reads and writes"| UNIFIED_STORE
  PROC_B ==>|"reads and writes"| UNIFIED_STORE
  PROC_DEFAULT ==>|"reads and writes"| UNIFIED_STORE
  PROC_A ==>|"delivers what it owns"| OUTBOUND
  PROC_B ==>|"delivers what it owns"| OUTBOUND
  PROC_DEFAULT ==>|"delivers what it owns"| OUTBOUND
```

**Legend.** Thick arrows carry messages. Dotted arrows are process control. The cylinder is the
message store. API ports follow the sorted order of the engine shard ids. A message can arrive on
one engine shard and leave from another. The queued row waits in the shared store for the engine
shard that owns its outbound Connection.

This is **engine sharding**. [ADR 0037](adr/0037-multi-process-sharding-l3.md) defines it,
[ADR 0063](adr/0063-no-split-store-unified-store-for-sharding.md) requires the one shared store, and
[ADR 0073](adr/0073-ownership-scoped-recovery-single-consumer-lanes.md) gives each outbound
Connection one delivering engine shard. **Database sharding** is a different idea: it would split
the message store across several databases. [ADR 0039](adr/0039-database-tier-sharding-l5.md)
proposed it, and its status is declined.

Before sizing a deployment from this picture, read the paragraph on what is measured, above this
heading. It names the store that the measured run used and the support status of this topology.

## 16. Dependencies & supply chain

MessageFoundry keeps its dependency surface deliberately small and stdlib-first (FTP, for instance, uses the standard library — no package at all), and treats every third-party library as **SOUP — Software of Unknown Provenance**: a black box you control at your own boundary rather than by reading its source.

### What it depends on

The runtime core is around twenty packages; everything past it is an **opt-in extra that’s lazy-imported**, so a default SQLite install pulls none of them:

| **Group** | **Packages** | **What for** |
|----|----|----|
| **Core runtime** | hl7apy, pydantic, aiosqlite, fastapi, starlette, uvicorn, httptools, websockets, uvloop (wherever its environment marker in [`pyproject.toml`](../pyproject.toml) allows, which the hash-locked install narrows; [SUPPLY-CHAIN.md](SUPPLY-CHAIN.md#why-the-engine-has-two-sboms) says to read the lock), argon2-cffi, cryptography, ldap3, pyspnego, tomlkit, tzdata, psutil, httpx, truststore, certifi, opentelemetry-api, pyasn1 | HL7 validate/parse, config models, the SQLite store, the API (Starlette carries its own explicit floor; so do certifi, the CA bundle httpx pulls in, opentelemetry-api, which fastapi pulls in, and pyasn1, which ldap3 pulls in), password hashing + AES-256-GCM PHI-at-rest, AD/Kerberos auth, TOML writing, tz data, host gauges for the Prometheus /metrics surface (the engine renders the exposition itself), and the shared HTTP client (apiclient, tray, harness monitor, ASGI test client) with OS-trust-store verification. Always installed, uvloop only where its marker allows. Hardened XML parsing is not a dependency: it is a vendored copy of defusedxml 0.7.1 in `messagefoundry/_vendor/defusedxml/`. |
| \[harness\] | PySide6 | The standalone PySide6 test harness GUI. (Was `[console]` before the desktop console was retired — BACKLOG #103; its HTTP client, httpx + truststore, moved to the core runtime.) |
| \[postgres\] | asyncpg | PostgreSQL store backend (no OS dependency; ships compiled wheels). |
| \[sqlserver\] | aioodbc *+ OS ODBC Driver 18* | SQL Server store backend (the ODBC driver installs at the OS level, not via pip). |
| \[sftp\] | paramiko | SFTP transport for the REMOTEFILE connector (FTP/FTPS use the stdlib). |
| \[fhir\] | fhir.resources, fhir-core, fhirpathpy | The typed FHIR model + FHIRPath codec behind parsing/fhir/. fhir-core is declared only to floor it. |
| \[dicom\] | pynetdicom, pydicom | DICOM C-STORE SCP/SCU connectors + the headers/SR codec (no pixel data, so no numpy). |
| \[x12\] | pyx12 | Opt-in *strict* X12 validation; the tolerant X12 peek/parse hot path needs nothing. |
| \[xml\] | lxml, xmlschema, signxml | XML/SOAP accessors, XSD validation, and XML-DSig signatures. |
| \[webauthn\] | webauthn | Browser passkeys (WebAuthn/FIDO2) as a second factor for local and directory accounts. |
| \[vault\] | hvac | The HashiCorp Vault key provider — envelope-decrypt the store’s data key via Vault Transit. |
| \[otel\] | opentelemetry-sdk, opentelemetry-exporter-otlp | Optional OpenTelemetry export; the Prometheus /metrics path needs none of it. |
| \[dev\] | pytest (+ asyncio / timeout / rerun plugins), ruff, mypy | Tests, lint/format, and strict type-checking. |

Some version floors carry security rationale, not just compatibility — e.g. cryptography is floored at the release that fixes a specific advisory, and Starlette carries an **explicit** floor of its own (fastapi’s pin would allow an older one) that clears three CVEs.

### How they’re pinned and kept current

Dependencies are declared in two tiers. pyproject.toml states mostly loose \>= minimums — the contract of lowest acceptable versions. Some of those minimums are security floors. Others, such as mypy and pyyaml, are not. Some minimums also carry an upper bound. At least uvicorn and websockets are pinned exactly, to the one version the protocol header floor was measured on. requirements.lock is the fully-pinned, hash-locked lockfile exported from uv.lock (via the uv tool); installs require those hashes, so every deployment gets the exact, tamper-checked tree.

- **Change deps only in** pyproject.toml**, then re-lock** (uv lock + uv export) — never an ad-hoc pip install.

- **Vet before adopting.** The one real human decision: confirm a new package is real, reputable, maintained, and sanely licensed — which guards against typosquats and AI-hallucinated package names (a genuine risk: assistants routinely suggest packages that don’t exist). Choosing a widely-audited library is itself the mitigation for not reading it.

- **Stay current through Dependabot.** Dependabot opens version-bump PRs; you review the changelog and the lockfile delta — not the library’s code — and CI re-audits and re-tests before merge. The exact pins are the exception. Dependabot proposes no release past a pin’s minor, and tests/test_header_floor_wire.py fails any bump it does propose. A human moves each pin after re-measuring the new release.

- **CI enforces it (DEP-1).** requirements.lock must stay in sync with pyproject.toml, and pip-audit blocks the build on a known CVE in any pinned version; a weekly security cron, an SBOM job, and bandit/semgrep static analysis back it up.

> **Managed as SOUP:** the discipline (borrowed from the medical-device standard IEC 62304 and adopted voluntarily, by analogy — MessageFoundry isn’t a medical device and this isn’t a compliance claim — because adopters may run it inside regulated clinical workflows) concentrates human effort at just two moments: adopting a dependency (minutes of provenance due-diligence) and bumping it (reading the changelog). Everything else — pinning, hashing, CVE-watching, the SBOM — is machinery that runs until it pings. The one exception is vendored code: the standalone tee relay (§4) copies a tiny MLLP/HL7 codec into its own tree, so that code is owned, not SOUP, and is held to the engine’s own gates (tests, SAST, “mirrors X” headers).
>
> **Verify before you install:** every release is built by GitHub Actions, Sigstore-signed, and ships SLSA build-provenance + PEP 740 attestations and an SBOM. A consumer verifies a downloaded wheel against its source commit with `gh attestation verify <wheel> --repo MEFORORG/MessageFoundry --signer-workflow MEFORORG/MessageFoundry/.github/workflows/release.yml --source-ref refs/tags/v<version>` (keep the last two flags; with `--repo` alone it accepts an attestation from any workflow or ref in the repository). Use the tag's spelling of the version: a pre-release tag is `v0.5.0-rc1`, while its wheel says `0.5.0rc1`. A consumer always pins the exact version; an air-gapped site mirrors the signed wheel to a private index.

## 17. Vocabulary you must use precisely

| **Term** | **Means** |
|----|----|
| **Connection** | An inbound (receives) or outbound (sends) endpoint. Use this, not 'source/dest' in prose. |
| **Router** | A @router function bound to one inbound; returns handler name(s); may filter. Scaffold it with a wizard or write it in Python. |
| **Handler** | A @handler function; filter → transform → Send(s) to outbound(s). |
| **Message / RawMessage** | Parsed HL7 object (Message) vs non-HL7 body (RawMessage: .raw/.text/.json()). |
| **Send** | A Handler's instruction to deliver a message to a named outbound. |
| **Registry / RegistryRunner** | The loaded graph of connections/routers/handlers, and the engine that runs it. |
| **Stage** | ingress → routed → outbound — the three persisted queue stages. |
| **Disposition** | A message's status: RECEIVED / ROUTED / UNROUTED / PROCESSED / FILTERED / NOT_DEPLOYED / ERROR. |
| **Connector** | A pluggable transport implementation in transports/ (MLLP, file, …). |
| **db_lookup / fhir_lookup** | The sanctioned non-pure inputs: a Handler's live, read-only DB read (ADR 0010) or FHIR read/search (ADR 0043). |
| **Engine shard** | N serve --shard processes partitioned by *connection*, over ONE unified store (§15). Always qualified — a **database shard** (splitting the store across databases) is a different, declined idea, and a bare "shard" is never acceptable. |
| **“channel” / “route”** | Fine as casual prose for a wired path; there is NO built channel/route element. |
| **Idempotent** | An operation that’s safe to repeat: doing it twice has the same effect as doing it once. A re-delivered message lands the same result, so a retry causes no harm — which is what makes at-least-once safe (§5). |

## 18. The whole model in one paragraph

> MessageFoundry is a headless asyncio engine that receives messages on inbound Connections, persists each one durably before ACKing (so nothing is ever dropped), then moves it through a three-stage durable queue (SQLite by default, or Postgres/SQL Server) — ingress → routed → outbound — where a per-connection Router (pure Python) decides which Handlers see it and each Handler (pure Python) filters, transforms, and Sends it to outbound Connections. Every stage handoff is one committed transaction, giving at-least-once delivery, retries, replay, and dead-lettering with no separate broker; the price is that routers and transforms must be pure (the exceptions being a read-only db_lookup / fhir_lookup). A browser web console (served same-origin at `/ui`) drives it all over a localhost HTTP/WebSocket API — never touching the engine or DB directly. There is no “channel” object: the config is a by-name graph of four building blocks — Connection, Router, Handler, message store — authored as code-first Python (with connection transport optionally as TOML data), with auth, RBAC, audit, and encryption-at-rest built in because it carries PHI.

*Sources: README.md, CLAUDE.md, messagefoundry/\_\_init\_\_.py, samples/config/ (IB_ACME_ADT, IB_RTE_ELIGIBILITY), and ADRs 0001/0004/0007/0010/0012/0013/0016/0037/0043/0063/0073. For depth, read docs/ARCHITECTURE.md and docs/architecture-diagram.md.*
