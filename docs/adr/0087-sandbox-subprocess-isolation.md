# 0087 — Router/Handler subprocess isolation

- **Status:** Accepted; **Amended (2026-08-04)** — the transform-result parity rule changed shape. The child now materialises a container return with `_partition`'s **own** rule instead of reproducing its exact input container, so a tuple/set/generator **delivers** in both modes (BACKLOG #341). AC-11 and the "Result parity" bullet below are rewritten accordingly; the isolation boundary and the codec grammar are untouched. **Amended (2026-09-05)** — a 74 GiB extrapolation added under the per-worker footprint on 2026-09-04 is **retracted in place**; the measured per-child figures stand, and the surviving constraint is restated as the ADR 0052 AC-2 conflict it always was. No decision, boundary or acceptance criterion of this ADR changes. **Corrected (2026-10-01)** — the "DEK-in-worker" residual said there is no key in the worker to strip. That was false wherever the key arrives by environment variable, because the worker inherited the engine's environment. The correction sits beside that bullet; the worker now gets an allowlisted environment (vault BACKLOG #2587), which is not an isolation boundary by itself. **Amended (2026-10-07).** The owner ruled to drop the worker's POSIX `RLIMIT_CPU` backstop, so CPU time is bounded only per call, by the wall cap, and `[sandbox].cpu_seconds` is gone (vault BACKLOG #3133 part 1). The Decision bullet that named the backstop is edited, the reasons are under "POSIX CPU limit dropped" below, and what the limit used to bound is a new residual. `RLIMIT_AS` is unchanged. **Amended (2026-10-11).** The owner ruled that `[sandbox].mem_mb` stays and changes meaning (vault BACKLOG #3133 part 2). On Linux it is now headroom above the loaded graph, enforced with `RLIMIT_DATA`, so address space a thread only reserves does not count. A call that runs out of memory is reported as the memory cap, and its worker is recycled. The reasons are under "Memory cap is headroom above the loaded graph" below; the Decision bullet that named `RLIMIT_AS` is edited. **Amended (2026-11-09).** The owner ruled that a frame found waiting before a request no longer fails that call: the worker is still dropped, and the message is retried once on a fresh worker (vault BACKLOG #3135 step 4). A length header over the frame cap is now read by the engine as a frame rather than a dead peer; AC-10's amendment says what that changes. AC-10 and the residual on a compromised worker denying its own feed carry the amendment beside them, and every kill now records a cause, as ADR 0187 *Amendment B* says. **Corrected (2026-11-10).** At least two statements were false of the code: the grandchild residual, which said nothing a grandchild writes can be taken as an answer, and the Decision bullet *"A frame answers a request, or the worker dies"*. Each correction sits beside its text, and the residual says what a grandchild can do. AC-10's 2026-11-09 amendment gains dated additions, at least those its *Added 2026-11-10* note names. **Owner acceptances (2026-11-10).** Two cases are accepted by the owner (records d20261110T144543956-d8f55a and d20261110T165507353-b70f7b), each only in its record's scope as the owner's scope rulings cited with it widen it; AC-10's 2026-11-09 amendment, *Owner acceptances*, cites the records and those rulings. **Corrected (2026-11-11).** At least the *Isolation denial routing* Decision bullet was false under `[delivery] internal_error = "stop"`: it said a `SandboxError` is one *"which the router/transform worker routes to `ERROR`/dead-letter **post-ACK**"*, under every policy, where `stop` halts the inbound's routing or transform instead. The correction sits beside it. At least the Context's reliability constraint, the `db_lookup`/`fhir_lookup` bullet, AC-11, AC-14 and the Handler-exception residual now name the policy too. **Amended (2026-11-24).** The worker now reads a suffixed two-component Linux release such as `6.12-rc4`, and checks that `uname` names Linux before it reads the release as a Linux version (vault BACKLOG #6811). Item 3 of *What changed*, under "Memory cap is headroom above the loaded graph", carries the amendment. **Amended (2026-11-24).** An out-of-memory reply is built after the worker lets go of the request and the error's traceback and chain and collects cycles, and a reply write that fails with `OSError` is not followed by another frame (vault BACKLOG #6813). Item 4 of the same list carries the amendment. **Amended (2026-11-24).** Two fixes on vault BACKLOG #3135 (steps 7 and 8) change what AC-10's 2026-11-09 amendment and the grandchild residual describe: the check for a frame waiting before a request runs again right before the request is written, and the worker moves its request pipe off fd 0 before it reads the boot frame. Each note sits beside the text it changes, and no accepted prose is rewritten, but AC-10's test list gains at least the step 7 and 8 tests it now names. **Owner acceptances (2026-11-27).** The owner accepted the forged lookup at `mode=isolated` and the desync of the next message after a partial read of the request pipe and a forged answer that keeps the worker (vault BACKLOG #3135 steps 11 and 12; records d20261127T133719996-73a18d and d20261127T133721848-3b2fdf), choosing for each an option the Manager described as having the scope of record d20261110T165507353-b70f7b and its carry-over; AC-10's 2026-11-09 amendment carries the note and quotes both descriptions. **Corrected (2026-12-01).** At least the Context's encapsulation list, the *Positive* consequence, and the `db_lookup`/`fhir_lookup` statements were wrong or out of date (vault BACKLOG #6595). Each correction sits beside its text, and the *Positive* consequence gains the re-read trigger this ADR never named. This correction makes no decision; the lookup bullet and AC-5 changed under ADR 0147, and the notes only say so.  <!-- opt-in subprocess isolation built (#197, 2026-07-10) -->
- **Date:** 2026-07-10
- **Related:** [ADR 0009](0009-run-scoped-context-providers.md) (RunContext providers) · [ADR 0010](0010-handler-callable-db-lookup.md) / [ADR 0043](0043-fhir-read-lookup.md) (`db_lookup`/`fhir_lookup`) · [ADR 0072](0072-traced-dryrun-mode.md) (tracer seam it composes with) · [ADR 0036](0036-windows-config-source-trust.md) / [ADR 0041](0041-load-path-attestation-and-change-attribution.md) (config-source trust) · CLAUDE.md §2 (reliability/purity, count-and-log) · CLAUDE.md §4 (layering) · BACKLOG #197 · ASVS 15.2.5 / `docs/security/ASVS-L3-REMEDIATION-PLAN.md` WP-L3-17

---

## Context

Routers and Handlers are admin-authored Python the engine executes **in its own address space**.
CLAUDE.md §2 states the trust posture plainly: these capabilities *"run in the same process and OS
account as the in-memory store key and the audit chain"*, and the reliability invariant requires
*"routers and transforms must be pure (message in → message out, no external side effects)"* — with
one carve-out, a *"live, read-only lookup … `db_lookup` … or a FHIR read/search via `fhir_lookup`
… run off the event loop"*.

ASVS 15.2.5 ("additional protections/sandbox around dangerous functionality") reads this in-process
model as a **Fail** on a strict interpretation; the remediation plan carried it as WP-L3-17, the
*heaviest* documented residual — a built encapsulation OR-list (fail-closed `[egress]`, read-only
off-loop `db_lookup`, parser caps, one-way import boundary) conditionally satisfies 15.2.5 but there
is **no hard boundary** between admin code and the DEK / audit chain / sockets.

> *Corrected 2026-12-01 (vault BACKLOG #6595):* the paragraph above is kept as accepted, but its
> list is not encapsulation of admin code. None of its four items confines a Router or Handler.
> `[egress]` refuses an outbound connection's destination at config load, and checks each
> `DatabaseLookup` or `FhirLookup` connection when its lookup executor is built, at load, reload or
> start, not at each call; under the audited `[security].block_unlisted_outbound = false` opt-out an
> empty list checks nothing. The read-only off-loop `db_lookup` limits what the engine
> hands admin code, not what admin code may do. In no mode does either stop admin code opening a
> socket or a database connection of its own: in-process at `mode=off`, and in the worker as the
> residual *The boundary confines the address space, not the machine* says. The one-way import
> boundary is a rule on the engine's own packages and the client roots
> `tests/test_dependency_boundaries.py` walks; it does not bound what a deployment's config modules
> import. The parser caps bound input, not what admin code does with it. Read the list as limits
> the engine keeps on itself, and on what it hands admin code, never as a line drawn around admin
> code.

The forcing constraints on any fix:

- **Byte-identical, zero-overhead default.** The overwhelming majority of deployments run trusted
  admin code and cannot pay an isolation tax. The default MUST be indistinguishable from today.
- **Throughput.** A per-message `fork`/spawn would destroy the throughput target — isolation must
  reuse a long-lived worker.
- **Reliability / purity (CLAUDE.md §2).** At-least-once re-runs a router/transform and *"relies on
  a re-run re-deriving identical output"*; isolation must not change the result or the disposition,
  and any isolation fault must fail the message's call **post-ACK**, for the
  `[delivery] internal_error` policy to handle (`ERROR`/dead-letter under the default `continue`;
  under `stop` the inbound's routing or transform halts) — *"never accept-and-drop, never crash the
  connection"* (count-and-log invariant).
- **Layering (CLAUDE.md §4).** Isolation is a `pipeline/` concern — *no `api/`/`console/` imports*.
- **No new dependency without cause (CLAUDE.md §5).** Prefer stdlib.

## Decision

Add an **opt-in `[sandbox]` section** that, when `mode=subprocess`, runs each inbound's
Router/Handler in a **persistent per-inbound worker subprocess**; `mode=off` (the default) runs them
in-process, byte-identically and with zero overhead.

- **Approach (B) SUBPROCESS, stdlib-only.** `pipeline/sandbox.py` (`SandboxPolicy`, `SandboxSession`,
  `run_sandboxed`, `SandboxError`) + `pipeline/_sandbox_worker.py` (the child, launched with the
  command line that `messagefoundry.childenv.python_child_argv` builds for
  `messagefoundry.pipeline.sandbox.WORKER_MODULE`, not a bare `python -m`; that function's
  docstring says what it adds). No new dependency. **RestrictedPython is
  rejected** — it is not hard isolation (it restricts an AST but shares the address space) and would
  add a dependency.
- **Persistent per-inbound worker, never a per-message fork.** The child is spawned lazily on first
  dispatch, reused across messages, and reaped at `stop()`. It loads **its own** `Registry` from the
  same `config_dir` (the unchanged safe-source loader) and looks the Router/Handler up **by name** —
  the "fn-selector"; the parent marshals `(id, phase, name, payload, run_context)` over a
  length-prefixed **non-executing** pipe codec and gets back a *description* of the return value.
- **The IPC codec is part of the boundary, not plumbing (amended — see "IPC codec" below).** Both
  legs speak **MFW2** (`pipeline/_sandbox_codec.py`): a segmented, closed-tag JSON wire whose decode
  path is `json.loads` + `bytes.decode` and a literal tag match. Nothing is pickled in either
  direction, in either process.
- **The boundary is the win.** The child constructs only the message *graph* — never the store, DEK,
  crypto, or sockets — so admin code physically cannot reach the parent's secrets/audit chain across
  the process boundary. Defence-in-depth on top: a **forbidden-import guard** (a `sys.meta_path`
  finder that denies `socket`/`ssl`/store/crypto/transports/api, with those already-cached modules
  purged so a cached import re-triggers it), a **parent-enforced wall-clock cap** (the authoritative
  bound on every platform — the parent kills a worker that overruns it) plus a POSIX memory
  backstop inside the child where `resource` exists (a no-op on Windows; on Linux `RLIMIT_DATA` as
  headroom above the loaded graph, see the 2026-10-11 amendment below). There is no
  CPU-time limit beyond the wall cap (see "POSIX CPU limit dropped" below).
  The import guard is **defence-in-depth only** and must never be cited as a compensating control: a
  module imported before the finder goes up keeps a live reference (`urllib.request.socket` is the
  real socket module inside a sandboxed Handler), so the address-space boundary and the codec are the
  load-bearing controls.
- **Interposition at the `route_only`/`transform_one` seam.** A `sandbox`/`run_context` pair threads
  through those two functions; `sandbox=None`/`mode=off` is the existing in-process line verbatim (so
  it **composes** with the ADR 0072 `tracer`). The live `wiring_runner` dispatch sites build the
  per-phase `RunContext` on the loop (as today) and pass it — `loop.run_in_executor`/`to_thread` do
  not copy contextvars across a process, so the RunContext is **re-marshalled** and the child
  re-establishes `run_contexts(rc, phase)` itself.
- **Engine-side validation stays engine-side.** The worker describes only the *shape* of the
  Router/Handler result; the fail-closed unknown-handler / unknown-outbound validation in
  `route_only`/`transform_one` runs in the **parent**, so a compromised worker cannot smuggle an
  unknown destination past the graph. That claim is only load-bearing because the codec builds
  nothing but plain data *before* that validation runs — under the original pickle pipe the name
  validation ran long after `pickle.loads` had already executed whatever the child sent.
  *Amended 2026-11-28 (BACKLOG #5780):* the worker also applies `route_only`'s name rule to a Router
  return holding a non-`str` name, so the refusal's text inside the parent's `SandboxError` is the
  `mode=off` text. The parent's own check is unchanged and stays the control.
- **`db_lookup`/`fhir_lookup` in the sandbox = FORBIDDEN, fail-closed (this PR).** They bridge back
  onto the engine event loop via `run_coroutine_threadsafe`, which a subprocess boundary breaks. A
  sandboxed Handler that calls one gets a clear refusal, a `DbLookupError` or `FhirLookupError`; one
  the Handler lets escape fails the call as a `SandboxError`, which the `[delivery] internal_error`
  policy handles as the next bullet says. A Handler that needs live enrichment runs with `mode=off`
  (per-policy). Forward-over-IPC is a documented next-phase residual.
  *Corrected 2026-12-01 (vault BACKLOG #6595):* this bullet holds for `mode=subprocess` only. Since
  engine PR 2620, `mode="isolated"` (ADR 0147) brokers the two lookups through the parent, as the
  `db_lookup`/`fhir_lookup` residual's correction under *Consequences* says.
- **Isolation denial routing.** A forbidden import/op, a resource-cap overrun, a worker crash, or an
  unmarshallable payload/run-context raises `SandboxError`, which the router/transform worker hands,
  **post-ACK**, to the engine-wide `[delivery] internal_error` policy via the existing
  `_apply_router_internal_error` / `_apply_transform_internal_error` paths. Under the default,
  `continue`, the message goes to `ERROR`/dead-letter and the inbound's processing carries on. Under
  `stop` the inbound's routing or transform halts instead, with at least an `ERROR` log line and a
  `connection_stopped` alert, and the head row is re-pended, or dead-lettered once its attempts
  reach the retry cap; [CONFIGURATION.md, `[delivery]`](../CONFIGURATION.md#delivery), row
  `internal_error`, says the rest. Either way: no NAK, never accept-and-drop, never a crashed
  connection. *Corrected 2026-11-11:* this bullet said a `SandboxError` is one *"which the
  router/transform worker routes to `ERROR`/dead-letter **post-ACK**"*, under every policy. That
  claim holds under the default `continue` and is false under `internal_error = "stop"`.
- **Load-time top-level exec is NOT sandboxed** in this PR. `_exec_module` runs admin config under
  the unchanged `_assert_safe_config_source` DACL gate (ADR 0036); sandboxing import-time exec is a
  chicken-and-egg (the worker itself must load the graph) and out of scope. `_assert_safe_config_source`
  is **not weakened**.

### POSIX CPU limit dropped (amendment, 2026-10-07)

**The owner ruled on 2026-10-07 to drop the worker's POSIX `RLIMIT_CPU` backstop and keep the wall
cap as the only CPU-time control** (vault BACKLOG #3133 part 1). The `[sandbox].cpu_seconds`
setting went with it. There is no compatibility alias, because nothing is deployed (CLAUDE.md
section 0).

**Why.** `RLIMIT_CPU` counts the CPU a process spends over its whole life. The worker is persistent
and serves many calls, so the limit was a lifetime budget rather than a per-call one. Once many
short, innocent calls added up past it, the kernel killed the worker in whichever call came next,
and, under the default `[delivery] internal_error`, that message dead-lettered. Engine PR 2084
measured it: a reused worker died on its tenth 0.15 s call. That PR stopped the bootstrap's own CPU
counting against the budget, and named a CPU kill as one, but the lifetime shape stayed. The wall
cap already bounds every call on every platform, a CPU-bound runaway included, so for the case the
backstop was there for it added only a way to fail. Vault BACKLOG #3133 listed a per-dispatch CPU
cap as the alternative to dropping it.

**What this gives up.** The limit counted the whole process, and a child inherits it, so it also
bounded CPU the wall cap never sees. That CPU now has no bound; it is recorded under "Out of scope /
honest residuals" below.

**What changed.** The worker no longer sets `RLIMIT_CPU`, and the boot frame no longer carries
`cpu_seconds`. The parent no longer reads a `SIGXCPU` exit as a CPU-cap kill, because nothing sets
the limit that sends it. A runaway call is still stopped by the wall cap and reported as the wall
cap (AC-4). `tests/test_sandbox.py::test_a_reused_worker_has_no_lifetime_cpu_budget` pins the
change on POSIX.

**What did not change.** `RLIMIT_AS` (`[sandbox].mem_mb`) is untouched and outside this ruling.
Whether it stays is still open as vault BACKLOG #3133 part 2. (Part 2 was ruled on 2026-10-11; see
the next section.) `RLIMIT_CORE` stays at zero, so a
crashing worker that holds message bodies writes no core file.

### Memory cap is headroom above the loaded graph (amendment, 2026-10-11)

**The owner ruled on 2026-10-11 to keep a memory cap and change what it measures** (owner ruling
2026-10-11, batch 290 Manager session, option "Amended fix"; vault BACKLOG #3133 part 2).

**Why.** The worker set `RLIMIT_AS` to `mem_mb` once, right after `load_config` had built the
graph. That had two faults. First, the cap covered the graph the worker had already loaded, so a
graph near or above 512 MiB left little or no room for any call. Second, `RLIMIT_AS` counts address
space, not memory in use. Each new thread gets a glibc malloc arena that reserves about 64 MiB of
address space, and that reservation stays mapped after the thread exits. So even a cap measured from
the post-load size became a lifetime budget. The review that proposed this fix measured it on WSL
with Python 3.12 and glibc: seven joined threads used about 480 of 512 MiB of headroom while resident
memory rose about 8 MiB.

**What changed.**

1. On Linux the worker reads its own `VmData` from `/proc/self/status` right after `load_config`.
   It sets `RLIMIT_DATA` to that figure plus `mem_mb`. So `mem_mb` is headroom above the loaded
   graph, and a large graph still starts.
2. `RLIMIT_DATA` counts writable private memory. A thread arena's reservation is mapped with no
   access and only becomes writable as it is used, so the reservation itself does not count. That
   alone is not enough. Once an arena has grown, glibc trims it with `MADV_DONTNEED`, which leaves
   the pages writable, so each arena's peak stays counted after its threads exit. So the parent
   also starts the worker with `MALLOC_ARENA_MAX=2`: the main arena, which can give memory back, and
   at most one thread arena, whose first heap holds at most 64 MiB. It is set only on Linux with
   a cap configured. An operator value named in
   `[sandbox].pass_environment` wins. A live thread's stack also counts, and glibc keeps up to
   about 40 MiB of exited threads' stacks mapped for reuse. So threads can still hold about
   100 MiB of the headroom, but no more, however many a worker starts.

   The review measured the two halves as separate candidates on glibc, `RLIMIT_DATA` alone and
   `MALLOC_ARENA_MAX=2` with `RLIMIT_AS`, with about the same result for its thread case. Both are
   used because each closes what the other leaves open: `RLIMIT_AS` would still count reserved
   address space outside malloc, and `MALLOC_ARENA_MAX` is a glibc setting that the free-threaded
   build's mimalloc ignores. The engine ships on the GIL build
   (`.github/workflows/freethread-smoke.yml`). **The choice was not measured again on Linux before
   it was built.** The three tests below pin it on the hosted Linux leg.
3. Elsewhere on POSIX, and on Linux before 4.7, `mem_mb` stays an absolute `RLIMIT_AS` cap, and
   the worker logs a line saying so. Resident memory is never the baseline: it would leave
   out memory the graph holds but has not touched.

   > **Amended (2026-11-24, BACKLOG #6811).** The cases this item names are not the only ones.
   > On POSIX the worker keeps the absolute `RLIMIT_AS` cap in at least these cases: a kernel
   > whose `uname` sysname is not Linux, Linux before 4.7, a kernel release with no readable
   > leading `major.minor`, and no `VmData` in `/proc/self/status`. A suffixed two-component
   > release such as `6.12-rc4` now reads its `major.minor`, where it used to read as
   > unparseable. Windows gets no memory cap, and a `setrlimit` that fails is logged and sets no
   > cap of the worker's own, though a limit it inherited still applies; neither changed.
4. A `MemoryError` while the worker runs a call or encodes its result is answered with a `fail`
   frame of kind `memory`, which names the cap. The worker then exits, and the parent reaps it, so
   memory the call left held cannot fail a later message. The parent reports that the call ran
   out of memory, with the worker's text naming the cap.

   > **Amended (2026-11-24, BACKLOG #6813).** The reply is built after the worker lets go of at
   > least the raw request frame, the decoded request and the error's traceback and chain, and
   > collects cycles. It still needs memory, so where what the call left held leaves too little,
   > no reply goes out and the parent reports a crash instead. Separately, when the write of an
   > ordinary reply fails with `OSError`, the worker logs it and exits without writing a second
   > frame.

**What this gives up.** `RLIMIT_DATA` does not count a shared mapping. Python's `mmap.mmap(-1, n)`
makes one, so a call can allocate around the cap that way. It was never a bound against admin code
that sets out to evade it; it is a backstop against a runaway. Linux before 4.7 counted only the
`brk` heap against `RLIMIT_DATA`, so on those kernels the worker keeps the absolute `RLIMIT_AS`
cap. A kernel booted with `ignore_rlimit_data` does not enforce it either, and the worker does not
detect that. The free-threaded build was not measured: if its allocator maps memory writable
before use, its reservations would count. Only a `MemoryError` recycles the worker. A call that fails in another way near the cap, such
as a thread that cannot start, or a Handler that catches the `MemoryError` itself, keeps its worker.

`tests/test_sandbox.py` pins the change on Linux; the absolute `RLIMIT_AS` arm has no test:
`test_a_graph_larger_than_mem_mb_does_not_fail_an_innocent_call`,
`test_a_runaway_allocation_hits_the_memory_cap_and_recycles_the_worker` and
`test_threads_a_call_joined_do_not_spend_the_memory_cap`. In the thread test, four threads take
turns growing malloc arenas, which the worker's `MALLOC_ARENA_MAX=2` makes them share. Its positive
control, `test_without_the_arena_limit_threads_do_spend_the_memory_cap`, runs the same calls with
`MALLOC_ARENA_MAX=64`, so each thread grows its own arena, and expects the innocent call after them
to run out of memory. The control runs only on glibc, the GIL build, and overcommit not in mode 2.

### IPC codec (amendment — MFW2, replaces the pickle pipe)

The original decision marshalled both directions with `pickle`, justified as "a private pipe between
the engine and its own spawned worker — never external/untrusted data". **That premise was false in
the child→parent direction**, and CLAUDE.md §11 forbids a compensating control resting on a false
premise. Two facts make it false:

1. The child runs exactly the code this ADR exists to distrust. A Handler returning an object with a
   custom `__reduce__` executed arbitrary code **in the engine parent**, because the parent's reader
   thread called `pickle.loads` on the response frame *before* any envelope inspection. That is a
   complete bypass of the address-space boundary, inside this ADR's own threat model.
2. `subprocess`/`os`/`ctypes` are importable inside the sandbox, and a **grandchild** the Handler
   spawns inherits fd 1 (the response pipe) and survives `proc.kill()`. It can write a frame at any
   later moment.

So **both legs are untrusted by contract** and both speak the same schema — one review, one fuzz
target, no `pickle` import left to mis-suppress:

- **Wire.** Outer `>I length || body` (64 MiB cap, unchanged). The body is *segmented*:
  `>I header_len || header_json || ( >I blob_len || blob_bytes )*`, so a large message payload never
  round-trips through JSON string escaping. Bounds: header ≤ 64 MiB, ≤ 65536 segments, value nesting
  ≤ 256 — each an independent fail-closed rejection. The header bound is deliberately the frame
  bound and nothing tighter: a request header carries the whole `reference_view`, so a 16 MiB header
  cap was in practice a ~700k-entry ceiling on reference tables that, under the default
  `[delivery] internal_error`, dead-lettered **every** message on a bigger graph while `mode=off`
  served it, and the outer framing already refuses an over-cap frame before a byte is parsed. A
  fail-closed cap must be sized against real traffic or it is an outage.
- **Closed grammar.** Containers are tagged (`{"l":…}` list, `{"p":…}` tuple, `{"d":[[k,v],…]}` dict,
  `{"b":…}` bytes, `{"f":…}` non-finite float, `{"D"/"E"/"T":…}` datetime/date/time), so a bare array
  is illegal at value level and nothing needs escaping. Decoding is `json.loads` + `bytes.decode` +
  a literal tag match calling ordinary constructors — it cannot name a type, import a module, or
  reach `__reduce__`. An ADR 0028 `mfb64:v1:` body is already an ASCII `str` and rides as one; it is
  explicitly **not** re-wrapped through the bytes tag.
- **Segment discipline.** References are strictly sequential and exactly-once (a cursor; decode
  succeeds only if every segment was consumed), so the one silent failure mode of an indirection
  table — cross-wiring one `Send`'s PHI body onto another `Send`'s destination — is unreachable by
  construction, not merely untested.
- **A frame answers a request, or the worker is dropped.** Every dispatch mints a fresh
  `secrets.token_hex(16)` id and a response must echo the whole `(id, phase, name)` triple; *and* the
  parent drops the worker on a frame it finds queued **before** a dispatch or left over **after** its
  answer, at the two checks AC-10's 2026-11-09 amendment names. One the check after an answer finds
  fails that call closed; one found before a request costs the message one retry on a fresh worker.
  That amendment says when each check misses a frame, and points to when a retried message's call
  fails.
  Both halves are needed, and a first attempt at this shipped only the weaker one: a derivable id
  (a per-spawn nonce plus a counter, both visible to the child) let the code running dispatch *N*
  compute *N+1*'s id and pre-stage its answer, so a benign sibling Handler's delivery was silently
  replaced by attacker-chosen content on a message it never saw — for `phase="accepts"`, a
  routing-verdict flip with no `ERROR` and no disposition anomaly. A random per-dispatch id is not
  derivable, and the worker only learns it from the request frame. The parent checks that nothing is
  queued before it encodes and writes that frame, so the check proves nothing about a frame arriving
  after it; AC-10's amendment says what such a frame meets, and the grandchild residual says how one
  can carry the right id. A **dead peer** is deliberately not the same event as a stray frame: EOF is a
  parent-private sentinel with no wire form, so it proves nothing
  about trust. It reaps the worker without failing a call that already holds a correlation-proven
  answer — treating it as a forgery would fail closed on a signal that carries no information.
  **What this is not.** It does not confine one Handler from another *inside* a worker: code running a
  dispatch is handed that dispatch's id, and it could equally rebind a sibling in the child's own
  registry. `mode=off` draws no such line either — see the residuals. *Corrected 2026-11-10:* this
  bullet was headed *"or the worker dies"*, called a frame before a dispatch fatal, and said the
  request is written *"only after proving nothing is already queued"*.
- **Result parity.** The child materialises a router result with `_handler_names`' own logic (so a
  documented-supported **generator Router**, which is unpicklable, now works under `mode=subprocess`)
  and — since the 2026-08-04 amendment — a transform result with `_partition`'s own logic, the shared
  `wiring.handler_result_items` rule. A **container** return (list, tuple, set, generator) is described
  element-wise, so both modes deliver the **same `Send`s, into the same three partitions**; anything
  that rule does not recognise as a container stays a single item, and a `Send` **subclass** still
  delivers, byte-identically to `mode=off`. **Amended 2026-09-14 (BACKLOG #1687):** this bullet said an
  item `_partition` would ignore is *"described rather than omitted, so it still drops"*. Neither side
  ignores one any more — both test admissibility against one shared rule
  (`wiring.handler_item_fault`) and **raise**, so the `Ignored` placeholder and its `"other"` wire tag
  are gone and the grammar closed to three item tags. Parity is unchanged and is now over the verdict
  as well as the partitions. The materialization runs inside the child's `with run_contexts(...)`,
  so a **generator Handler's** lazily-executed body sees the same run-scoped providers (`code_set`,
  `state_get`, …) it sees under `mode=off` — materialising it later, at describe time, would make those
  raise under `mode=subprocess` only.
  - **CAUTION — parity is over the delivered set, not the order, for an unordered container.** An *ordered*
    container (list, tuple, generator) delivers in its own order under either mode. A **`set`** has no
    defined iteration order — `Send` is a frozen dataclass hashed on its fields and `str` hashing is
    seeded per process — so the child, being a **different process**, materialises it in a different
    order than the parent would (measured: a six-element set iterated in a different order in **all
    four** independent process pairs probed). Fan-out order from a
    `set` is therefore unspecified in *both* modes and is **not** a mode-parity obligation; only the
    multiset is. This is a property of `set`, not of the sandbox: the same non-reproducibility appears
    across a crash re-run at `mode=off`. See `wiring.handler_result_items` for the full statement and
    `docs/CONNECTIONS.md` for the author-facing steer toward ordered containers.
  - **Residual (mode-independent, recorded in [ADR 0072](0072-traced-dryrun-mode.md) §6 gate 1 —
    do not restate it here):** a generator Handler is not execution-traced and its per-invocation
    `sends` are empty. It reproduces at `mode=off`, so it is not a sandbox residual; it is noted here
    only because this bullet is where a reader meets generator Handlers.
- **`Send` carries encoded text, never a live `Message`.** The sole parent-side consumer already
  reduces it to a `str`, so the parent's `Send(...)` rebuild is a provable no-op for ADR 0104's
  copy-on-Send choke point instead of taking a second snapshot.
- **`code_sets` are hoisted off the per-dispatch frame** (they were ~430 KB / ~4.6 ms per message on
  a realistic crosswalk) and travel **once per spawn in the `boot` frame** instead. The engine's
  tables are the source of truth on both sides, so the child cannot diverge from `mode=off`. A first
  attempt let the child re-read `codesets/` itself and pinned a SHA-256 digest to *detect* the
  divergence — which converted a fail-open hazard into a worse fail-closed one: after any routine
  respawn (a wall-cap kill, a crash) following an unreloaded `codesets/` edit, every message on that
  inbound dead-lettered permanently under the default `[delivery] internal_error`, burning a full
  config load per attempt. Sending the tables removes the hazard rather than detecting it.
- **A lookup table travels in one of two forms, and they decode identically.** A crosswalk is
  overwhelmingly `str -> short str`; those tables ride as a single plain JSON object so the C
  encoder/decoder does the walk, and anything else falls back to the tagged per-entry form. The
  compact form is an *encoding*, not a grammar relaxation — the decoder still proves every value is a
  `str`. Without it the per-entry Python walk over `reference_view` made `mode=subprocess` ~5×
  slower per message than the pickle it replaced on a 20k-entry table. With it, that table costs
  ~1.4× the pickle round-trip (4.5 ms vs 3.3 ms of marshalling; ~6.2 ms end-to-end per dispatch,
  ~0.19 ms with no reference view) — the standing price of a non-executing wire.
  **Corrected 2026-09-04 (BACKLOG #1194): this line used to call that "well inside the ~60 msg/s
  per-interface end-to-end bound", which set a PER-DISPATCH cost against a PER-MESSAGE bound.** A
  message that routes to one handler pays the cost twice — one router dispatch and one transform
  dispatch — on the same serialized per-inbound worker. Re-measured against an artifact
  ([`docs/benchmarks/results/2026-09-04-adr0087-sandbox-dispatch/`](../benchmarks/results/2026-09-04-adr0087-sandbox-dispatch/README.md),
  instrument `scripts/bench/sandbox_dispatch.py`): the no-reference figure holds at ~0.19 ms per
  dispatch, so the shipped posture costs **0.40 ms per message** (±3 percent over five runs); the
  20k-table case costs **about 16 ms per message**, a sandbox-only per-lane ceiling of roughly
  61–66 msg/s — the whole of that stated budget, not a slice of it.
- **`CapturedResponse` relocated** to the store-free `config/response.py` (re-exported from
  `store/store.py`). It is what `response_view` carries, and `messagefoundry.store` is on the
  forbidden-import list — so `mode=subprocess` plus a LOOPBACK inbound with a correlated reply was
  **100% non-functional** before this amendment.
- **Framing vs decoding are separated.** The parent's daemon reader thread does framing only; a
  rejection there would have been a silent reader death and a wall-cap *hang*, not a fail-closed
  error. Decoding happens on the dispatch thread inside its existing `try`. `SandboxCodecError`
  subclasses `SandboxError`, so the documented "raises `SandboxError`" contract still holds.

## Acceptance Criteria

- **AC-1** — WHERE `[sandbox].mode=off` (the default), THE SYSTEM SHALL run a Router and a Handler
  in-process and return a result byte-identical to a direct call, spawning no subprocess.
  → `tests/test_sandbox.py::test_mode_off_session_is_byte_identical_and_never_spawns`
- **AC-2** — WHERE `[sandbox].mode=subprocess`, THE SYSTEM SHALL return a Router/Handler result
  byte-identical to the in-process path for a benign function.
  → `tests/test_sandbox.py::test_subprocess_parity_router_and_handler`
- **AC-3** — WHEN a sandboxed Handler performs a forbidden op (imports `socket`), THE SYSTEM SHALL
  deny it with `SandboxError` and keep the persistent worker usable for the next message.
  → `tests/test_sandbox.py::test_forbidden_import_is_denied_and_worker_survives`
- **AC-4** — IF a sandboxed Router/Handler exceeds its wall cap (a busy-loop), THEN THE SYSTEM SHALL
  cap and terminate it (not wedge intake) and transparently respawn for the next message.
  → `tests/test_sandbox.py::test_busy_loop_is_wall_capped_and_recovers`
- **AC-5** — IF a sandboxed Handler calls `db_lookup`/`fhir_lookup`, THEN THE SYSTEM SHALL fail
  closed with `SandboxError`.
  → `tests/test_sandbox.py::test_db_lookup_in_sandbox_fails_closed`
  *Corrected 2026-12-01 (vault BACKLOG #6595):* "a sandboxed Handler" now means one at
  `mode=subprocess`. At `mode="isolated"` ADR 0147 brokers the lookup instead, so this criterion does
  not hold there.
- **AC-6** — WHEN a Router/Handler runs in the worker, THE SYSTEM SHALL activate the marshalled
  `RunContext` in the child (e.g. `current_environment()` resolves).
  → `tests/test_sandbox.py::test_run_context_reaches_the_worker`
- **AC-7** — WHERE `[sandbox].mode=subprocess` and the engine passes its **real** `RunContext` (the
  store's live `MappingProxyType` `reference_view`/`state_view`), THE SYSTEM SHALL snapshot those
  views to marshallable dicts and process the message (route + deliver) rather than fail marshalling —
  i.e. the control processes real traffic against the default SQLite store, not just an empty
  `RunContext`.
  → `tests/test_sandbox.py::test_subprocess_marshals_live_store_run_context`,
  `tests/test_sandbox.py::test_run_context_codec_snapshots_mappingproxy_views`

### Acceptance Criteria — IPC codec amendment (MFW2)

- **AC-8** — IF a sandboxed Handler returns an object carrying a hostile `__reduce__`, THEN THE
  SYSTEM SHALL NOT execute it in the engine parent, and SHALL resolve the message byte-identically to
  `mode=off`.
  → `tests/test_sandbox.py::test_a_handler_returning_a_reduce_gadget_does_not_execute_in_the_engine`,
  `tests/test_sandbox_codec.py::test_a_reduce_gadget_never_reaches_the_parent`
- **AC-9** — WHERE a frame is malformed, over a cap, out of the closed value grammar, or out of
  segment sequence, THE SYSTEM SHALL reject it with a `SandboxError` (never a cross-wired value,
  never a hang, never a non-`SandboxError` escape).
  → `tests/test_sandbox_codec.py::test_hostile_frames_fail_closed`,
  `tests/test_sandbox_codec.py::test_blob_reference_discipline_is_exactly_once_and_sequential`
- **AC-10** — WHEN a worker writes an extra/forged response frame — whether *before* its own answer or
  staged *between* dispatches — THE SYSTEM SHALL NOT consume it as a later dispatch's answer; it SHALL
  drop that worker and fail the call closed, and the later dispatch SHALL resolve identically to
  `mode=off`. Request ids SHALL be unpredictable and never reused. A **dead peer** (EOF) is NOT a
  frame — it has no wire form — and SHALL drop the worker without
  failing a call that already has a correlation-proven answer.
  > **Amended 2026-11-09 (vault BACKLOG #3135 step 4, owner ruling 2026-11-09).** A frame found
  > waiting **before** a request still drops that worker and is still never consumed as an answer,
  > but that frame no longer fails the call: its message never reached the worker, so it is retried
  > once on a fresh worker. It still fails closed in at least the cases
  > [ADR 0187](0187-bound-the-subprocess-sandbox-worker-count-a-shared-pool-or-router-phase-only-isolation.md)
  > *Amendment B* lists, the fresh worker having a stray frame waiting too among them.
  >
  > - **The two checks run at fixed points.** `_live_worker` checks, through `_drop_unsolicited`,
  >   before every request, on every worker it hands out, a fresh one included, and before the
  >   request is encoded. `_reject_unsolicited` checks once, right after the call's answer is read.
  >   A frame left **after** an answer still fails the call closed when it is queued by the time
  >   that second check runs.
  >
  >   *Amended 2026-11-24 (vault BACKLOG #3135 step 7):* `dispatch` now also makes the check before
  >   a request a second time, after the request is encoded and right before it is written. A frame
  >   found there is handled as at `_live_worker`'s check, since it is a second `_live_worker`
  >   call: the worker is dropped and the message is retried on a fresh worker, sharing the one
  >   retry each dispatch gets, so a second stray frame fails the call. A worker found exited
  >   there, or whose EOF is queued, is replaced before the write, and the respawn bound is the
  >   dispatch's, shared by both checks. One spawned in the same dispatch is recorded as
  >   `EXITED_AFTER_BOOT`, or as `STDOUT_CLOSED` when only its EOF is found and it is still
  >   running once the EOF grace is spent, and counts toward that bound. One kept from an earlier
  >   dispatch is recorded the same way with `CRASH` in place of `EXITED_AFTER_BOOT`, writes its
  >   WARNING, and counts, unless the engine read its EOF before the first check began the pass
  >   that kept the worker. Then it is
  >   handled as at the first check: found exited, it is replaced with no cause recorded and is not
  >   counted; found by its EOF, it is reaped with no cause, or recorded as `STDOUT_CLOSED` when it
  >   is still running once the grace is spent, and counts. So a kept worker that died before the
  >   first check is still recorded as `CRASH` when the engine read its EOF only after that pass
  >   began, or read none because another holder, such as a grandchild, kept its response pipe
  >   open (`_died_before_first_check` in `messagefoundry/pipeline/sandbox.py`).
  > - **A call refused at encode reads nothing after its check.** A request the engine cannot
  >   encode, or one over the frame cap, fails only its message and keeps its worker. A frame that
  >   arrives after that call's check before its request is not read by that call.
  > - **A frame that arrives later meets at least these outcomes.** On a worker still kept, the
  >   next call's check before its request finds it, and that message is retried. One that arrives
  >   after that check, and ahead of that call's answer, is read in its place. It is rejected as an
  >   invalid frame, and the call fails as an internal error, which the `[delivery] internal_error`
  >   policy then handles, unless it is a well-formed answer to that very request, which is taken as
  >   the answer, or, at `mode=isolated`, a well-formed lookup for that request carrying the next
  >   sequence number, which is brokered like the worker's own. So in that window the later dispatch
  >   does not resolve as `mode=off` does, a case the SHALL above does not except. **The condition
  >   for every forged-answer case in this bullet,** a forged lookup aside: no other frame is queued when
  >   `_reject_unsolicited(..., "after")` runs, right after the forged answer is read, which a writer
  >   that reads the whole request frame from fd 0 can meet, since the worker then reads no request
  >   and writes no answer. What the
  >   forged answer then does is in `dispatch` in `messagefoundry/pipeline/sandbox.py`, and an answer's
  >   fail kinds are the fail kinds `_answer` in `_sandbox_codec.py` accepts. Two cases in this
  >   amendment are accepted by the owner (records d20261110T144543956-d8f55a and
  >   d20261110T165507353-b70f7b), each only in the scope its record gives as the owner's scope
  >   rulings cited with it widen it; *Owner acceptances* below cites the records and those rulings. Only a writer that knows the request's id can forge a frame that
  >   carries that id: at least a grandchild or same-UID process that read the request (the
  >   grandchild residual below), and code running in the worker (the residual on one Handler not
  >   confined from another). One that arrives after that call's answer meets that call's own check
  >   after its answer, or carries on to the next call. A frame still queued when its worker is
  >   respawned is discarded unexamined, since a respawn starts a fresh queue and new pipes.
  >
  >   *Amended 2026-11-24 (vault BACKLOG #3135 step 7):* in this bullet, the check before a
  >   request that a frame arrives after is now the second one, made right before the write. A
  >   frame the reader has queued while the request was encoded is found there and handled as at
  >   the first check. So the window this bullet describes narrows by the time the request takes
  >   to encode, to frames queued after that second check and ahead of the call's answer. It is
  >   not closed.
  >
  >   *Amended 2026-11-27 (vault BACKLOG #3135 steps 11 and 12):* this bullet says two cases in
  >   this amendment are accepted. The note *Owner acceptance 2026-11-27*, after the Manager's
  >   2026-11-10 list below, records the owner accepting two more: the forged lookup in this
  >   bullet, and the desync of the next message after a partial read of the request pipe and a
  >   forged answer that keeps the worker. Each was accepted by choosing an option whose
  >   description, in the Manager's words, gives its scope; that note cites the records and quotes
  >   both descriptions as the Manager's words.
  > - **A length header over the frame cap.** How the engine handles one is new since vault BACKLOG
  >   #3135, not a carried-over rule; the worker's own reader still treats one as a dead peer.
  >   Before vault BACKLOG #3135 the engine read such a header as a dead peer: at least, in the
  >   answer slot the call failed as a crash, after an answer the worker was reaped and the answer
  >   stood, before a request the message went to a respawn, and at boot it read as the worker
  >   exiting during boot. The engine now reads it as a frame: at least, it counts as a stray frame
  >   at both checks, failing the call closed after an answer and retrying the message before a
  >   request, as an invalid frame in the answer slot, and as a rejected boot reply at boot.
  >
  > Every kill records a cause; ADR 0187 *Amendment B* says which kills write a WARNING.
  >
  > *Added 2026-11-10, after the owner's ruling and not part of it:* at least the list form, the encode-refusal
  > bullet, the `mode=isolated` lookup case, the forged answer that carries the id, the boot leg
  > of the over-cap bullet, and the pointer to the owner acceptances.
  >
  > **Owner acceptances 2026-11-10.** Two cases are accepted by the owner (the two acceptance records
  > below, each with a scope ruling beside it), each
  > until a fix narrows or closes it. The fixes are to be added as steps on vault
  > BACKLOG #3135 (ledger ruling R2).
  >
  > - **Record d20261110T144543956-d8f55a:** a stray frame that arrives after a call's check before
  >   its request and ahead of its answer, in the record's words, *"dead-letters that message"*. Record
  >   d20261110T193056983-46d125: asked whether acceptance d20261110T144543956-d8f55a covers every
  >   `[delivery] internal_error` policy, the owner answered *"Yes, any policy"*, so the case is
  >   accepted under every such policy, where the call fails and that policy handles it,
  >   `internal_error=stop` included.
  >
  >   *Note 2026-11-24 (vault BACKLOG #3135 step 7), not the owner's words:* a fix narrowed this
  >   window; the AC-10 amendment's second check, above, says how. A frame that arrives between that
  >   check and the call's answer is still read in the answer slot. The acceptance ran until a fix
  >   narrows or closes the window. The owner ruling of 2026-11-24 recorded under the next record
  >   asked whether this acceptance carries over to what remains after steps 7 and 8, and the owner
  >   answered *"Carry over; merge"*. This note reads that answer as carrying this acceptance over
  >   to the window that remains after step 7, in the scope the record and its 2026-11-10 scope
  >   ruling give it.
  > - **Record d20261110T165507353-b70f7b:** a grandchild that inherits the worker's request pipe
  >   (fd 0) can read a later request's id and forge an answer that the engine accepts as that
  >   message's result. This falls under this ADR's no-confinement residual, until a fix closes
  >   the fd-0 path. *Not the record's words:* the condition under which the engine accepts such an
  >   answer is the one in bold, *The condition for every forged-answer case in this bullet*, in
  >   this amendment's bullet *A frame that arrives later meets at least these outcomes*. Record
  >   d20261110T193058718-c708c5: asked whether acceptance d20261110T165507353-b70f7b covers forged
  >   fail answers too, the owner answered *"Yes, all answer kinds"*, so it covers a forged answer
  >   of every kind, `ok`, `denied`, `error` and `memory`, including the false `MEMORY_CAP` kill
  >   cause a forged `memory` answer records.
  >
  >   *Note 2026-11-24 (vault BACKLOG #3135 step 8), not the owner's words:* the inheritance path
  >   this record names, through fd 0, is closed for a process that runs a new program, except on
  >   Windows when the worker is started through a virtual environment's `python.exe` launcher,
  >   which hands the worker a second inheritable handle to the pipe that is not closed. That is
  >   not an edge case: the installer's default Windows engine is a virtual environment
  >   ([SERVICE.md](../SERVICE.md), *Install the engine where only administrators can write*), so
  >   on Windows this exception is the default. The worker moves its
  >   request pipe to a non-inheritable descriptor and points fd 0 at the null device before it
  >   reads the boot frame (`_detach_request_pipe` in `messagefoundry/pipeline/_sandbox_worker.py`),
  >   so a process a Handler starts with `subprocess`, with its descriptors inherited or not, finds
  >   no pipe on fd 0. At least these still reach the pipe: a POSIX `fork` with no `exec` keeps
  >   every descriptor, the private one included, which is code from the worker's own image; code
  >   running in the worker; and the `/proc` and Windows routes listed below. Where this ADR names
  >   `/proc/<pid>/fd/0` as the request pipe, the pipe is now at the private descriptor's
  >   `/proc/<pid>/fd/<n>` instead, and fd 0 is the null device; the route is otherwise as
  >   described. Where it speaks of reading fd 0, read the private descriptor.
  >
  >   *Owner ruling 2026-11-24, in the batch 673 Manager's chat:* asked whether acceptances
  >   d20261110T144543956-d8f55a and d20261110T165507353-b70f7b carry over to the routes that remain
  >   after steps 7 and 8 (fork without exec, `/proc`, Windows handle duplication, and the venv
  >   `python.exe` launcher's second inheritable pipe handle), the owner answered *"Carry over;
  >   merge"*. *Not the owner's words:* this note reads the answer as carrying both acceptances over
  >   to those routes, so a forged answer through one of them is accepted in the scope each record
  >   and its 2026-11-10 scope ruling give it, including the `/proc` and Windows handle-duplication
  >   routes the Manager's 2026-11-10 reading below lists as accepted by neither record.
  >
  > *The Manager's 2026-11-10 reading of the code and the two records, not the owner's words:* at
  > least these are not accepted by either owner record, and each is to be added as a step on vault
  > BACKLOG #3135 (ledger ruling R2).
  >
  > - On Linux, a forged answer from a same-UID process that opened the worker's `/proc/<pid>/fd/0`
  >   or `/proc/<pid>/fd/1`, since the engine reads answers from the worker's stdout.
  > - On Windows, a forged answer from a same-user process that duplicated the worker's pipe handles.
  > - A forged lookup at `mode=isolated`, read after a call's check before its request and ahead of
  >   its answer.
  > - The desync of the next message after a partial read of fd 0 and a forged answer that keeps
  >   the worker.
  >
  > A forged answer from code running in the worker is not in this list: it falls under the residual
  > *One Handler is not confined from another inside a worker*.
  >
  > Closing the fd-0 path alone does not close the `/proc` route; see the grandchild residual.
  >
  > *Note 2026-11-24, not the owner's words:* the first two items in this list fall under the
  > owner ruling of 2026-11-24 recorded under record d20261110T165507353-b70f7b above, as the note
  > beside that ruling reads it. The last two are not named in that ruling.
  >
  > *Owner acceptance 2026-11-27, in Manager jennings's chat (CLI session id
  > `55031921-87e7-4ad3-813a-9cea7ef223de`):* asked in two questions, in the Manager's own wording,
  > whether to accept the cases the last two items in this list name (vault BACKLOG #3135 steps 11
  > and 12), the owner chose the option *"Accept it (Recommended)"* for step 11 and the option
  > *"Accept it (Recommended)"* for step 12 (records d20261127T133719996-73a18d for step 11 and
  > d20261127T133721848-3b2fdf for step 12). Each option carried a description that gave its
  > scope, in the Manager's words and not the owner's: for step 11 *"Same scope as owner record
  > d20261110T165507353-b70f7b and its 2026-11-24 carry-over."* and for step 12 *"Same scope as
  > d20261110T165507353-b70f7b and its carry-over."* Any scope text in the two records is the
  > Manager's too. *Not the owner's words:* a forged lookup's reply is written to the request pipe, which the forger can read
  > (`_serve_bounded` in `messagefoundry/pipeline/sandbox.py`).
  → `tests/test_sandbox.py::test_a_desynced_or_forged_response_is_rejected`,
  `tests/test_sandbox.py::test_a_frame_staged_between_dispatches_can_never_answer_the_next_one`,
  `tests/test_sandbox.py::test_a_dead_peer_is_not_treated_as_a_forged_frame`,
  `tests/test_sandbox.py::test_request_ids_are_unpredictable_and_never_reused`,
  `tests/test_sandbox_codec.py::test_hostile_frames_fail_closed[name_mismatch]`,
  `tests/test_sandbox.py::test_a_stray_frame_queued_after_the_check_is_found_before_the_request_is_written`,
  `tests/test_sandbox.py::test_the_second_check_shares_the_one_retry_a_dispatch_gets`,
  `tests/test_sandbox.py::test_a_process_a_handler_spawns_does_not_get_the_request_pipe_on_fd_0`,
  `tests/test_sandbox.py::test_the_request_pipe_leaves_fd_0_before_any_admin_code_runs`,
  `tests/test_sandbox.py::test_a_worker_that_dies_while_its_request_is_encoded_is_replaced_before_the_write`,
  `tests/test_sandbox.py::test_a_worker_booted_in_the_dispatch_that_dies_during_encode_is_recorded`,
  `tests/test_sandbox.py::test_a_kept_worker_already_dying_at_the_first_check_is_not_recorded_as_a_crash`,
  `tests/test_sandbox.py::test_a_detach_that_fails_after_its_dup_hands_back_the_private_copy`,
  `tests/test_sandbox.py::test_a_detach_refusal_drains_the_boot_frame_and_reports_its_reason`,
  `tests/test_sandbox.py::test_the_private_request_pipe_is_not_inheritable`
- **AC-11** — WHERE `[sandbox].mode=subprocess`, THE SYSTEM SHALL route a **generator** Router
  identically to `mode=off` (under the default `[delivery] internal_error` it previously
  dead-lettered every message), and SHALL preserve `_partition` parity for **every** return shape —
  where, since the 2026-08-04 amendment, a tuple/set/generator of `Send`s **delivers** in both modes
  (BACKLOG #341) and a `Send` subclass still delivers. Parity is over the **multiset** of items in
  each of the three partitions, plus their **order for an ordered container**; a `set` return has no
  defined iteration order in either mode, so its fan-out order is explicitly **not** covered by this
  SHALL (see the Result-parity bullet).
  **Amended 2026-09-14 (BACKLOG #1687).** This criterion read *"and a non-iterable unrecognized
  value (a bare `int`, a `__reduce__` gadget) still drops"*. It no longer drops in either mode: both
  sides now test admissibility against the one shared rule (`wiring.handler_item_fault`) and
  **raise** — the parent a `ValueError` from `_partition`, the child a codec rejection its parent
  re-raises as `SandboxError` — so the transform worker hands the `[delivery] internal_error` policy
  a fault through `_apply_transform_internal_error`, or the router worker through
  `_apply_router_internal_error` where the ADR 0057 inline fast path ran the transform inside it
  (`ERROR`/dead-letter under the default `continue`; under `stop` the stage that ran it halts),
  instead of a `FILTERED` that reads as a deliberate decline. The SHALL itself is
  unchanged: parity is still over every shape, and the shapes that moved moved in BOTH modes
  together, which is the property this criterion exists to hold.
  WHERE the Handler is a **generator**, its body SHALL execute inside the child's run context, so a
  run-scoped accessor within it resolves as it does under `mode=off` rather than raising.
  → `tests/test_sandbox.py::test_generator_router_routes_under_mode_subprocess`,
  `tests/test_sandbox_codec.py::test_partition_parity_table`,
  `tests/test_sandbox_codec.py::test_partition_parity_table_rejects`,
  `tests/test_sandbox_codec.py::test_an_empty_dict_return_still_filters`,
  `tests/test_sandbox.py::test_a_generator_handler_delivers_under_mode_subprocess`,
  `tests/test_sandbox.py::test_a_generator_handlers_body_runs_inside_the_childs_run_context`,
  `tests/test_sandbox_codec.py::test_handler_result_items_treats_a_str_as_a_single_value`
- **AC-12** — WHERE the engine publishes code-set tables, THE SYSTEM SHALL serve **those** tables to a
  sandboxed Router/Handler — including after a transparent respawn that follows a `codesets/` edit
  made without a `/config/reload` — and the per-dispatch frame SHALL carry no code-set bytes.
  → `tests/test_sandbox.py::test_an_unreloaded_codeset_edit_does_not_brick_the_inbound`,
  `tests/test_sandbox.py::test_the_engines_code_sets_win_over_the_childs_own_load`,
  `tests/test_sandbox.py::test_code_sets_reach_the_child_without_travelling_per_dispatch`,
  `tests/test_sandbox.py::test_code_sets_are_loaded_by_the_child_and_resolve`,
  `tests/test_sandbox_codec.py::test_code_sets_round_trip_through_the_boot_frame`
- **AC-13** — WHERE a sandboxed Handler reads a captured reply (`response_get`), THE SYSTEM SHALL
  deliver the same result as `mode=off` (previously the child died on the forbidden
  `messagefoundry.store` import, making the feature combination non-functional).
  → `tests/test_sandbox.py::test_response_view_reaches_a_sandboxed_handler`
- **AC-14** — WHERE a value crosses the boundary that `mode=off` accepts — a large `reference_view`,
  a deeply nested `SetState` value — THE SYSTEM SHALL marshal it rather than fail the message's call
  (a dead-letter under the default `[delivery] internal_error`), so no codec bound is a
  mode-dependent behaviour change.
  → `tests/test_sandbox_codec.py::test_the_header_cap_is_the_frame_cap_and_nothing_tighter`,
  `tests/test_sandbox_codec.py::test_a_large_reference_view_round_trips`,
  `tests/test_sandbox_codec.py::test_a_deeply_nested_value_is_not_a_mode_dependent_dead_letter`
- **AC-15** — WHERE a Router *mutates* its payload (a contract violation — Routers must be pure), THE
  SYSTEM's routing decision under `mode=subprocess` MAY differ from `mode=off`, and that difference
  SHALL be pinned by a test rather than left to drift. This is the one place `[sandbox].mode` is not
  transparent; it is a residual, not a guarantee — see "Out of scope / honest residuals".
  → `tests/test_sandbox.py::test_a_mutating_router_is_the_one_documented_mode_divergence`
- **AC-16** — WHERE `[sandbox].mode=subprocess` on Linux, THE SYSTEM SHALL measure `[sandbox].mem_mb`
  as headroom above the worker's memory once its graph is loaded, SHALL NOT count address space that
  a joined thread only reserved, SHALL NOT let joined threads' malloc arenas keep more than two
  arenas' peak counted, and IF a call runs out of memory THEN SHALL report the memory cap and start a
  fresh worker for the next message (amendment of 2026-10-11).
  → `tests/test_sandbox.py::test_a_graph_larger_than_mem_mb_does_not_fail_an_innocent_call`,
  `tests/test_sandbox.py::test_a_runaway_allocation_hits_the_memory_cap_and_recycles_the_worker`,
  `tests/test_sandbox.py::test_threads_a_call_joined_do_not_spend_the_memory_cap`,
  `tests/test_sandbox.py::test_without_the_arena_limit_threads_do_spend_the_memory_cap`

## Options considered

1. **Persistent per-inbound subprocess worker, stdlib-only — CHOSEN.** Real address-space boundary;
   reuse amortizes spawn cost; no new dependency; `mode=off` stays byte-identical.
2. **RestrictedPython / AST restriction — Rejected.** Not hard isolation (shared heap, key, audit
   chain); adds a dependency; a determined admin bypasses it.
3. **Per-message `fork`/spawn — Rejected.** Destroys the throughput target; not viable on Windows
   (spawn, not fork).
4. **Container/OS sandbox (seccomp/AppContainer) — Deferred.** Environment-delegated, platform-specific;
   the subprocess boundary + host controls are the pragmatic first step. Still tracked as the
   fuller-closure host control.

## Consequences

**Positive** — Genuine hard isolation of admin code from the DEK/audit-chain/sockets when enabled;
closes the heaviest WP-L3-17 (15.2.5) residual as a **residual-closure**. That closure is only as
good as the pipe: as originally shipped, the parent's `pickle.loads` of the child's frame let admin
code cross the boundary it claims to enforce, so the MFW2 amendment is what makes the claim true
rather than an enhancement on top of it. Default-off means zero overhead and byte-identical behaviour
for existing deployments; the whole existing test suite is unaffected (sandbox is `None`/off
everywhere).

> *Corrected 2026-12-01 (vault BACKLOG #6595):* the paragraph above overstates in at least three
> ways. **"Hard isolation ... from the DEK/audit-chain/sockets"** is a separate address space, not
> a hard boundary. The worker runs as the engine's operating-system account, as the DEK-in-worker
> residual's 2026-10-01 correction says, so it can read what that account can read, and the engine
> process itself at least on Windows and on Linux where the kernel's ptrace policy permits it. No OS confinement is built (ADR 0147, *Build status*), including AC-7, which would deny
> the worker the right to open or signal its parent. Sockets admin code opens itself are covered by
> the residual *The boundary confines the address space, not the machine*; whether the worker can
> reach the engine's own socket handles is not stated here, and running as the same account does not
> rule it out. **The closure** never reaches config modules' top-level code: every config module's top level runs in the engine process at every load, in every mode, as
> the residual *Load-time top-level config exec* and the `pipeline/sandbox.py` docstring say. Even
> for Router and Handler bodies, it holds only on an instance whose `[sandbox].mode` is not `off`;
> `off` is the shipped default, so on the default the residual stands as the Context states it.
>
> **Re-read trigger.** This ADR named none. A record that leans on this closure is to be re-read
> when at least one of these changes: the default of `[sandbox].mode`; the set of modes (engine PR
> 2620 added `isolated`, ADR 0147); what crosses the worker boundary, such as a brokered lookup or
> the codec; where config modules' top-level code runs; the account the worker runs as; and the
> worker's confinement, the OS confinement ADR 0147 accepts and has not built. At least the
> default of `[sandbox].mode` is pinned by tests (`tests/test_sandbox.py`,
> `tests/test_phi_logging_inventory.py`); no test ties any of these to this ADR, so the reader has
> to look.

**Negative / risks** — When enabled, each message pays a codec round-trip to the worker and the
per-inbound worker serializes that inbound's Router/Handler calls (matching the per-inbound worker
cadence). A Handler needing live enrichment cannot use the sandbox this PR. The engine builds the
`RunContext` `reference_view`/`state_view` as live `types.MappingProxyType` windows onto the store
caches; `enc_run_context` snapshots them to plain point-in-time rows **by construction** as it walks
them onto the wire — the read-only content a router/transform would have seen at that instant (re-run
stability makes a point-in-time copy the contract anyway), so `mode=subprocess` processes real
messages against the default SQLite store. Snapshotting copies the reference/state caches per
dispatch, an accepted cost of the opt-in isolation mode (`code_sets`, the largest of the three, is
hoisted out of the per-dispatch frame entirely). A value outside the closed grammar fails closed
(`SandboxError`), never silently degrading — and the reverse is also true, so a Handler returning an
exotic object now reports a *codec* rejection rather than the pickle error text it used to.

> *Corrected 2026-12-01 (vault BACKLOG #6595):* "A Handler needing live enrichment cannot use the
> sandbox this PR" holds for `mode=subprocess` only. `mode="isolated"` brokers the lookups, within
> the limits [CONFIGURATION.md, `[sandbox]`](../CONFIGURATION.md#sandbox) states under
> `mode="isolated"`.

**Per-worker footprint, measured 2026-09-04 (BACKLOG #1194) — this ADR did not state it.** The worker
is one persistent child *per inbound*, and that child costs **~50 MiB unique / ~77 MiB resident**
([the artifact](../benchmarks/results/2026-09-04-adr0087-sandbox-dispatch/README.md); a minimal
one-router one-handler graph, so it is a floor), plus a one-time spawn and config load measured in
**seconds** (1.8–2.7 s). Those are the measured numbers and they stand.

> **RETRACTED 2026-09-05, IN PLACE RATHER THAN DELETED.** This paragraph continued: *"Against the
> committed 1,500-connection target that is roughly **74 GiB** and 1,500 extra OS processes."*
> **Do not quote that figure.** It was refuted by an adversarial pass run by the seat that produced
> it, and each defect below was then re-checked against the files. **Three, each sufficient alone:**
> **(1) Wrong multiplier.** [ADR 0052](0052-enterprise-scale-target.md) AC-2 commits to *"1,500
> concurrent connections"* — **"inbound" does not appear**. Sandbox children exist per traffic-carrying
> *inbound*, so 1,500 is not the count to multiply by.
> **(2) Linearity was never measured.** Every result JSON in that artifact records
> `worker_tree_uss_mb`, `worker_tree_rss_mb` and `worker_tree_processes` **singular** — one tree, five
> files, no scaling series. A single-tree measurement was multiplied by 1,500 with nothing validating
> linearity.
> **(3) Resident set is bounded by installed RAM.** The tier is 16 GB and the bench box 31.7 GiB, so
> 74 GiB *resident* is not a quantity any sized host can exhibit; the observable outcome is paging and
> spawn failure. The right quantity for a demand figure is private commit charge.
> **The correction matters beyond the number:** an extrapolation was presented as a measurement, in a
> ratified ADR, where later readers cite it.

**The constraint that survives needs no extrapolation, and it is stronger.**
[ADR 0052](0052-enterprise-scale-target.md) AC-2 requires 1,500 concurrent connections *"without
per-connection-worker exhaustion (fd/socket/worker-task limits)"*. At `mode=subprocess` the engine
holds one persistent worker tree per traffic-carrying inbound — never pooled, never evicted — and each
is a process tree (**two** processes on Windows, per `worker_tree_processes` in every result file),
two parent daemon threads, three parent pipe fds and a job-object handle. **That is precisely the
resource class AC-2 names**, and ADR 0052 records its 1,500-connection axis as unvalidated with no
harness. The bill attaches to the per-inbound worker *cardinality*, not to the process boundary —
a bounded shared worker pool would decouple it from the connection count, and would keep the
property this ADR claims (a boundary to the **engine**) while dropping only one it already disclaims
in `sandbox.py` (the seam draws no line between admin functions). Not a defect of the opt-in mode;
it is the constraint any proposal to make `subprocess` a *default* has to clear first.

**Out of scope / honest residuals** —
- **CPU spent outside a call (added 2026-10-07).** The wall cap times one call's reply and nothing
  else. Since `RLIMIT_CPU` was dropped, nothing bounds CPU that admin code spends outside that
  window. At least three shapes: a thread a Handler or config module starts and leaves running after
  the call returns; several threads burning in parallel inside one call, up to about N times
  `wall_seconds` of CPU; and, on POSIX, a grandchild that leaves the worker's process group
  (`setsid`, a double fork), which the wall-cap kill does not reap. The old limit bounded all three.
- **DEK-in-worker:** the child never constructs the store/DEK, so there is no DEK in the worker to
  strip; if a future change loads store state at registry-build time, that must stay out of the
  child.

  **CORRECTED 2026-10-01 (vault BACKLOG #2587). The sentence above was false wherever the key
  arrives by environment variable.** It is kept as written, because this ADR was accepted with it.
  It is true of the cipher *object*: the child builds no store and no cipher. It was not true of the
  key. The worker was started with no `env=`, so it got a copy of the engine's whole environment.
  That environment holds `MEFOR_STORE_ENCRYPTION_KEY` when the key is supplied that way, and the
  store password and every `MEFOR_VALUE_*` connection secret a deployment sets. A Handler in the
  child would have read them from its own environment. This ADR never mentioned the environment,
  so nobody decided that; it was inherited.

  **What changed.** The sandbox worker, the DR hook and the engine shards are now each handed an
  environment that somebody chose. The other processes the engine starts, which run fixed system
  tools, still inherit; the guard below lists each with its reason. The sandbox worker gets an
  allowlist, and no `MEFOR_*` variable: settings load refuses one in `[sandbox].pass_environment`,
  and `worker_environment` refuses one in its extra names. It loads the snapshot its parent read and
  checked, with `load_snapshot`, not `load_config`. The worker and
  the engine shards also start by running a script, which keeps the engine's working directory off
  their import path. They start with `-P` and with the interpreter's remote debugging disabled.
  `messagefoundry/childenv.py` is the source of
  record for what each child gets and why; the `[sandbox]` and `[dr]` sections of
  [CONFIGURATION.md](../CONFIGURATION.md) say what an operator sees. A guard in
  `tests/test_child_process_environment.py` fails a process start whose environment does not come
  from that module, unless the start is listed there with its reason.

  **CORRECTED 2026-11-06 (vault BACKLOG #2587).** In the paragraph above, the two sentences from
  "The sandbox worker gets an allowlist" replace one that read "The sandbox worker gets an
  allowlist, and no `MEFOR_*` variable except one switch its own `load_config` reads." Since vault
  BACKLOG #2596 the worker runs no config-source check, and the config-source escape and its dial
  no longer cross.

  **What this does NOT claim.** An explicit environment is not an isolation boundary by itself. The
  child still runs as the engine's operating-system account, so it can still read the engine
  process, and the files that account can read, including the store and a key file. This change
  removes the direct read from the child's own environment and nothing more. Running the child as
  a different account is separate, later work (ADR 0147).

  **One new difference between the modes.** The worker loads the config directory again, in its
  own process, under the allowlisted environment. Config code that reads an environment variable
  directly, at the top of a module or inside a Router or Handler, sees it under `mode=off` and,
  unless it is on the allowlist, does not see it under `mode=subprocess`. Where the code supplies a
  default, the worker can build a different graph from the one the engine loaded.

  **Added 2026-10-01, the same change.** The worker now reports the shape of the graph it
  loaded, and the engine refuses a worker whose graph differs from its own, so the difference
  fails closed and says why. `[sandbox].pass_environment` names the extra variables a config
  needs. The `[sandbox]` section of [CONFIGURATION.md](../CONFIGURATION.md) says what is compared
  and what the setting refuses. **The comparison is of names.** Two graphs with one shape can
  still differ in what a function of the same name does, and a variable read inside a Router or
  Handler body is never compared.

  **Amended 2026-10-16 (vault BACKLOG #2724).** The comparison also covers a digest of the bytes
  of every `*.py` in the config directory, as each side's load read them. So a config file
  edited on disk since the engine loaded it refuses the next worker that starts, though every
  name matches, until a reload. A variable read inside a body is still not compared: the bytes
  match on both sides.
- **The boundary confines the address space, not the machine.** `os`/`subprocess`/`ctypes`/`sqlite3`/
  `http.client` are importable inside the sandbox, so a Handler can still read and write files, open
  network connections, and spawn processes **as the service account**. The forbidden-import guard
  narrows the obvious paths but is bypassable (a module imported before it goes up keeps a live
  reference) and carries no compensating-control weight. Least-privilege for the service account
  remains the host control that bounds this. ADR 0147 tracks the fuller closure.
- **A grandchild the Handler spawns inherits fd 1, and fd 0 too,** and can outlive the worker's
  kill, since the tree reap is best effort (BACKLOG #342). Every spawn makes new pipes and a fresh
  queue, so a survivor inherits only its own generation's pipes. It is still a same-UID process, so on
  Linux it can open a later worker's `/proc/<pid>/fd/0` and `/proc/<pid>/fd/1` and reach that worker
  the way any same-UID process can, as the 2026-11-10 correction below says. While its own worker
  lives, it can write frames into the parent's reader at any moment. The *codec* still
  bounds what any frame can construct (nothing arbitrary); the request-answer binding (a frame is
  taken as an answer only if it echoes that dispatch's id) bounds only a writer that does not know
  the id. Neither rests on the process teardown. **It can forge an answer.** fd 0 is the request
  pipe, so a grandchild alive while the worker is can read a later request frame. That read gives
  it the request's id, and it can also take some or all of the frame's bytes from the worker. It
  can then write a well-formed answer that the engine can accept as that message's result; AC-10's
  2026-11-09 amendment says when. It can also deny the feed. A frame it writes drops the worker at
  least when one of the two checks in that amendment finds it, or when it is read as an answer and
  rejected. Reading alone can starve or desynchronise the worker, and since the grandchild holds fd 1
  the engine sees no EOF, so that dispatch ends at the wall cap. Its presence alone is never
  detected, and a worker exiting mid-dispatch does not close that dispatch's answer slot to it while
  it still holds fd 1. *Corrected 2026-11-10:* this bullet said *"nothing it writes can be taken as
  an answer, and its mere presence kills the worker"*, and called the result harmless. On Linux,
  `/proc/<pid>/fd/0` and `/proc/<pid>/fd/1` are additionally openable by a same-UID process,
  so such a process can forge an answer the same way, with no grandchild. Yama's `ptrace_scope`
  governs attaching rather than this open, and `hidepid` hides only other users' processes, so
  neither is a bound on it. Whether a same-account process on Windows can do the same, by
  duplicating the worker's pipe handles, is unmeasured. Either way a compromised worker can deny its
  own feed: a kill-and-respawn fails calls on that inbound, which the `[delivery] internal_error`
  policy then handles. (Since 2026-11-09 a frame staged before a request costs that message a retry on a
  fresh worker, and in the cases AC-10's amendment points to, a failed call too.)
  *Amended 2026-11-24 (vault BACKLOG #3135 step 8):* a grandchild that runs a new program no longer
  inherits the request pipe on fd 0: the worker moves the pipe to a non-inheritable descriptor and
  points fd 0 at the null device before it reads the boot frame. On Windows, a worker started
  through a virtual environment's `python.exe` launcher also holds a second inheritable handle to
  the pipe, which is not closed, so a grandchild started with handle inheritance there can still
  read it; AC-10's step 8 note says why that is the default on Windows. It still inherits fd 1,
  and the
  rest of this bullet about writing frames stands. A child made by a POSIX `fork` with no `exec`
  still holds the private descriptor. The `/proc` route above now reaches the request pipe at the
  private descriptor's `/proc/<pid>/fd/<n>` rather than `/proc/<pid>/fd/0`, which is the null
  device; `/proc/<pid>/fd/1` is unchanged, and so is the Windows route.
- **One Handler is not confined from another inside a worker.** All of an inbound's Routers/Handlers
  share one child and one `Registry`, so admin code can rebind a sibling in-process. This seam does
  not change that — `mode=off` shares an address space too — and any claim that the pipe protects
  handler-to-handler integrity is false. The boundary drawn here is between admin code and the
  **engine**. Per-Handler confinement would need a worker per Handler.
- **The child's stderr is captured and relayed, no longer inherited** — closed by
  [ADR 0176](0176-sandbox-child-stderr-is-captured-and-relayed-content-below-info.md)
  (BACKLOG #343). It was `stderr=None`, so a sandboxed Handler that printed wrote unframed and
  unattributed straight into the engine's log: a log-injection / PHI-to-log surface, not a frame
  surface. It is now `stderr=PIPE` drained by a per-worker thread, attributed to the inbound and
  worker generation, with content confined to `DEBUG` and a counted notice above it. **New residuals
  include at least:**
  fd 1 is still reachable by a raw writer (the codec plus the unsolicited-frame check remain the
  control, not the `sys.stdout` rebind); an embedded host that never called `configure_logging` gets
  relayed `DEBUG` content on whatever handlers it built, exactly as it does for any engine record; the
  relay is the sole drainer, so a slow log handler becomes back-pressure on a `DEBUG`-level child; and
  attribution is per worker generation, not per Handler — one worker serves all of an inbound's
  Handlers.
- **ADR 0072 tracing does not compose with `mode=subprocess`.** In `_accepted`/`route_only`/
  `transform_one` the sandbox branch precedes the tracer branch, so a traced dry-run produces no
  Router/Handler trace when the sandbox is on. It composes with `mode=off` as stated above.
- **A *mutating* Router is the one place `mode` is not transparent.** Every dispatch marshals the
  payload, so the child rebuilds its own object; in-process, one object is *shared*. A Router that
  mutates its payload — which CLAUDE.md §2 forbids (routers/transforms must be pure) and
  `HandlerAccepts` restates for predicates — therefore reaches an `accepts=` predicate under
  `mode=off` and not under `mode=subprocess`, so the two modes can **route differently**; on a non-HL7
  `route_message` (dry-run / `check` / Test Bench, where one writable `RawMessage` is shared with the
  handlers too) it can also change the delivered bytes. This predates the codec — the original pickle
  pipe copied the payload per dispatch identically — and closing it would mean returning the payload
  from every router/predicate dispatch, roughly doubling the wire cost of the routing stage to
  reproduce a documented authoring hazard. Pinned by AC-15 so it cannot drift silently. If a graph
  needs a Router-derived fact at the predicate, pass it through the message, not through mutation.
- **A Handler's own exception reaches the operator wrapped.** In-process a Handler raise propagates
  as itself; under `mode=subprocess` it is reported across the pipe and re-raised as `SandboxError`
  carrying `"<Type>: <message>"`. The **disposition is identical** (both land in the
  router/transform worker's `except Exception` → the `[delivery] internal_error` policy:
  `ERROR`/dead-letter under the default `continue`; under `stop` the inbound's routing or transform
  halts). What differs is at least the exception type the operator sees: the policy's log line and,
  under `stop`, the `connection_stopped` alert's detail name `SandboxError` where `mode=off` names
  the Handler's own type, or `UserCodeCalledSysExit` for a Handler that calls `sys.exit()`, which
  `_off_loop_sandboxed` converts before the policy sees it. The `last_error` text carries that type
  only inside the `SandboxError` message. No traceback crosses.
- **Run-scoped sinks do not cross back.** The `#162` unmapped-capture buffer drains inside the child
  against a sink the child never installs. No production sink exists today, so nothing is lost — but
  any future run-scoped sink (capture, metrics, audit) will silently no-op under `mode=subprocess`
  until the codec grows a side-channel for it.
- **`db_lookup`/`fhir_lookup` forward-over-IPC** — deferred; sandboxed live-enrichment Handlers run
  with `mode=off`.
  *Corrected 2026-12-01 (vault BACKLOG #6595):* no longer deferred for every mode. Since engine PR
  2620, `mode="isolated"` (ADR 0147) runs the worker with the parent brokering a Handler's
  `db_lookup` and `fhir_lookup`; `mode=subprocess` still refuses them. The broker's limits are
  stated once, in [CONFIGURATION.md, `[sandbox]`](../CONFIGURATION.md#sandbox), under
  `mode="isolated"`; at least one is a refusal `mode=off` does not make, so a Handler that works at
  `off` can fail at `isolated`.
- **Load-time top-level config exec** — not sandboxed; unchanged `_assert_safe_config_source` gate.
- **`mode=subprocess` and the ADR 0071 B5 SS-only thread-hop fusion are mutually exclusive, and the
  sandbox wins.** The fused twins call `route_only`/`transform_one` with no `sandbox=`, so fusion
  would run the Router, the Handler *and* the `accepts=` predicate in the engine process — silently
  outside the guard the operator turned on. `_open_fused_pool` therefore **disables fusion** with a
  loud warning when both are configured. That is fail-closed, not free: a graph tuned for fusion loses
  it the moment the sandbox goes on (an IPC round-trip inside a fused hop would have negated the
  fusion anyway).
- **Least-privilege service account as the default** — remains environment-delegated (host control).
