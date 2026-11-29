# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Coarse-grained, per-connection multi-process sharding (L3).

The GIL caps a single engine process at one CPU core for routing/transform. To scale past it
without a rewrite, an operator may run **N engine subprocesses**, each owning a **disjoint** subset
of inbound connections, so intake parallelizes across cores. Each subprocess is the *existing*
engine — same listener + router-worker + transform-worker + delivery-worker pipeline — loading only
its shard's inbounds, with its **own SQLite db file** and its **own API port**. A supervisor
(``messagefoundry supervise``) spawns, monitors, restarts and stops them.

Design rationale (captured here for a future ADR; see also ``docs/design/multiproc.md``):

* **Per-connection, not per-key.** The operator assigns whole inbound connections to a shard by
  tagging the connection with a ``shard`` name (code-first ``inbound(..., shard="a")`` or
  ``connections.toml``). Per-message-key / per-facility sharding (hash a message field to a shard)
  was rejected as too complex for an interface admin and for the at-least-once invariants — it would
  fan a single source across shards and break per-channel FIFO. Per-connection keeps it
  invisible-simple: tag a connection, done.

* **Intake is partitioned; outbound + logic are shared — but delivery is single-consumer.** A
  shard's registry contains ONLY its inbound connections, but the SAME outbound connections,
  routers, handlers, references and lookups as every other shard. Routers/handlers are pure
  functions (no per-process state), so sharing the definitions is sound. **Amended by ADR 0073:**
  each outbound *lane* is CLAIMED by exactly ONE shard — the deterministic rendezvous owner
  (:func:`owner_shard_of_destination`) — because on a unified store N concurrent head-claimers on
  one FIFO lane can invert per-lane delivery order, and crash recovery needs an unambiguous owner
  per lane. Every shard still *builds* every outbound connector (status/reload/dead-letter sweeps
  key off the full map); only claiming/delivering is gated to the owner. A shard's handlers may
  Send to any outbound — a non-owned lane's rows are drained by the owning shard. The same holds
  for a Send into a pass-through inbound another shard owns: the child INGRESS row goes to the
  unified store and the owning shard's router worker drains it (vault BACKLOG #2755).

* **One SQLite db file + one API port per shard.** Each subprocess owns an independent WAL store
  (``<stem>_<shard>.db``) so there is no cross-process write contention on the message store, and an
  independent API port (``<base>+offset``) so each shard's console/health endpoint is reachable.
  The multi-shard CONSOLE (a separate lane) unifies these per-shard APIs into one operator view; the
  supervisor only needs to know the ports it assigned. **Amended by ADR 0063:** the SQLite-file-per-shard
  split is **deprecated** (a split store fragments reporting/monitoring); a ``>1``-shard deployment now
  requires a **server-DB backend** — one unified store, every shard on the same database — enforced by
  :func:`require_unified_store`. A single shard keeps the bare path (byte-identical to ``serve``).

* **Ordering.** Per-channel FIFO is preserved *within* a shard exactly as today (a connection lives
  in one shard, and its single listener feeds one ordered pipeline). Cross-shard ordering is neither
  provided nor required: shards own disjoint inbound *sources*, so there is no ordered relationship
  between messages arriving on different connections in different shards.

This module is the **pure** core: a shard tag lives on :class:`InboundConnection`; the filtering and
discovery helpers here take a :class:`Registry` and return a derived one. They touch no I/O, no
event loop and no process state, so they are safe to call from the loader, the engine reload path,
``dryrun`` and tests alike. The subprocess supervisor lives in :mod:`messagefoundry.pipeline.supervisor`.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Iterable, Mapping, Sequence
from types import MappingProxyType
from typing import Any

from messagefoundry.config.models import ConnectorType
from messagefoundry.config.settings import StoreBackend
from messagefoundry.config.wiring import Registry
from messagefoundry.transports.base import guard_dir_settings

#: The implicit shard every ``shard=None`` (untagged) inbound connection belongs to. A config with no
#: shard tags at all is therefore a single-shard deployment named ``"default"`` — ``supervise`` spawns
#: exactly one subprocess for it, byte-identical in behaviour to a plain ``serve``.
DEFAULT_SHARD = "default"


def shard_of(shard: str | None) -> str:
    """Normalize an inbound's ``shard`` tag to its effective shard id (``None`` → ``DEFAULT_SHARD``)."""
    return shard if shard is not None else DEFAULT_SHARD


def shard_ids(registry: Registry) -> list[str]:
    """The distinct shard ids present in ``registry``, sorted, with ``DEFAULT_SHARD`` for untagged.

    Discovery for the supervisor: one subprocess is spawned per id. A registry with no inbound
    connections yields ``[]`` (nothing to run); any untagged inbound contributes ``DEFAULT_SHARD``.
    """
    ids = {shard_of(conn.shard) for conn in registry.inbound.values()}
    return sorted(ids)


def join_shard_names(names: Iterable[str]) -> str:
    """Engine shard names in sorted order, joined with `` / ``, for a log line or a refusal.

    It replaces a comma between bare names. The log's PHI pass
    (:data:`messagefoundry.redaction._COMMA_NAME_RUN`) takes two capitalized words around a comma
    for a family-comma-given name, so ``EAST, WEST`` and ``East,West`` each reached the log as
    ``[redacted]`` (vault BACKLOG #3227). Lower-case names passed, which is why it went unseen.

    The spaces around the slash matter too. Without them, numeric names build a date shape
    (``12/34/5678``), and the same pass scrubs that, which the comma never did.

    This keeps the JOIN from adding a scrubbed shape. A name the pass scrubs by itself, such as
    ``East Wing`` or an eight-digit number that starts with ``19`` or ``20``, is still scrubbed.

    At least one list of engine shard names does not come through here. ``supervise`` logs its
    ``name->:port`` pairs joined with a comma. That list passes, because a port number sits before
    each comma and no two names meet around one. ``tests/test_supervisor.py`` holds it.
    """
    return " / ".join(sorted(names))


def require_unified_store(store_backend: StoreBackend, ids: Sequence[str]) -> None:
    """Enforce the no-split-store rule: a multi-shard deployment must share ONE unified store (ADR 0063).

    Engine sharding partitions inbound connections across N subprocesses for CPU parallelism, but the
    message **store must stay unified**. Splitting it — one ``<stem>_<shard>.db`` SQLite file per shard —
    fragments search / reporting / audit / dead-letter / replay across K databases, which is a no-go. And
    SQLite cannot be a shared multi-writer store across processes, so a **>1-shard** deployment requires a
    **server-DB backend** (Postgres / SQL Server), where every shard connects to the SAME database. A
    single shard (or an untagged config → the implicit ``DEFAULT_SHARD``) is unaffected — it is one
    process, one store, byte-identical to plain ``serve``. Mirrors the ``[cluster]`` → server-DB rule
    (``settings.py`` ``_cluster_requires_server_db``).

    Raises :class:`ValueError` when ``store_backend`` is not a server-DB backend (Postgres / SQL Server)
    and ``ids`` names more than one distinct shard; otherwise a no-op. **Fail-closed** for parity with
    ``_cluster_requires_server_db``: any non-server backend is refused for ``>1`` shard, not only SQLite,
    so a future single-file backend can't silently split the store.
    """
    distinct = sorted(set(ids))
    is_server_db = store_backend in (StoreBackend.POSTGRES, StoreBackend.SQLSERVER)
    if not is_server_db and len(distinct) > 1:
        raise ValueError(
            f"multi-process engine sharding ({len(distinct)} engine shards: {join_shard_names(distinct)}) "
            "requires a server-DB store so every engine shard shares ONE unified database, and "
            "today only Postgres qualifies — a single-file "
            f"store like {store_backend.value!r} would split the message store into one file per "
            "engine shard (fragmenting search / reporting / audit / replay), which is not allowed. Set "
            "[store].backend = 'postgres' (all engine shards connect to the same database, and SQL "
            "Server is refused for more than one engine shard because it cannot share transform "
            "state between them), or run a single un-sharded engine."
        )


def require_converging_transform_state(
    store_backend: StoreBackend, ids: Sequence[str], *, converges: Callable[[], bool]
) -> None:
    """Refuse a ``>1``-engine-shard config over a store that cannot converge transform state.

    Each engine shard is its own process with its own transform-state cache (ADR 0005), so a
    ``SetState`` one engine shard commits reaches a sibling's ``state_get`` only through the store's
    ``converge_state_cache`` read-through. Only a store whose ``converges_transform_state`` is true
    has one (Postgres, with its per-namespace ``state_version``). Over any other store a sibling would
    serve the state it loaded at its own start, for as long as it runs, so the topology is refused
    (BACKLOG #5984, decision d20261129T034300086-774279). Keyed on
    the topology, not on whether the graph uses state, since no load can tell that. A single engine
    shard is one process and is unaffected, as is a cluster, whose standby re-reads the cache on
    promotion.

    ``converges`` answers the store's ``converges_transform_state``; it is called only for more than
    one engine shard, so a single-engine-shard start reads no flag. Raises :class:`ValueError`,
    naming the cause and the remedy; otherwise a no-op."""
    distinct = sorted(set(ids))
    if len(distinct) <= 1 or converges():
        return
    raise ValueError(
        f"this config runs {len(distinct)} engine shards ({join_shard_names(distinct)}) over the "
        f"{store_backend.value!r} store, which cannot share transform state between processes: each "
        "engine shard holds its own state cache, and this store has no state read-through, so "
        "a state_get on one engine shard would not see a SetState another engine shard wrote "
        "until it restarts. Refusing to start. Set "
        "[store].backend = 'postgres', which converges transform state across engine shards with "
        "a lag that has no upper limit (docs/CONFIGURATION.md), or "
        "run the config as one engine (no shard tags, or a single engine shard)."
    )


def owner_shard_of_destination(dest: str, ids: Sequence[str]) -> str:
    """The single shard that owns CLAIMING/DELIVERY for outbound lane ``dest`` (ADR 0073).

    Rendezvous (highest-random-weight) hashing over the pinned shard universe ``ids``: every process
    that knows the same universe derives the same owner with **no runtime coordination**. Three
    properties the recovery design leans on:

    * **Restart-stable** — ``hashlib.sha256`` (never the salted builtin ``hash``), so the owner of a
      lane is identical across processes, restarts and machines.
    * **Total over any lane name** — a destination dropped from config but still draining its queued
      rows keeps exactly one owner (the universe, not the destination set, decides).
    * **Minimal disruption** — adding/removing a destination never moves another lane; adding or
      removing a shard id moves only ~1/N of lanes (why the universe must change only under a
      coordinated fleet restart — see the reload refusal in ``Engine.reload``).

    Ties are broken deterministically (candidates iterate sorted). Raises :class:`ValueError` on an
    empty universe — callers gate on a sharded registry, which always pins a non-empty one.
    """
    universe = sorted(set(ids))
    if not universe:
        raise ValueError("owner_shard_of_destination: empty shard universe")
    return max(universe, key=lambda s: hashlib.sha256(f"{dest}\x00{s}".encode()).digest())


def owned_destination_set(registry: Registry, shard: str, ids: Sequence[str]) -> frozenset[str]:
    """Every ``registry`` outbound lane owned by ``shard`` under the pinned universe ``ids``.

    The set form of :func:`owner_shard_of_destination` for callers that need concrete names — the
    ownership-scoped startup recovery (``OwnedLanes.destinations``) and the non-owned-lane watchdog.
    Claim-path gates should prefer the predicate: it stays total over names a reload has already
    dropped from ``registry.outbound``."""
    return frozenset(
        dest for dest in registry.outbound if owner_shard_of_destination(dest, ids) == shard
    )


def inbound_guard_settings(
    registry: Registry,
) -> dict[str, tuple[ConnectorType, Mapping[str, Any] | None]]:
    """Every deployment inbound's directory settings for the ``.processed`` archive sweep's guard
    (BACKLOG #1188), NAME -> (type, :func:`guard_dir_settings`): the pinned unfiltered map when
    ``registry`` is one engine shard's filtered view, else derived from its own inbounds. Only the
    directory settings, never a whole spec, so no credential setting travels with it."""
    if registry.all_inbound_guard_settings is not None:
        return dict(registry.all_inbound_guard_settings)
    return {
        name: (ic.spec.type, guard_dir_settings(ic.spec.type, ic.spec.settings))
        for name, ic in registry.inbound.items()
    }


def filter_registry_for_shard(registry: Registry, shard: str) -> Registry:
    """A :class:`Registry` exposing ONLY ``shard``'s inbound connections, sharing everything else.

    The returned registry keeps the SAME outbound connections, routers, handlers, code sets,
    references and lookups (delivery + logic are shared across shards — see the module docstring),
    but its ``inbound`` map contains only the connections whose effective shard equals ``shard``.
    Pure and non-mutating: the source registry is untouched and the shared sub-maps are reused by
    reference (they are read-only at run time), so this is cheap to call on every reload.

    When the (unfiltered) config names **more than one** shard, the result also carries the shard
    identity (``shard_id`` + the pinned ``all_shard_ids`` universe) that arms the ADR 0073
    sharded-mode behaviors: ownership-scoped startup recovery, the single-delivery-consumer-per-
    outbound-lane gates, and the shard-set reload refusal — plus the whole config's Loopback inbound
    names (``all_loopback_inbound``), pinned for the same reason the shard universe is: the ADR 0013
    ``reingress_to`` rule is a fact about the CONFIG, and a shard that doesn't own the loopback must
    still validate it. The whole config's inbound names (``all_inbound``) and pass-through inbounds
    (``all_pt_inbound``) are pinned the same way. A single-shard config attaches none of them — it
    stays byte-identical to plain ``serve`` everywhere.

    Raising is intentionally avoided for an empty result — a shard id that matches no inbound yields
    an empty-intake registry; the caller (``serve --shard``) decides whether that is an error.
    """
    selected = {
        name: conn for name, conn in registry.inbound.items() if shard_of(conn.shard) == shard
    }
    ids = shard_ids(registry)
    sharded = len(ids) > 1
    return Registry(
        inbound=selected,
        outbound=registry.outbound,
        routers=registry.routers,
        handlers=registry.handlers,
        # Carry the `accepts=` predicates (ADR 0084) with the handlers they gate. Dropping them here
        # would leave each shard routing every selected handler — a silent cost + disposition
        # regression (the shard would materialize routed rows the unsharded engine declines).
        handler_accepts=registry.handler_accepts,
        code_sets=registry.code_sets,
        references=registry.references,
        lookups=registry.lookups,
        fhir_lookups=registry.fhir_lookups,
        # A sandbox worker re-loads the functions from the directory the graph came from.
        source_dir=registry.source_dir,
        # And compares the digest of what it loaded with the engine's (vault BACKLOG #2724).
        code_digest=registry.code_digest,
        # And is sent the bytes the graph was loaded from (vault BACKLOG #2596).
        config_snapshot=registry.config_snapshot,
        shard_id=shard if sharded else None,
        all_shard_ids=tuple(ids) if sharded else None,
        # Pin the UNFILTERED loopback inbounds beside the shard identity: `selected` drops the inbounds
        # of every other shard, but `reingress_to` names a loopback that may legitimately live on one of
        # them (the runtime spans the two — see RegistryRunner._wake_lane), so the ADR 0013 cross-registry
        # check must still see the whole config or every non-owning shard fails its build_check. Derived
        # from the SOURCE registry: deriving it from `selected` would reintroduce exactly that bug.
        all_loopback_inbound=registry.loopback_inbound_names() if sharded else None,
        # Pin the UNFILTERED inbound names for the same reason, and with a sharper edge: the startup
        # `dead_letter_missing_inbounds` sweep asks "is this channel_id still configured?" and writes
        # to the UNIFIED store every shard shares (ADR 0063). Keyed off `selected` it would answer no
        # for every sibling shard's inbound and dead-letter their live ingress/routed/response rows.
        # Derived from the SOURCE registry, as above.
        all_inbound=frozenset(registry.inbound) if sharded else None,
        # Pin the UNFILTERED pass-through inbounds (name -> deployed) for the same reason (vault
        # BACKLOG #2755): a Handler's Send into a PT is a fact about the CONFIG, and the PT may live on
        # a sibling shard. Without this, transform_one looked the target up in `selected`, missed it,
        # and every message on that path failed at transform after its sender had been ACKed. The
        # child INGRESS row goes to the unified store; the owning shard drains it. Derived from the
        # SOURCE registry, as above.
        # Read-only view: every shard must decide a PT Send identically, so no caller may edit it.
        all_pt_inbound=(
            MappingProxyType(dict(registry.passthrough_inbounds())) if sharded else None
        ),
        # Pin the UNFILTERED inbounds' directory settings for the `.processed` archive sweep's guard
        # (BACKLOG #1188): an archive directory equal to, or holding, a sibling shard's watch or
        # `.error` directory would otherwise age out that shard's drops. Derived from the SOURCE
        # registry, as above.
        all_inbound_guard_settings=(
            MappingProxyType(inbound_guard_settings(registry)) if sharded else None
        ),
        # Pin the UNFILTERED inbounds' body-retention overrides (BACKLOG #5889; why: the field's
        # comment). Derived from the SOURCE registry, as above.
        all_inbound_messages_days=(
            MappingProxyType(dict(registry.inbound_messages_days())) if sharded else None
        ),
    )
