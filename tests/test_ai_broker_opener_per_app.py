# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The AI broker's anchored opener is held per app, not in one slot for the process (BACKLOG #5527
items 3 to 5), its refusal remedies open with the words they are logged with (item 13), and each
caller of the opener chooser is a revocation-census site (item 22). BACKLOG #8413 items 6 to 9 are
pinned here too.

Before this, ``transports/ai_broker.py`` held one module-global slot keyed on the resolved
anchor: two apps with different ``[tls]`` policies evicted each other's opener on alternate
requests, an app whose anchor stopped narrowing left the old opener held, and the opener outlived
the app that built it. The route tests drive ``POST /ai/chat`` and read which opener each request
dialled, or whether a context the route held is still alive; the others build a broker directly
or read the source and the census. Each test whose docstring says "Red before the fix" failed on
its assertion against the code before that fix. All certificates, CRLs, endpoints and keys are
synthetic.
"""

from __future__ import annotations

import asyncio
import contextvars
import gc
import inspect
import ssl
import threading
import urllib.request
import weakref
from collections.abc import Callable
from concurrent.futures import Executor, ThreadPoolExecutor
from pathlib import Path

import pytest

from messagefoundry.api import create_app
from messagefoundry.config import loaded_crls
from messagefoundry.config.settings import TlsSettings
from messagefoundry.config.tls_policy import TrustAnchor, TrustAnchorPolicy
from messagefoundry.pipeline import Engine
from messagefoundry.transports import ai_broker as ai_broker_mod
from messagefoundry.transports import rest
from messagefoundry.transports.ai_broker import AiBroker, AiOpenerSlot
from tests.test_ai_broker_revocation_guard import (  # noqa: F401  # fixtures, used by name
    _ENFORCING,
    _WARN,
    _broker,
    _client,
    _context,
    _fresh_crossings,
    _managed_ai,
    _Pki,
    engine,
    pki,
)
from tests.test_revocation_guard_census import _scan


def _record_openers(monkeypatch: pytest.MonkeyPatch) -> list[urllib.request.OpenerDirector]:
    """Stand in for the provider POST, recording the opener each request's broker dials with."""
    dialled: list[urllib.request.OpenerDirector] = []

    def fake_chat(self: AiBroker, prompt: str) -> str:
        dialled.append(self._opener)
        return "synthetic reply"

    monkeypatch.setattr(ai_broker_mod.AiBroker, "chat", fake_chat)
    return dialled


def _record_contexts(monkeypatch: pytest.MonkeyPatch) -> list[weakref.ref[ssl.SSLContext]]:
    """Stand in for the provider POST, recording a WEAK reference to each dialled context, so the
    record itself keeps nothing alive."""
    seen: list[weakref.ref[ssl.SSLContext]] = []

    def fake_chat(self: AiBroker, prompt: str) -> str:
        seen.append(weakref.ref(_context(self)))
        return "synthetic reply"

    monkeypatch.setattr(ai_broker_mod.AiBroker, "chat", fake_chat)
    return seen


def _still_held(ref: weakref.ref[ssl.SSLContext]) -> bool:
    """Whether the context is alive and recorded as a live CRL copy, after a full collection.
    ``OpenerDirector`` and its handlers form a reference cycle, so only the cyclic collector frees
    a dropped opener."""
    gc.collect()
    ctx = ref()
    return ctx is not None and any(held is ctx for held, _ in loaded_crls.held_contexts())


async def _chat(app: object) -> int:
    async with _client(app) as c:
        r = await c.post("/ai/chat", json={"prompt": "synthetic prompt"})
    return r.status_code


#: The pool a default-pool call made from this request's context goes to, while
#: ``_chat_on_a_held_worker`` runs it. ``None`` everywhere else.
_REQUEST_POOL: contextvars.ContextVar[Executor | None] = contextvars.ContextVar(
    "test_ai_request_pool", default=None
)

#: The name prefix of the one worker thread ``_chat_on_a_held_worker`` runs the request's calls on.
_WORKER_PREFIX = "test-ai-chat"


async def _chat_on_a_held_worker(
    app: object, monkeypatch: pytest.MonkeyPatch
) -> tuple[int, ThreadPoolExecutor]:
    """``_chat``, with the request's ``asyncio.to_thread`` calls run on a one-worker pool of their
    own, flushed before this returns and left running, for a test that then asks whether anything
    still holds what the route built. It returns the status and the pool. The caller shuts the pool
    down with ``_shut_down``, in a ``finally``, only after its liveness checks.

    A ``to_thread`` worker completes the call's future and only then drops its work item, which
    holds the call (``AiBroker.chat`` bound to the broker, so the opener and its context). The
    loop can resume the route, finish the request and run the caller's next line in between, and
    on a loaded runner a worker can wait there for longer than all of that takes. A strong
    reference from a live thread's frame is not something ``gc.collect`` frees, so without a flush
    a liveness check races that worker. The flush is a no-op submitted to the one worker and
    awaited: the worker drops each work item before it takes the next, so once the no-op is done
    no frame of the request's calls remains. The thread itself stays alive through the check, so
    what is thread-local to it still counts: a check passes only if neither the engine, the app,
    nor the worker thread's own state holds the context. Ending the thread before the check would
    free its thread-local state and hide a leak there.

    Only a default-pool call made in this request's context goes to the pool: the context
    variable is set around the request alone, and the tasks the request makes inherit it. A
    call from any other task on the loop, which the whole session shares, still goes to the
    loop's own pool, which is never replaced. The flush awaits the worker without blocking the
    event loop."""
    loop = asyncio.get_running_loop()
    real = loop.run_in_executor

    def to_the_request_pool(
        executor: Executor | None, func: Callable[..., object], *args: object
    ) -> asyncio.Future[object]:
        pool = _REQUEST_POOL.get()
        if executor is None and pool is not None:
            executor = pool
        return real(executor, func, *args)

    monkeypatch.setattr(loop, "run_in_executor", to_the_request_pool)
    pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix=_WORKER_PREFIX)
    token = _REQUEST_POOL.set(pool)
    try:
        try:
            status = await _chat(app)
        finally:
            _REQUEST_POOL.reset(token)
        await asyncio.wrap_future(pool.submit(lambda: None))
    except BaseException:
        await _shut_down(pool)
        raise
    return status, pool


async def _shut_down(pool: ThreadPoolExecutor) -> None:
    """Shut the pool down and join its worker, off the event loop."""
    await asyncio.to_thread(pool.shutdown, True)


async def test_two_apps_each_hold_their_own_anchored_opener(
    engine: Engine,  # noqa: F811 - the imported fixture
    monkeypatch: pytest.MonkeyPatch,
    pki: _Pki,  # noqa: F811 - the imported fixture
) -> None:
    """Items 4, 20, 30 and 37: two apps in one process with different narrowing ``[tls]``
    policies, called alternately, each keep dialling the one opener built for them. Red before the
    fix: the process held one slot, so each request evicted the other app's opener and rebuilt its
    own, re-reading the CA and CRL files."""
    dialled = _record_openers(monkeypatch)
    crl_only = TlsSettings(crl_file=pki.crl_file)
    pinned = TlsSettings(
        internal_ca_file=pki.ca_file, trust_anchor_mode="pinned", crl_file=pki.crl_file
    )
    first = create_app(engine, ai_settings=_managed_ai(), allow_no_auth=True, tls_settings=crl_only)
    second = create_app(engine, ai_settings=_managed_ai(), allow_no_auth=True, tls_settings=pinned)
    for app in (first, second, first, second):
        assert await _chat(app) == 200
    assert len(dialled) == 4
    assert dialled[0] is dialled[2]
    assert dialled[1] is dialled[3]
    assert dialled[0] is not dialled[1]


async def test_an_app_whose_anchor_stops_narrowing_lets_its_held_context_go(
    engine: Engine,  # noqa: F811 - the imported fixture
    monkeypatch: pytest.MonkeyPatch,
    pki: _Pki,  # noqa: F811 - the imported fixture
) -> None:
    """Items 3 and 29: once an app's ``[tls]`` policy narrows nothing, the route dials the shared
    opener and the app no longer holds the anchored one, so its context and its ``loaded_crls``
    record go, and the expiry monitor and ``crl_reload`` stop judging a copy no handshake uses.
    Red before the fix: the slot was left as it was, so the context stayed held."""
    seen = _record_contexts(monkeypatch)
    ai = _managed_ai(
        endpoint_revocation_attested=True,
        endpoint_revocation_attested_reason="synthetic: covered elsewhere",
    )
    app = create_app(
        engine, ai_settings=ai, allow_no_auth=True, tls_settings=TlsSettings(crl_file=pki.crl_file)
    )
    status, first = await _chat_on_a_held_worker(app, monkeypatch)
    try:
        assert status == 200
        assert _still_held(seen[0])  # the control: held while the app's anchor narrows
        app.state.tls_settings = TlsSettings()
        status, second = await _chat_on_a_held_worker(app, monkeypatch)
        try:
            assert status == 200
            assert not _still_held(seen[0])
        finally:
            await _shut_down(second)
    finally:
        await _shut_down(first)


async def test_nothing_outside_the_app_holds_its_anchored_opener(
    engine: Engine,  # noqa: F811 - the imported fixture
    monkeypatch: pytest.MonkeyPatch,
    pki: _Pki,  # noqa: F811 - the imported fixture
) -> None:
    """Items 5 and 31: once the request that built the opener is done, dropping what the app's own
    state holds, as dropping the app does, lets the context and its CRL record go. (The app itself
    is not dropped here: its routes' closures keep it in cycles this test does not control.) Red
    before the fix: a module-global slot kept the opener for the rest of the process, whatever the
    app held."""
    seen = _record_contexts(monkeypatch)
    app = create_app(
        engine,
        ai_settings=_managed_ai(),
        allow_no_auth=True,
        tls_settings=TlsSettings(crl_file=pki.crl_file),
    )
    status, pool = await _chat_on_a_held_worker(app, monkeypatch)
    try:
        assert status == 200
        assert _still_held(seen[0])  # the control: held while the app holds it
        app.state.ai_opener_slot = None
        assert not _still_held(seen[0])
    finally:
        await _shut_down(pool)


async def test_an_opener_the_worker_thread_keeps_is_seen_as_still_held(
    engine: Engine,  # noqa: F811 - the imported fixture
    monkeypatch: pytest.MonkeyPatch,
    pki: _Pki,  # noqa: F811 - the imported fixture
) -> None:
    """The control for ``_chat_on_a_held_worker``: an opener the request's worker thread keeps in
    a ``threading.local`` is still held when the liveness check runs, so a per-thread leak fails
    the check in the test above. Red with a helper that joined the worker before the check: the
    thread's end freed its thread-local state, and the check passed with the leak in place."""
    seen = _record_contexts(monkeypatch)
    recording_chat = ai_broker_mod.AiBroker.chat
    per_thread = threading.local()
    workers: list[str] = []

    def planting_chat(self: AiBroker, prompt: str) -> str:
        per_thread.opener = self._opener
        workers.append(threading.current_thread().name)
        return recording_chat(self, prompt)

    monkeypatch.setattr(ai_broker_mod.AiBroker, "chat", planting_chat)
    app = create_app(
        engine,
        ai_settings=_managed_ai(),
        allow_no_auth=True,
        tls_settings=TlsSettings(crl_file=pki.crl_file),
    )
    status, pool = await _chat_on_a_held_worker(app, monkeypatch)
    try:
        assert status == 200
        assert workers[0].startswith(_WORKER_PREFIX)  # planted on the helper's own worker
        app.state.ai_opener_slot = None
        assert _still_held(seen[0])  # the plant is seen
    finally:
        await _shut_down(pool)
    # The worker thread's state was the only holder left: ending the thread lets the context go.
    assert not _still_held(seen[0])


def test_a_broker_built_with_no_app_slot_holds_no_opener(
    pki: _Pki,  # noqa: F811 - the imported fixture
) -> None:
    """A broker built directly, with no app's slot, builds an opener for itself and holds it
    nowhere, so a later broker in the same process does not inherit it. Red before the fix: the
    module-global slot handed the second broker the first one's opener."""
    crl = TrustAnchorPolicy(crl_file=pki.crl_file)
    first = _broker(posture=_ENFORCING, policy=crl)
    second = _broker(posture=_ENFORCING, policy=crl)
    assert first._opener is not second._opener
    assert _context(second).verify_flags & ssl.VERIFY_CRL_CHECK_LEAF
    # Held nowhere: once both brokers are dropped, neither context is alive or recorded.
    refs = [weakref.ref(_context(first)), weakref.ref(_context(second))]
    assert all(_still_held(ref) for ref in refs)  # the control: recorded while the brokers live
    del first, second
    assert not any(_still_held(ref) for ref in refs)


class _RecordingLock:
    """Stands in for a slot's lock and counts each time it is taken. ``build_finishes`` stores
    another call's build: where ``busy``, as the caller takes the lock, as though it had waited;
    otherwise as the caller asks whether the lock is held, just before it reads as free."""

    def __init__(
        self, *, busy: bool = False, build_finishes: Callable[[], None] = lambda: None
    ) -> None:
        self.taken = 0
        self._busy = busy
        self._build_finishes = build_finishes

    def locked(self) -> bool:
        if not self._busy:
            self._build_finishes()
        return self._busy

    def __enter__(self) -> None:
        self.taken += 1
        if self._busy:
            self._build_finishes()

    def __exit__(self, *exc: object) -> None:
        pass


def test_a_call_whose_anchor_narrows_nothing_takes_no_lock_on_an_empty_slot() -> None:
    """BACKLOG #8413 item 6: with nothing held and no build running there is nothing to empty, so
    an app whose ``[tls]`` policy narrows nothing takes no slot lock on any assist call. Red before
    the fix: each such call took it."""
    slot = AiOpenerSlot()
    lock = _RecordingLock()
    slot._lock = lock  # type: ignore[assignment]
    for policy in (None, TrustAnchorPolicy()):
        broker = _broker(posture=_WARN, policy=policy, slot=slot)
        assert broker._opener is rest._shared_no_redirect_opener()
    assert lock.taken == 0


def test_the_shared_opener_is_built_outside_the_slot_lock(
    monkeypatch: pytest.MonkeyPatch,
    pki: _Pki,  # noqa: F811 - the imported fixture
) -> None:
    """BACKLOG #8413 item 6: a call that does empty the slot lets its lock go before the shared
    opener, which reads the OS trust store, is built. Red before the fix: it was built under it."""
    slot = AiOpenerSlot()
    _broker(posture=_ENFORCING, policy=TrustAnchorPolicy(crl_file=pki.crl_file), slot=slot)
    assert slot._held is not None  # the control: there is an opener to empty
    locked_at_build: list[bool] = []
    real_build = rest._no_redirect_opener

    def recording() -> urllib.request.OpenerDirector:
        locked_at_build.append(slot._lock.locked())
        return real_build()

    monkeypatch.setattr(rest, "_shared_opener", None)
    monkeypatch.setattr(rest, "_no_redirect_opener", recording)
    _broker(posture=_WARN, policy=TrustAnchorPolicy(), slot=slot)
    assert slot._held is None
    assert locked_at_build == [False]


@pytest.mark.parametrize("busy", [True, False], ids=["still-running", "just-finished"])
def test_a_call_whose_anchor_narrows_nothing_empties_a_build_it_met_running(
    pki: _Pki,  # noqa: F811 - the imported fixture
    busy: bool,
) -> None:
    """BACKLOG #8413 item 6, the guarantee the lock-free read keeps: the slot is empty when the
    call starts, and another call's build is running. The call empties what that build stores,
    rather than leave an opener held for an anchor the app no longer resolves. ``still-running``
    waits for the build; in ``just-finished`` it ends as the lock is read, which a read of
    ``_held`` before the lock would miss. A pin, not a red-first test: before the fix every such
    call took the lock."""
    other = AiOpenerSlot()
    _broker(posture=_ENFORCING, policy=TrustAnchorPolicy(crl_file=pki.crl_file), slot=other)
    built = other._held
    assert built is not None
    slot = AiOpenerSlot()
    finished: list[bool] = []

    def the_build_finishes() -> None:
        finished.append(True)
        slot._held = built

    lock = _RecordingLock(busy=busy, build_finishes=the_build_finishes)
    slot._lock = lock  # type: ignore[assignment]
    _broker(posture=_WARN, policy=TrustAnchorPolicy(), slot=slot)
    assert finished  # the control: there was a build to empty
    assert lock.taken == 1
    assert slot._held is None


def test_a_build_that_raises_leaves_the_slot_empty(
    tmp_path: Path,
    pki: _Pki,  # noqa: F811 - the imported fixture
) -> None:
    """The slot holds one anchor's opener and the next anchor's build raises: the old opener is not
    left held for an anchor the app no longer resolves. A pin, not a red-first test."""
    slot = AiOpenerSlot()
    _broker(posture=_ENFORCING, policy=TrustAnchorPolicy(crl_file=pki.crl_file), slot=slot)
    assert slot._held is not None  # the control
    missing = TrustAnchorPolicy(crl_file=str(tmp_path / "gone.pem"))
    with pytest.raises(ai_broker_mod.AiBrokerError, match="endpoint opener refused"):
        _broker(posture=_ENFORCING, policy=missing, slot=slot)
    assert slot._held is None


def test_a_broker_with_no_slot_makes_none(
    monkeypatch: pytest.MonkeyPatch,
    pki: _Pki,  # noqa: F811 - the imported fixture
) -> None:
    """BACKLOG #8413 item 9: a broker built with no slot builds no throwaway slot and lock. Red
    before the fix: it made one for each such build."""
    made: list[AiOpenerSlot] = []

    def recording() -> AiOpenerSlot:
        made.append(AiOpenerSlot())
        return made[-1]

    monkeypatch.setattr(ai_broker_mod, "AiOpenerSlot", recording)
    _broker(posture=_ENFORCING, policy=TrustAnchorPolicy(crl_file=pki.crl_file))
    _broker(posture=_WARN, policy=None)
    assert made == []


def test_the_ai_hop_takes_the_shared_or_own_choice_from_rest(
    monkeypatch: pytest.MonkeyPatch,
    pki: _Pki,  # noqa: F811 - the imported fixture
) -> None:
    """BACKLOG #8413 item 8: the AI hop asks rest.py's ``_verifying_opener`` for the shared opener
    or one of its own, as the other hops that call it do, and hands it the hop's own label. Red
    before the fix: the broker made that choice itself."""
    asked: list[tuple[bool, str]] = []
    real = rest._verifying_opener

    def recording(*, trust_anchor: TrustAnchor, connector: str) -> urllib.request.OpenerDirector:
        asked.append((trust_anchor.narrows, connector))
        return real(trust_anchor=trust_anchor, connector=connector)

    monkeypatch.setattr(ai_broker_mod, "_verifying_opener", recording, raising=False)
    crl = TrustAnchorPolicy(crl_file=pki.crl_file)
    for slot in (None, AiOpenerSlot()):
        _broker(posture=_ENFORCING, policy=crl, slot=slot)
        _broker(posture=_WARN, policy=None, slot=slot)
    assert asked == [(True, "AI endpoint"), (False, "AI endpoint")] * 2


def test_the_attestation_remedy_tail_is_written_once() -> None:
    """BACKLOG #8413 item 7: both remedies end with one shared text, so an edit reaches both. Each
    still opens with its own literal words, which the next test pins. Red before the fix: the tail
    was written out twice and only a test kept the copies equal."""
    phrase = "Such an endpoint is verified against the OS trust store alone"
    assert phrase in ai_broker_mod._AI_ATTESTATION_LEVER
    assert phrase in ai_broker_mod._AI_CRL_LEVER
    assert inspect.getsource(ai_broker_mod).count(phrase) == 1


def test_each_attestation_remedy_is_written_as_it_is_logged() -> None:
    """Item 13 (and 26, 43): each remedy's opening words are written in the source as logged, so a
    grep for them finds it, and no text is made by upper-casing another. Red before the fix: the
    text began "set [ai]..." and the code upper-cased it."""
    opening = "Set [ai].endpoint_revocation_attested = true with an "
    assert ai_broker_mod._AI_ATTESTATION_LEVER.startswith(opening)
    # The CRL remedy ends with the same attestation remedy, so the two cannot drift apart.
    tail = ai_broker_mod._AI_ATTESTATION_LEVER[1:]
    assert ai_broker_mod._AI_CRL_LEVER.endswith(", or s" + tail)
    assert ".upper()" not in inspect.getsource(ai_broker_mod._revocation_lever)
    with pytest.raises(ai_broker_mod.AiBrokerError) as info:
        _broker(posture=_ENFORCING)
    assert "Set [ai].endpoint_revocation_attested = true with an " in str(info.value)


def test_the_on_box_remedy_names_the_hosts_the_code_reads_as_loopback() -> None:
    """The refusal's last remedy names endpoint hosts the refusal reads as on-box, and the
    spellings it reads as remote, so following it crosses the refusal. Red before the fix: it said
    "use an endpoint on this machine", and a resolver may take ``localhost.`` or ``127.0.0.1.`` as
    this box, yet each is read as remote and refused with that same remedy."""
    named = ("localhost", "127.0.0.1", "[::1]")
    # Not an exhaustive list: other spellings the predicate reads as loopback cross too.
    also_loopback = ("LOCALHOST", "127.0.0.2", "[0:0:0:0:0:0:0:1]")
    near_misses = ("localhost.", "127.0.0.1.", "127.1")
    for lever in (ai_broker_mod._AI_ATTESTATION_LEVER, ai_broker_mod._AI_CRL_LEVER):
        assert "this machine" not in lever
        assert (
            "at least a spelling with a trailing dot, or a shortened IPv4 address such as 127.1"
            in lever
        )
        assert "whose host reads as loopback here, such as localhost, 127.0.0.1 or [::1]" in lever
        assert "and list that host in [ai].allowed_endpoints as the URL writes it" in lever
        assert "verified against the OS trust store alone, with neither [tls] file" in lever
    # Each host the remedy names builds under an enforcing posture, with no CRL or attestation.
    for host in named + also_loopback:
        _broker(
            endpoint=f"https://{host}/v1/messages",
            allowed=(host,),
            posture=_ENFORCING,
        )
    # Each spelling the remedy says reads as remote is refused, with either remedy text.
    for host in near_misses:
        for policy, lever in (
            (None, ai_broker_mod._AI_ATTESTATION_LEVER),
            (TrustAnchorPolicy(), ai_broker_mod._AI_CRL_LEVER),
        ):
            with pytest.raises(ai_broker_mod.AiBrokerError) as info:
                _broker(
                    endpoint=f"https://{host}/v1/messages",
                    allowed=(host,),
                    posture=_ENFORCING,
                    policy=policy,
                )
            assert str(info.value).endswith(lever), str(info.value)


def test_each_caller_of_the_ai_opener_chooser_is_a_census_site() -> None:
    """Items 22 and 32: the revocation census treats ``_ai_endpoint_opener`` as a builder, so the
    function that calls it is the site, tied to its own guard call, and a new caller fails the
    census until it is listed. Red before the fix: ``_endpoint_opener`` was the site, guarded by
    one named caller, so a second caller dialled with no guard and the census stayed green."""
    sites = _scan().sites
    assert "messagefoundry/transports/ai_broker.py::AiBroker.__init__" in sites
    assert "messagefoundry/transports/ai_broker.py::_ai_endpoint_opener" not in sites


async def test_an_opener_slot_of_another_type_answers_503(
    engine: Engine,  # noqa: F811 - the imported fixture
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An embedder that overwrites ``app.state.ai_opener_slot`` with something else, ``None``
    included, is refused as a misconfiguration, as a ``tls_settings`` stash of another type is,
    rather than built around with a fresh opener on every request. Nothing is sent. The endpoint
    is attested, so the slot is the only reason for the 503: the same app answers 200 first."""
    dialled = _record_openers(monkeypatch)
    ai = _managed_ai(
        endpoint_revocation_attested=True,
        endpoint_revocation_attested_reason="synthetic: covered elsewhere",
    )
    app = create_app(engine, ai_settings=ai, allow_no_auth=True)
    assert await _chat(app) == 200  # the control: the slot create_app set
    for other in (object(), None):
        app.state.ai_opener_slot = other
        assert await _chat(app) == 503
    assert len(dialled) == 1
