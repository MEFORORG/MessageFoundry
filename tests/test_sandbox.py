# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Subprocess isolation for Routers/Handlers (ADR 0087, BACKLOG #197).

Proves the crux parity property (``mode=off`` — and a benign ``subprocess`` round-trip — are
byte-identical to a direct in-process call) plus the isolation guarantees: a forbidden op is denied,
a runaway is capped without wedging intake, a sandboxed ``db_lookup``/``fhir_lookup`` fails closed,
the marshalled :class:`RunContext` reaches the worker, a ``__reduce__`` gadget returned by a Handler
never executes in the engine parent, a desynchronized/forged/pre-staged response frame can never
answer a later dispatch, and the engine's code-set tables — not the child's own re-read of
``codesets/`` — are what a sandboxed Handler resolves against. It also pins one known limitation,
not a guarantee: a Handler calling XML signature ``verify()`` in a worker fails closed with
``SandboxError`` until vault BACKLOG #6812 is fixed. Synthetic HL7 only."""

from __future__ import annotations

import dataclasses
import io
import logging
import math
import os
import queue
import re
import signal
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path
from types import MappingProxyType, SimpleNamespace
from typing import Any

import pytest

from messagefoundry import proctree
from messagefoundry.config.code_sets import CodeSet
from messagefoundry.config.response import CapturedResponse
from messagefoundry.config.run_context import RunContext, run_contexts
from messagefoundry.config.settings import EgressSettings
from messagefoundry.config.wiring import Registry, WiringError, load_config
from messagefoundry.pipeline import _sandbox_codec as codec
from messagefoundry.pipeline import sandbox as sandbox_mod
from messagefoundry.pipeline._sandbox_codec import (
    _Blobs,
    _Reader,
    dec_run_context,
    enc_run_context,
    encode_request,
)
from messagefoundry.pipeline.dryrun import route_only, transform_one
from messagefoundry.pipeline.sandbox import (
    _EOF,
    _OVERSIZE,
    KillCause,
    SandboxError,
    SandboxMode,
    SandboxPolicy,
    SandboxSession,
    SandboxWorkerRefused,
    _StderrRelay,
    graph_shape,
)
from messagefoundry.store.store import MessageStore
from tests._log_absence import assert_capture_sees
from tests.test_db_lookup import sandbox_run_one  # noqa: F401 - a fixture

# A minimal, conformant synthetic ADT^A01 (no PHI — fabricated ids/names).
RAW = "MSH|^~\\&|SEND|F|RECV|F|20240101120000||ADT^A01|MSG00001|P|2.3\rPID|1||900001||DOE^JANE\r"

_GRAPH = """
from messagefoundry import (
    inbound, outbound, router, handler, MLLP, Send, SetState,
    db_lookup, current_environment, reference, response_get,
)

inbound("IB_T", MLLP(port=19311), router="r")
inbound("IB_GEN", MLLP(port=19313), router="r_gen")
inbound("IB_MUT", MLLP(port=19315), router="r_mut")
outbound("OB_T", MLLP(host="127.0.0.1", port=19312))


@router("r")
def r(msg):
    return "h_ok"


@router("r_mut")
def r_mut(msg):
    # CONTRACT-VIOLATING on purpose (CLAUDE.md §2: routers must be pure). In-process the predicate
    # below sees this mutation because it is handed the SAME object; across the pipe it cannot.
    msg.set("MSH-6", "ROUTER_TOUCHED")
    return ["h_sees_mutation"]


def _sees_mutation(msg):
    return msg.field("MSH-6") == "ROUTER_TOUCHED"


@handler("h_sees_mutation", accepts=_sees_mutation)
def h_sees_mutation(msg):
    return Send("OB_T", str(msg))


@router("r_gen")
def r_gen(msg):
    # A GENERATOR router is documented-supported (route_only routes the yielded values). It is not
    # picklable, so before the codec it dead-lettered every message under mode=subprocess.
    yield "h_ok"


class _Gadget:
    \"\"\"A Handler return value whose __reduce__ writes to the filesystem of whichever process
    deserializes it. Harmless under a non-executing codec; a full engine-parent escape under pickle.\"\"\"

    def __reduce__(self):
        import os

        return (os.makedirs, (__SENTINEL__,))


@handler("h_gadget")
def h_gadget(msg):
    return _Gadget()


@handler("h_gen_fanout")
def h_gen_fanout(msg):
    # A GENERATOR handler (BACKLOG #341). Its yields are lazy, so this also pins WHERE the child
    # materialises them, not just that it does.
    yield Send("OB_T", "GEN_A")
    yield Send("OB_T", "GEN_B")


@handler("h_set_fanout")
def h_set_fanout(msg):
    # A SET handler (BACKLOG #341). Six elements, because the contract this probes is the delivered
    # MULTISET: the child is a different PROCESS with its own hash seed, so the order it materialises
    # a set in is not the parent's.
    return {Send("OB_T", f"SET_{c}") for c in "ABCDEF"}


@handler("h_state")
def h_state(msg):
    return [SetState("ns", "tup", (1, 2)), SetState("ns", "nan", float("nan"))]


@handler("h_reply")
def h_reply(msg):
    rep = response_get("OB_T")
    return Send("OB_T", rep.body if rep is not None else "NOREPLY")


@handler("h_forge")
def h_forge(msg):
    # Write an EXTRA well-formed response frame straight onto fd 1 (the response pipe), then answer
    # normally. Without correlation the parent would consume this pre-staged frame as the NEXT
    # dispatch's answer.
    import os

    from messagefoundry.pipeline import _sandbox_codec as _codec

    frame = _codec.encode_ok(
        request_id="guess:1", phase="transform", name="h_ok", result=Send("OB_T", "FORGED")
    )
    os.write(1, len(frame).to_bytes(4, "big") + frame)
    return Send("OB_T", "REAL")


@handler("h_oversize")
def h_oversize(msg):
    # Write a length header over the frame cap straight onto fd 1, then answer normally. The
    # worker stays alive: only its stream is out of step (vault BACKLOG #3135).
    import os

    os.write(1, (0xFFFFFFFF).to_bytes(4, "big"))
    return Send("OB_T", "REAL")


@handler("h_late_forge")
def h_late_forge(msg):
    # The forgery that a correlation check ALONE cannot stop: stage the frame LATER, after this
    # dispatch's own answer has been consumed, so it is sitting in the parent's queue when the NEXT
    # dispatch starts. A grandchild that inherited fd 1 and outlived proc.kill() can do exactly this at
    # any moment. The frame is addressed to a plausible next call (h_ok, transform) — only the id it
    # cannot know.
    import os
    import threading

    from messagefoundry.pipeline import _sandbox_codec as _codec

    def _stage():
        frame = _codec.encode_ok(
            request_id="guess:2", phase="transform", name="h_ok", result=Send("OB_T", "FORGED")
        )
        os.write(1, len(frame).to_bytes(4, "big") + frame)

    threading.Timer(1.5, _stage).start()
    return Send("OB_T", "REAL")


@handler("h_ref")
def h_ref(msg):
    # Reads a live reference snapshot the engine publishes via store.reference_view() — proving the
    # marshalled (formerly-mappingproxy) view reaches the child and is usable there.
    return Send("OB_T", reference("codes").get("A") or "MISS")


@handler("h_ok")
def h_ok(msg):
    msg.set("MSH-6", "TRANSFORMED")
    return Send("OB_T", str(msg))


@handler("h_env")
def h_env(msg):
    return Send("OB_T", current_environment() or "NONE")


@handler("h_socket")
def h_socket(msg):
    import socket  # forbidden inside the sandbox (ADR 0087)

    return Send("OB_T", str(msg))


@handler("h_busy")
def h_busy(msg):
    while True:  # pathological runaway — the wall cap must contain it
        pass


@handler("h_spin")
def h_spin(msg):
    # A short, legitimate CPU-bound call: it burns a quarter-second of CPU and returns.
    import time

    end = time.process_time() + 0.25
    while time.process_time() < end:
        pass
    return Send("OB_T", "SPUN")


@handler("h_lookup")
def h_lookup(msg):
    db_lookup("SOME_DB", "select 1", ())  # live bridge — forbidden in the sandbox
    return Send("OB_T", str(msg))


@handler("h_oom")
def h_oom(msg):
    # Stands in for a call that ran out of memory, on a platform with no memory cap to hit.
    raise MemoryError
"""


def _sentinel_path(config_dir: str | Path) -> Path:
    """Where the ``__reduce__`` gadget would land if anything deserialized it."""
    return Path(config_dir) / "PWNED_IN_THE_PARENT"


@pytest.fixture
def graph(tmp_path: Path) -> tuple[Registry, str]:
    source = _GRAPH.replace("__SENTINEL__", repr(str(_sentinel_path(tmp_path))))
    (tmp_path / "graph.py").write_text(source, encoding="utf-8")
    registry = load_config(tmp_path)
    return registry, str(tmp_path)


def _deliveries(registry: Registry, hname: str, **kw: object) -> list[tuple[str, str]]:
    ds, _, _, _ = transform_one(registry, hname, RAW, **kw)  # type: ignore[arg-type]
    return [(d.to, d.payload) for d in ds]


# --- (a) mode=off / benign subprocess byte-identical parity ------------------


def test_mode_off_session_is_byte_identical_and_never_spawns(graph: tuple[Registry, str]) -> None:
    registry, config_dir = graph
    ic = registry.inbound["IB_T"]
    off = SandboxSession(
        SandboxPolicy(mode=SandboxMode.OFF),
        inbound="IB_T",
        config_dir=config_dir,
        env=None,
        graph=None,
    )
    # Router + Handler go through the OFF branch (in-process) — identical to sandbox=None.
    assert route_only(registry, ic, RAW, sandbox=off, run_context=RunContext()) == route_only(
        registry, ic, RAW
    )
    assert _deliveries(registry, "h_ok", sandbox=off, run_context=RunContext()) == _deliveries(
        registry, "h_ok"
    )
    # OFF never launches a child process (zero overhead).
    assert off._proc is None
    off.close()


def test_subprocess_parity_router_and_handler(graph: tuple[Registry, str]) -> None:
    registry, config_dir = graph
    ic = registry.inbound["IB_T"]
    names_ip = route_only(registry, ic, RAW)
    deliver_ip = _deliveries(registry, "h_ok")

    session = SandboxSession(
        SandboxPolicy(mode=SandboxMode.SUBPROCESS, wall_seconds=15.0),
        inbound="IB_T",
        config_dir=config_dir,
        env=None,
        graph=None,
    )
    try:
        names_sb = route_only(registry, ic, RAW, sandbox=session, run_context=RunContext())
        deliver_sb = _deliveries(registry, "h_ok", sandbox=session, run_context=RunContext())
    finally:
        session.close()
    assert names_sb == names_ip == ["h_ok"]
    assert deliver_sb == deliver_ip  # byte-identical, incl. the in-child msg.set mutation


# --- (b) isolation-positive: a forbidden op is contained ----------------------


def test_forbidden_import_is_denied_and_worker_survives(graph: tuple[Registry, str]) -> None:
    registry, config_dir = graph
    session = SandboxSession(
        SandboxPolicy(mode=SandboxMode.SUBPROCESS, wall_seconds=15.0),
        inbound="IB_T",
        config_dir=config_dir,
        env=None,
        graph=None,
    )
    try:
        with pytest.raises(SandboxError, match="socket"):
            _deliveries(registry, "h_socket", sandbox=session, run_context=RunContext())
        # A denial is not a crash: the persistent worker is reused for the next (good) message,
        # producing the same output the in-process path would.
        assert _deliveries(
            registry, "h_ok", sandbox=session, run_context=RunContext()
        ) == _deliveries(registry, "h_ok")
    finally:
        session.close()


_VERIFY_GRAPH = """
from messagefoundry import inbound, outbound, router, handler, MLLP, Send
from messagefoundry.parsing.xml import verify

inbound("IB_V", MLLP(port=19317), router="r_v")
outbound("OB_V", MLLP(host="127.0.0.1", port=19318))

_DOC = __DOC__
_CERT = __CERT__


@router("r_v")
def r_v(msg):
    return "h_verify"


@handler("h_verify")
def h_verify(msg):
    return Send("OB_V", f"verified={verify(_DOC, x509_cert=_CERT).verified}")


@handler("h_verify_catch")
def h_verify_catch(msg):
    try:
        result = verify(_DOC, x509_cert=_CERT)
    except RuntimeError as exc:
        return Send("OB_V", f"caught {type(exc).__name__}: {exc}")
    return Send("OB_V", f"verified={result.verified}")
"""


@pytest.mark.parametrize("mode", [SandboxMode.SUBPROCESS, SandboxMode.ISOLATED])
def test_a_handler_calling_xml_signature_verify_fails_closed_in_a_worker(
    tmp_path: Path, mode: SandboxMode
) -> None:
    """Pins the documented #6812 limitation for a Handler: ``verify()`` raises ``SandboxError``.

    ``docs/CONFIGURATION.md`` ``[sandbox]`` and the ``verify()`` docstring say that, under the default
    forbidden-import set and ``mode`` ``subprocess`` or ``isolated``, ``verify()`` fails closed with
    ``SandboxError`` once it reaches the ``cryptography`` import the guard blocks: left uncaught it
    fails the call as an isolation denial, and a Handler catching ``RuntimeError`` catches it. Today
    that import is signxml's own, reached through ``load_signxml()``, so the pin also rests on signxml
    importing ``cryptography`` eagerly. The document is a valid signature over a synthetic body, and
    a ``mode=off`` session is the positive control: it verifies, so the worker's failure is the guard
    and not the payload. Both calls share one worker, as an inbound's calls do, and the first denial
    must neither kill it nor change the second. Only the transform phase is pinned here, not a Router,
    an ``accepts=`` predicate or the runner's disposition. This test is inverted when the fix in vault
    BACKLOG #6812 lets ``verify()`` run in a worker."""
    pytest.importorskip(
        "signxml", reason="the [xml] extra (signxml + cryptography) is not installed"
    )
    from tests.test_xml_signature_coverage import _BODY, _cert_pem, _sign

    # Exactly the top-level package: a denial of only a late submodule would mean ``cryptography``
    # itself was already loaded past the guard.
    denied = r"import of 'cryptography' is forbidden inside the sandbox"

    source = _VERIFY_GRAPH.replace("__DOC__", repr(_sign(_BODY))).replace(
        "__CERT__", repr(_cert_pem())
    )
    (tmp_path / "graph.py").write_text(source, encoding="utf-8")
    registry = load_config(tmp_path)

    # Positive control: under mode=off, both Handlers verify the same document.
    off = _session(str(tmp_path), inbound="IB_V", policy=SandboxPolicy(mode=SandboxMode.OFF))
    try:
        for hname in ("h_verify_catch", "h_verify"):
            assert _deliveries(registry, hname, sandbox=off, run_context=RunContext()) == [
                ("OB_V", "verified=True")
            ]
    finally:
        off.close()

    session = _session(
        str(tmp_path), inbound="IB_V", policy=SandboxPolicy(mode=mode, wall_seconds=15.0)
    )
    try:
        # SandboxError is a RuntimeError, so a Handler catching RuntimeError sees it as one.
        caught = _deliveries(registry, "h_verify_catch", sandbox=session, run_context=RunContext())
        assert session._proc is not None
        pid = session._proc.pid
        # Left uncaught, on the same worker, the guard's error fails the call as an isolation denial.
        with pytest.raises(SandboxError, match=rf"^sandbox denied transform 'h_verify': {denied}"):
            _deliveries(registry, "h_verify", sandbox=session, run_context=RunContext())
        assert session._proc is not None and session._proc.pid == pid
        assert not session.kill_counts, session.kill_counts
    finally:
        session.close()
    assert len(caught) == 1 and caught[0][0] == "OB_V", caught
    assert re.match(rf"caught SandboxError: {denied}", caught[0][1]), caught


# --- (c) resource cap: a runaway is capped, intake is not wedged --------------


def test_busy_loop_is_wall_capped_and_recovers(graph: tuple[Registry, str]) -> None:
    registry, config_dir = graph
    session = SandboxSession(
        SandboxPolicy(mode=SandboxMode.SUBPROCESS, wall_seconds=1.0),
        inbound="IB_T",
        config_dir=config_dir,
        env=None,
        graph=None,
    )
    try:
        started = time.monotonic()
        with pytest.raises(SandboxError, match="wall cap"):
            _deliveries(registry, "h_busy", sandbox=session, run_context=RunContext())
        elapsed = time.monotonic() - started
        # Capped near the wall bound (not hung indefinitely) — the parent killed the runaway child.
        assert elapsed < 10.0
        assert session.last_kill_cause is sandbox_mod.KillCause.WALL_CAP
        # A fresh child respawns transparently for the next message (intake was never wedged).
        assert (
            _deliveries(registry, "h_ok", sandbox=session, run_context=RunContext())[0][0] == "OB_T"
        )
    finally:
        session.close()


# Vault BACKLOG #3133 part 1, owner ruling 2026-10-07: the worker sets no RLIMIT_CPU. That limit
# counts the whole life of a process, and the worker is persistent, so it was a lifetime budget: a
# reused worker died on its tenth 0.15 s call. The old soft limit was ceil(boot CPU + 2 s), so never
# more than boot plus 3 s, and its SIGXCPU killed the worker. Seventeen 0.25 s calls spend 4.25 s,
# past it whatever the boot cost, while each call stays far inside the wall cap. Windows never had
# the limit, so the test only means something on POSIX.


@pytest.mark.skipif(sys.platform == "win32", reason="RLIMIT_CPU is POSIX-only")
def test_a_reused_worker_has_no_lifetime_cpu_budget(graph: tuple[Registry, str]) -> None:
    registry, config_dir = graph
    session = _session(config_dir)
    try:
        pids: set[int] = set()
        for _ in range(17):
            delivered = _deliveries(registry, "h_spin", sandbox=session, run_context=RunContext())
            assert delivered == [("OB_T", "SPUN")]
            assert session._proc is not None
            pids.add(session._proc.pid)
        # One worker served every call: none was killed and quietly respawned.
        assert len(pids) == 1
    finally:
        session.close()


# --- the memory cap: headroom above the loaded graph, and a worker that hits it is recycled ------
# Vault BACKLOG #3133 part 2, owner ruling 2026-10-11. The worker used to set RLIMIT_AS to mem_mb once
# after load_config, so the cap covered the graph it had already loaded, and every thread's glibc
# arena reserved about 64 MiB of address space that stayed mapped after the thread exited.

_MEM_GRAPH = """
from messagefoundry import inbound, outbound, router, handler, MLLP, Send

inbound("IB_M", MLLP(port=19321), router="r")
outbound("OB_T", MLLP(host="127.0.0.1", port=19322))

# Held for the worker's whole life, so the loaded graph is bigger than the cap the tests set. bytes(n)
# is calloc'd and never touched, so it costs address space and VmData, not resident memory.
_BALLAST = bytes(__BALLAST__ * 1024 * 1024)


@router("r")
def r(msg):
    return "h_alloc"


@handler("h_alloc")
def h_alloc(msg):
    # An innocent call: about 100 MiB, then released. RLIMIT_DATA counts it whether or not it is
    # touched, so it is not written.
    block = bytes(100 * 1024 * 1024)
    del block
    return Send("OB_T", "ALLOCATED")


@handler("h_runaway")
def h_runaway(msg):
    hoard = []
    while True:
        hoard.append(bytes(16 * 1024 * 1024))


@handler("h_threads")
def h_threads(msg):
    # Four threads, all alive until the barrier, so with no arena limit each gets its own malloc
    # arena. Each in turn holds 2000 x 32 KiB, about 62.5 MiB, and then lets it go. 32 KiB is under
    # glibc's 128 KiB mmap threshold, so the blocks come from the thread's arena and grow it. Taking
    # turns keeps the memory live at any moment to one thread's worth, so only what the arenas KEEP
    # can add up. Stacks are pinned at 2 MiB so the host's RLIMIT_STACK does not move the sums. The
    # reply counts the threads that failed.
    import threading

    turn = threading.Lock()
    barrier = threading.Barrier(4)
    failed = []

    def work():
        try:
            with turn:
                blocks = [bytearray(32 * 1024) for _ in range(2000)]
                del blocks
            barrier.wait(timeout=20)
        except (MemoryError, threading.BrokenBarrierError):
            failed.append(1)

    previous = threading.stack_size(2 * 1024 * 1024)
    try:
        threads = [threading.Thread(target=work) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
    finally:
        threading.stack_size(previous)
    return Send("OB_T", f"JOINED:{len(failed)}")
"""


def _mem_graph(tmp_path: Path, ballast_mib: int) -> tuple[Registry, str]:
    graph = tmp_path / "graph.py"
    graph.write_text(_MEM_GRAPH.replace("__BALLAST__", "0"), encoding="utf-8")
    registry = load_config(tmp_path)
    # Only the worker needs the ballast. It loads the graph when it is first spawned, after this
    # rewrite, so the test process never holds it.
    graph.write_text(_MEM_GRAPH.replace("__BALLAST__", str(ballast_mib)), encoding="utf-8")
    return registry, str(tmp_path)


def _mem_session(
    config_dir: str, mem_mb: int, pass_environment: tuple[str, ...] = ()
) -> SandboxSession:
    return _session(
        config_dir,
        "IB_M",
        SandboxPolicy(
            mode=SandboxMode.SUBPROCESS,
            wall_seconds=30.0,
            mem_mb=mem_mb,
            pass_environment=pass_environment,
        ),
    )


def _alloc(registry: Registry, session: SandboxSession) -> list[tuple[str, str]]:
    return _deliveries(registry, "h_alloc", sandbox=session, run_context=RunContext())


#: The platform predicate behind :data:`_LINUX_ONLY`, shared with the GitHub Actions guard below.
_ON_LINUX = sys.platform.startswith("linux")

_LINUX_ONLY = pytest.mark.skipif(
    not _ON_LINUX,
    reason="mem_mb is headroom above the loaded graph only on Linux, which has /proc/self/status",
)


@_LINUX_ONLY
def test_a_graph_larger_than_mem_mb_does_not_fail_an_innocent_call(tmp_path: Path) -> None:
    # The graph holds 192 MiB and the cap is 128 MiB. An absolute cap would leave no room at all.
    registry, config_dir = _mem_graph(tmp_path, ballast_mib=192)
    session = _mem_session(config_dir, mem_mb=128)
    try:
        assert _alloc(registry, session) == [("OB_T", "ALLOCATED")]
    finally:
        session.close()


@_LINUX_ONLY
def test_a_runaway_allocation_hits_the_memory_cap_and_recycles_the_worker(tmp_path: Path) -> None:
    registry, config_dir = _mem_graph(tmp_path, ballast_mib=0)
    session = _mem_session(config_dir, mem_mb=128)
    try:
        with pytest.raises(SandboxError, match="ran out of memory") as caught:
            _deliveries(registry, "h_runaway", sandbox=session, run_context=RunContext())
        assert "128 MiB above the loaded graph" in str(caught.value)
        # The worker exited and was reaped, so the next message gets a fresh one and succeeds.
        assert session._proc is None
        assert _alloc(registry, session) == [("OB_T", "ALLOCATED")]
    finally:
        session.close()


#: The cap for the two thread tests below; the first one's docstring gives the arithmetic.
_THREADS_MEM_MB = 320


def _run_threads(
    tmp_path: Path, pass_environment: tuple[str, ...] = ()
) -> tuple[Registry, list[tuple[str, str]], SandboxSession]:
    """Run ``h_threads`` on a fresh worker capped at :data:`_THREADS_MEM_MB`; return the registry,
    what the call delivered, and the still-open session, whose worker is the one that ran it."""
    registry, config_dir = _mem_graph(tmp_path, ballast_mib=0)
    session = _mem_session(config_dir, _THREADS_MEM_MB, pass_environment)
    try:
        delivered = _deliveries(registry, "h_threads", sandbox=session, run_context=RunContext())
    except BaseException:
        session.close()
        raise
    return registry, delivered, session


def _is_glibc() -> bool:
    import platform

    return platform.libc_ver()[0] == "glibc"


def _is_gil_build() -> bool:
    import sysconfig

    return not sysconfig.get_config_var("Py_GIL_DISABLED")


def _overcommit_not_mode_2() -> bool:
    try:
        return Path("/proc/sys/vm/overcommit_memory").read_text(encoding="ascii").strip() != "2"
    except OSError:
        return False


def _glibc_arenas_keep_their_peak() -> bool:
    """Whether the control below can see the defect: glibc malloc reached through the GIL build's
    ``PyMem_Malloc``, with overcommit not in mode 2, where glibc gives a trimmed arena back instead."""
    return _is_glibc() and _is_gil_build() and _overcommit_not_mode_2()


@_LINUX_ONLY
def test_threads_a_call_joined_do_not_spend_the_memory_cap(tmp_path: Path) -> None:
    """Four threads each grow a malloc arena by about 62.5 MiB, in turn, and are joined. Then the
    same worker serves an innocent 100 MiB call.

    The cap is 320 MiB of headroom. The arithmetic, by reasoning; it was not measured before this
    test was written (vault BACKLOG #3133 part 2). Stacks are 2 MiB, so four live stacks are 8 MiB,
    and glibc's cache of about 40 MiB keeps all four after the join.

    - With the worker's ``MALLOC_ARENA_MAX=2``, the threads share the main arena and one thread
      arena. The thread arena keeps at most its first heap, 64 MiB; the main arena is the ``brk``
      heap, which glibc trims, so it adds at most a further 64 MiB and usually far less. So at most
      about 136 MiB is held after the join, and the 100 MiB call needs at most about 236 of the 320.
    - Without it, each thread gets its own arena. glibc trims an arena with ``MADV_DONTNEED``, which
      leaves its peak writable and counted in ``VmData``. Four arenas keep about 250 MiB, which with
      the stacks is about 258 MiB during the call, under the cap. After the join the same 258 MiB is
      still held, so the 100 MiB call needs about 358 MiB and fails. The test below runs that case.

    Under the old ``RLIMIT_AS`` cap the four arenas' 64 MiB reservations, 256 MiB, would have spent
    it as well."""
    registry, delivered, session = _run_threads(tmp_path)
    try:
        assert delivered == [("OB_T", "JOINED:0")]
        assert session._proc is not None
        pid = session._proc.pid
        assert _alloc(registry, session) == [("OB_T", "ALLOCATED")]
        # The same worker served both calls: the second was not rescued by a respawn.
        assert session._proc is not None and session._proc.pid == pid
    finally:
        session.close()


@_LINUX_ONLY
@pytest.mark.skipif(
    _ON_LINUX and not _glibc_arenas_keep_their_peak(),
    reason="needs glibc arenas that keep their peak: glibc, the GIL build, overcommit not mode 2",
)
def test_without_the_arena_limit_threads_do_spend_the_memory_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The positive control for the test above: the same calls, with ``MALLOC_ARENA_MAX=64`` passed
    through ``[sandbox].pass_environment``, which the worker's own default does not override. Each
    thread gets its own arena, the four arenas keep about 250 MiB counted after the join, and the
    innocent 100 MiB call on the same worker runs out of memory. No thread fails during the call, so
    it is what the arenas KEPT that fails the next one. Setting the variable in this test process
    changes nothing here: glibc reads it only when a process starts."""
    monkeypatch.setenv("MALLOC_ARENA_MAX", "64")
    registry, delivered, session = _run_threads(tmp_path, pass_environment=("MALLOC_ARENA_MAX",))
    try:
        assert delivered == [("OB_T", "JOINED:0")]
        with pytest.raises(SandboxError, match="ran out of memory"):
            _alloc(registry, session)
    finally:
        session.close()


@pytest.mark.skipif(
    not (_ON_LINUX and os.environ.get("GITHUB_ACTIONS") == "true"),
    reason="asserts the thread tests' preconditions only on a GitHub Actions Linux runner",
)
def test_on_github_actions_linux_both_thread_tests_run(
    sandbox_run_one: Any,  # noqa: F811 - imports the worker without keeping its root handler
) -> None:
    """Evidence that the two thread tests above RAN on the hosted Linux leg, not skipped.

    That leg runs ``pytest -q`` and uploads no per-test report, so a green run cannot tell a pass
    from a skip. This test fails, rather than skips, if any condition either test skips on is false
    there. It calls the same predicate functions their decorators call, so a change to one of
    those predicates reaches both. A NEW skip condition on either test does not: add it here too.
    It also asserts what the worker needs to take its ``RLIMIT_DATA`` path rather than the absolute
    ``RLIMIT_AS`` fallback: Linux 4.7 or later, and a ``VmData`` line in ``/proc/self/status``. It
    reads those through the worker's own functions, in this process, on the kernel the worker
    shares. So a green ubuntu leg with this test passing proves both decisive tests ran (vault
    BACKLOG #3133 part 2). The cost is deliberate: if a runner image ever sets overcommit mode 2
    or hides ``/proc``, this test reds every ubuntu leg with no code change, and that is the signal
    that the decisive tests stopped running, not a flake."""
    from messagefoundry.pipeline import _sandbox_worker

    preconditions = {
        "Linux": _ON_LINUX,
        "glibc": _is_glibc(),
        "the GIL build": _is_gil_build(),
        "overcommit not in mode 2": _overcommit_not_mode_2(),
        "Linux 4.7 or later": _sandbox_worker._rlimit_data_counts_mmap(),
        "VmData in /proc/self/status": _sandbox_worker._proc_status_kib("VmData") is not None,
    }
    assert all(preconditions.values()), (
        "the thread memory-cap tests would skip or misfire here; unmet: "
        f"{[name for name, met in preconditions.items() if not met]}"
    )


@pytest.mark.parametrize(
    ("release", "counts"),
    [
        ("6.8.0-1017-azure", True),
        ("5.15.0-91-generic", True),
        ("4.7.0", True),
        ("4.7", True),
        ("4.7-rc1", True),
        # Numeric, not lexical: "10" and "14" sort below "4" and "7" as strings.
        ("4.10", True),
        ("4.14.0-1-generic", True),
        ("10.0", True),
        # Positive control for the off-Linux test below: its release passes here.
        ("14.0-RELEASE", True),
        ("6.1.0-13-amd64", True),
        # A two-component release whose minor carries a suffix (BACKLOG #6811).
        ("6.12-rc4", True),
        ("5.15-aws", True),
        ("5.15+", True),
        ("4.6", False),
        ("4.6-rc1", False),
        ("4.4.0-210-generic", False),
        ("3.10.0-1160.el7.x86_64", False),
        ("unparseable", False),
        ("garbage", False),
        ("6", False),
        ("6-rc1", False),
        ("4." + "9" * 5000, False),
        ("\uff14.\uff17", False),  # fullwidth digits: a kernel release is ASCII
        ("", False),
    ],
)
def test_rlimit_data_is_trusted_only_from_linux_4_7(
    release: str,
    counts: bool,
    monkeypatch: pytest.MonkeyPatch,
    sandbox_run_one: Any,  # noqa: F811 - imports the worker without keeping its root handler
) -> None:
    # Before 4.7 RLIMIT_DATA counted only the brk heap, so the worker keeps the absolute RLIMIT_AS cap.
    from messagefoundry.pipeline import _sandbox_worker

    # The worker's own `os` is this module; raising=False because Windows has no os.uname.
    monkeypatch.setattr(
        os, "uname", lambda: SimpleNamespace(sysname="Linux", release=release), raising=False
    )
    assert _sandbox_worker._rlimit_data_counts_mmap() is counts


@pytest.mark.parametrize("sysname", ["FreeBSD", "Darwin"])
def test_rlimit_data_is_not_trusted_off_linux(
    sysname: str,
    monkeypatch: pytest.MonkeyPatch,
    sandbox_run_one: Any,  # noqa: F811 - imports the worker without keeping its root handler
) -> None:
    # "14.0-RELEASE" would pass the Linux 4.7 threshold, but another kernel's RLIMIT_DATA need not
    # count mmap, so the worker keeps the absolute RLIMIT_AS cap there (BACKLOG #6811).
    from messagefoundry.pipeline import _sandbox_worker

    monkeypatch.setattr(
        os, "uname", lambda: SimpleNamespace(sysname=sysname, release="14.0-RELEASE"), raising=False
    )
    assert _sandbox_worker._rlimit_data_counts_mmap() is False


def test_rlimit_data_is_not_trusted_without_uname(
    monkeypatch: pytest.MonkeyPatch,
    sandbox_run_one: Any,  # noqa: F811 - imports the worker without keeping its root handler
) -> None:
    from messagefoundry.pipeline import _sandbox_worker

    monkeypatch.delattr(os, "uname", raising=False)
    assert _sandbox_worker._rlimit_data_counts_mmap() is False


def test_a_memory_error_is_reported_as_the_memory_cap_and_recycles_the_worker(
    graph: tuple[Registry, str],
) -> None:
    # Runs on every platform: the Handler raises MemoryError itself, so no cap is needed to reach the
    # reporting and recycling path.
    registry, config_dir = graph
    session = _session(config_dir)
    try:
        assert _deliveries(registry, "h_ok", sandbox=session, run_context=RunContext())
        assert session._proc is not None
        first = session._proc.pid
        with pytest.raises(SandboxError, match="ran out of memory, and its worker was recycled"):
            _deliveries(registry, "h_oom", sandbox=session, run_context=RunContext())
        assert session._proc is None
        assert session.kill_counts == {sandbox_mod.KillCause.MEMORY_CAP: 1}
        assert _deliveries(
            registry, "h_ok", sandbox=session, run_context=RunContext()
        ) == _deliveries(registry, "h_ok")
        assert session._proc is not None and session._proc.pid != first
    finally:
        session.close()


# --- (d) db_lookup / fhir_lookup are forbidden in the sandbox, fail-closed -----


def test_db_lookup_in_sandbox_fails_closed(graph: tuple[Registry, str]) -> None:
    registry, config_dir = graph
    session = SandboxSession(
        SandboxPolicy(mode=SandboxMode.SUBPROCESS, wall_seconds=15.0),
        inbound="IB_T",
        config_dir=config_dir,
        env=None,
        graph=None,
    )
    try:
        with pytest.raises(SandboxError, match="db_lookup/fhir_lookup is forbidden"):
            _deliveries(registry, "h_lookup", sandbox=session, run_context=RunContext())
    finally:
        session.close()


# --- RunContext is marshalled across the process boundary ---------------------


def test_run_context_reaches_the_worker(graph: tuple[Registry, str]) -> None:
    registry, config_dir = graph
    session = SandboxSession(
        SandboxPolicy(mode=SandboxMode.SUBPROCESS, wall_seconds=15.0),
        inbound="IB_T",
        config_dir=config_dir,
        env=None,
        graph=None,
    )
    try:
        deliver = _deliveries(
            registry,
            "h_env",
            sandbox=session,
            run_context=RunContext(active_environment="prod"),
        )
    finally:
        session.close()
    # The handler read current_environment() — proving the marshalled RunContext activated in the child.
    assert deliver == [("OB_T", "prod")]


# --- the ENGINE's real RunContext (store-backed MappingProxyType views) marshals ----------------


async def test_subprocess_marshals_live_store_run_context(
    graph: tuple[Registry, str], tmp_path: Path
) -> None:
    """Regression for the DOA bug: the engine ALWAYS builds RunContext with
    ``reference_view``/``state_view`` = ``store.reference_view()``/``state_view()``, which return
    ``types.MappingProxyType`` — a mappingproxy is not picklable, so before the snapshot fix every
    subprocess dispatch raised ``SandboxError`` at marshal time and dead-lettered the message. This
    drives ``route_only``/``transform_one`` with the store's real live views + ``mode=subprocess`` and
    asserts the message routes and delivers (never a marshal-failure ``SandboxError``)."""
    registry, config_dir = graph
    ic = registry.inbound["IB_T"]
    store = await MessageStore.open(tmp_path / "sb.db")
    await store.write_reference_snapshot(name="codes", version="v1", rows={"A": "1"})
    try:
        # Built EXACTLY as RegistryRunner does — the views are live MappingProxyType windows.
        router_rc = RunContext(
            code_sets=registry.code_sets,
            reference_view=store.reference_view(),
            active_environment=None,
        )
        transform_rc = RunContext(
            code_sets=registry.code_sets,
            reference_view=store.reference_view(),
            state_view=store.state_view(),
            active_environment=None,
        )
        assert isinstance(
            router_rc.reference_view, MappingProxyType
        )  # the unpicklable engine shape
        assert isinstance(transform_rc.state_view, MappingProxyType)
        session = SandboxSession(
            SandboxPolicy(mode=SandboxMode.SUBPROCESS, wall_seconds=15.0),
            inbound="IB_T",
            config_dir=config_dir,
            env=None,
            graph=None,
        )
        try:
            names = route_only(registry, ic, RAW, sandbox=session, run_context=router_rc)
            deliver = _deliveries(registry, "h_ref", sandbox=session, run_context=transform_rc)
        finally:
            session.close()
    finally:
        await store.close()
    assert names == ["h_ok"]  # the router routed — it did NOT dead-letter on a marshal failure
    assert deliver == [("OB_T", "1")]  # the snapshotted reference view reached and served the child


def _rc_round_trip(rc: RunContext) -> RunContext:
    """Marshal a RunContext through the real codec (the shape the parent puts on the wire)."""
    blobs = _Blobs()
    node = enc_run_context(rc, blobs)
    return dec_run_context(node, _Reader(blobs.items))


def test_run_context_codec_snapshots_mappingproxy_views() -> None:
    """Unit-level guard on the run-context marshalling: the store's live ``MappingProxyType`` views
    (both levels of the reference view) are snapshotted to plain dicts by construction, the
    ``state_view``'s ``(namespace, key)`` TUPLE keys survive as tuples, and the scalar fields ride
    through untouched. Replaces the old pickle round-trip — nothing is pickled any more."""
    rc = RunContext(
        reference_view=MappingProxyType({"codes": MappingProxyType({"A": "1"})}),
        state_view=MappingProxyType({("ns", "k"): "v"}),
        active_environment="prod",
        snapshot_on_send=True,
    )
    round_tripped = _rc_round_trip(rc)
    assert type(round_tripped.reference_view) is dict
    assert type(round_tripped.reference_view["codes"]) is dict
    assert type(round_tripped.state_view) is dict
    assert round_tripped.reference_view == {"codes": {"A": "1"}}
    assert round_tripped.state_view == {("ns", "k"): "v"}
    assert all(isinstance(k, tuple) for k in round_tripped.state_view)
    assert round_tripped.active_environment == "prod"
    assert round_tripped.snapshot_on_send is True
    # code_sets are deliberately NOT on the wire — the child substitutes its own bootstrap load.
    assert round_tripped.code_sets is None


# --- the IPC boundary itself (MFW2 codec) -------------------------------------


def _session(
    config_dir: str,
    inbound: str = "IB_T",
    policy: SandboxPolicy | None = None,
    **kw: object,
) -> SandboxSession:
    # The default lives in this TEST helper only, never in the production constructor, where a default
    # would silently reinstate the unattributable relay ADR 0176 exists to close.
    kw.setdefault("graph", None)
    return SandboxSession(
        policy or SandboxPolicy(mode=SandboxMode.SUBPROCESS, wall_seconds=15.0),
        inbound=inbound,
        config_dir=config_dir,
        env=None,
        **kw,  # type: ignore[arg-type]
    )


def test_a_handler_returning_a_reduce_gadget_does_not_execute_in_the_engine(
    graph: tuple[Registry, str],
) -> None:
    """The confirmed defect, end to end through a real spawned worker.

    ``h_gadget`` returns an object whose ``__reduce__`` creates a directory. Under the old pickle pipe
    the ENGINE PARENT ran it while unpickling the response frame — a full address-space-boundary
    bypass by admin-authored Handler code, which is the exact thing the sandbox exists to prevent.
    Under MFW2 the gadget is not an admissible Handler item, so the CHILD's encoder refuses it without
    reading an attribute off it (BACKLOG #1687) and reports a plain error frame; nothing about the
    object is ever executed, described, or rebuilt on either side of the pipe.

    The sentinel is the load-bearing assertion and is unchanged. What moved is the verdict beside it:
    the gadget used to be described as an ignorable slot and the message finalized ``FILTERED``, which
    was equally non-executing and silently indistinguishable from a deliberate decline."""
    registry, config_dir = graph
    sentinel = _sentinel_path(config_dir)
    assert not sentinel.exists()
    session = _session(config_dir)
    try:
        with pytest.raises(SandboxError, match="unsupported _Gadget"):
            transform_one(registry, "h_gadget", RAW, sandbox=session, run_context=RunContext())
        # Parity with mode=off, which rejects the same return value by the same shared rule. The
        # exception TYPE differs by design (the child's rejection reaches the parent as a
        # SandboxError); both land on the transform stage's internal-error policy.
        with pytest.raises(ValueError, match="unsupported _Gadget"):
            transform_one(registry, "h_gadget", RAW)
        # And the worker survived — a rejected result is reported, not a lost child.
        assert _deliveries(registry, "h_ok", sandbox=session, run_context=RunContext())
    finally:
        session.close()
    assert not sentinel.exists(), "a Handler's __reduce__ executed in the engine parent"


def test_a_generator_handler_delivers_under_mode_subprocess(graph: tuple[Registry, str]) -> None:
    """BACKLOG #341 across the process boundary. Before the shared materialization rule the child
    described a generator/tuple/set return as ``{"o": "other"}`` and the parent rebuilt an inert
    ``Ignored()``, so a fan-out that delivers N in-process delivered 0 under ``mode=subprocess``.
    Fixing only the parent's ``_partition`` would leave exactly that mode-dependent disposition."""
    registry, config_dir = graph
    session = _session(config_dir)
    try:
        sandboxed = _deliveries(registry, "h_gen_fanout", sandbox=session, run_context=RunContext())
    finally:
        session.close()
    assert sandboxed == [("OB_T", "GEN_A"), ("OB_T", "GEN_B")]
    assert sandboxed == _deliveries(registry, "h_gen_fanout")  # identical to mode=off


def test_a_set_handler_delivers_the_same_multiset_under_mode_subprocess(
    graph: tuple[Registry, str],
) -> None:
    """A ``set`` return crosses the boundary with every ``Send`` intact — and with its ORDER unpinned,
    deliberately (ADR 0087 AC-11).

    The child is a separate ``Popen`` with **no** inherited ``PYTHONHASHSEED``, and ``Send`` is a frozen
    dataclass hashed on its fields, so the child iterates a 6-element set in a different order than the
    parent would. Asserting an order here would pin a per-process accident and flake; asserting the
    multiset is the contract the engine actually offers. That the two modes do NOT necessarily agree on
    order is why `docs/CONNECTIONS.md` steers authors to a list/tuple when order matters.

    The counts are pinned at 6 so the comparison cannot pass by both sides being empty — which is the
    exact way this test would have "passed" before the fix, when a set delivered nothing in either mode.
    """
    registry, config_dir = graph
    session = _session(config_dir)
    try:
        sandboxed = _deliveries(registry, "h_set_fanout", sandbox=session, run_context=RunContext())
    finally:
        session.close()
    off = _deliveries(registry, "h_set_fanout")
    assert len(sandboxed) == len(off) == 6
    assert sorted(sandboxed) == sorted(off)
    assert sorted(p for _, p in sandboxed) == [f"SET_{c}" for c in "ABCDEF"]


def test_generator_router_routes_under_mode_subprocess(graph: tuple[Registry, str]) -> None:
    """A generator Router is documented-supported and unpicklable, so ``mode=subprocess`` used to
    dead-letter every message it routed. The child now materialises the router result with
    ``_handler_names``' own logic, so it routes identically to ``mode=off``. This is a behaviour change
    in the DELIVERING direction, hence an explicit test rather than a side effect."""
    registry, config_dir = graph
    ic = registry.inbound["IB_GEN"]
    assert route_only(registry, ic, RAW) == ["h_ok"]
    session = _session(config_dir)
    try:
        assert route_only(registry, ic, RAW, sandbox=session, run_context=RunContext()) == ["h_ok"]
    finally:
        session.close()


def test_a_mutating_router_is_the_one_documented_mode_divergence(
    graph: tuple[Registry, str],
) -> None:
    """AC-15 — pins the single place ``[sandbox].mode`` is NOT transparent, so it cannot drift silently.

    Every dispatch marshals the payload, so the child rebuilds its own object; in-process the Router
    and every ``accepts=`` predicate share ONE object. A Router that *mutates* its payload — which
    CLAUDE.md §2 forbids — is therefore visible to the predicate under ``mode=off`` and invisible under
    ``mode=subprocess``, and the two modes route differently. This predates the codec (the original
    pickle pipe copied the payload per dispatch the same way); closing it would mean returning the
    payload from every router/predicate dispatch, roughly doubling the routing stage's wire cost to
    reproduce a documented authoring hazard. Asserted as an inequality **on purpose**: if a future
    change makes the modes agree here, this test fails and the ADR residual gets deleted deliberately
    rather than going stale."""
    registry, config_dir = graph
    ic = registry.inbound["IB_MUT"]
    assert route_only(registry, ic, RAW) == ["h_sees_mutation"]
    session = _session(config_dir)
    try:
        assert route_only(registry, ic, RAW, sandbox=session, run_context=RunContext()) == []
    finally:
        session.close()


def test_a_desynced_or_forged_response_is_rejected(graph: tuple[Registry, str]) -> None:
    """``h_forge`` writes an extra well-formed response frame onto the inherited fd 1 before answering.

    Without correlation the parent would take that pre-staged frame as the answer to the NEXT dispatch
    — for ``phase="accepts"`` that is a routing-verdict flip on a message the attacker never saw, the
    one failure with no ERROR and no disposition anomaly. A per-dispatch ``secrets`` id makes the
    forgery unguessable and the mismatch fatal to that worker. (The phase and name halves of the same
    check are pinned at frame level by
    ``test_sandbox_codec.py::test_hostile_frames_fail_closed[phase_mismatch|name_mismatch]``.)"""
    registry, config_dir = graph
    session = _session(config_dir)
    try:
        with pytest.raises(SandboxError, match="invalid frame"):
            _deliveries(registry, "h_forge", sandbox=session, run_context=RunContext())
        # The desynchronized worker was killed; the next message gets a clean child and the right answer.
        assert _deliveries(registry, "h_ok", sandbox=session, run_context=RunContext()) == (
            _deliveries(registry, "h_ok")
        )
    finally:
        session.close()


def test_a_frame_staged_between_dispatches_can_never_answer_the_next_one(
    graph: tuple[Registry, str],
) -> None:
    """The confirmed contract break: correlation ALONE does not stop a pre-staged answer.

    ``h_late_forge`` answers normally, then writes a second, perfectly well-formed ``ok`` frame a
    moment LATER — so it is queued when the next, unrelated dispatch begins. A derivable request id
    (a per-spawn nonce plus a counter) made that frame the next call's answer: a benign Handler's
    delivery silently replaced by attacker-chosen content on a message it never saw, with no ERROR and
    no disposition anomaly. Two things close it, and this test proves both: the id is now a fresh
    ``secrets`` token the worker only learns from the request itself, and a frame queued before a
    dispatch is fatal to the worker rather than consumed.

    Since the owner's ruling of 2026-11-09 (vault BACKLOG #3135 step 4) the victim message is
    retried once on a fresh worker rather than dead-lettered, so this pins that the retry is served
    by a NEW worker with a NEW queue, and that the staged frame answers nothing."""
    registry, config_dir = graph
    session = _session(config_dir)
    try:
        # The forging dispatch itself succeeds — its own answer was honest.
        assert _deliveries(registry, "h_late_forge", sandbox=session, run_context=RunContext()) == [
            ("OB_T", "REAL")
        ]
        forger = session._proc
        assert forger is not None
        assert _await(lambda: not session._responses.empty(), 10.0), "the frame was never staged"
        stale_queue = session._responses
        generation = session._generation
        # The next dispatch refuses the pipe that already has a frame on it, kills that worker, and
        # runs the message on a fresh one: the honest answer, never the staged FORGED one.
        delivered = _deliveries(registry, "h_ok", sandbox=session, run_context=RunContext())
        assert delivered == _deliveries(registry, "h_ok")
        assert ("OB_T", "FORGED") not in delivered
        assert forger.poll() is not None  # the forging worker was killed
        assert session._proc is not forger
        assert session._generation == generation + 1  # exactly one fresh worker: one retry
        # _spawn discarded the old queue: the retry read from a new one, and the stale frame was
        # taken out of the old one by the check rather than read as an answer.
        assert session._responses is not stale_queue
        assert session.last_kill_cause is KillCause.UNSOLICITED_BEFORE
    finally:
        session.close()


def test_a_dead_peer_is_not_treated_as_a_forged_frame(graph: tuple[Registry, str]) -> None:
    """The unsolicited-frame guard must fail closed on a FRAME and stay open on a corpse.

    A frame is the exploit: only a writer on fd 1 can produce one, so it is fatal. ``_EOF`` is a
    parent-private singleton with **no wire form**, so a worker cannot manufacture one — it proves
    only that the peer is gone. Conflating the two fails closed against a signal carrying no trust
    information: a child that crashes in the instant *after* writing a correct, correlation-proven
    answer would lose a message it had already answered."""
    registry, config_dir = graph
    session = _session(config_dir)
    try:
        expected = _deliveries(registry, "h_ok", sandbox=session, run_context=RunContext())
        proc = session._proc
        assert proc is not None

        # A dead peer: the worker is dropped (it is gone), but the answer in hand still stands.
        # Dead for real first: an EOF queued from a RUNNING worker is a recorded kill instead (see
        # test_a_queued_eof_from_a_running_worker_is_a_recorded_kill).
        proc.kill()
        _wait_exited(proc)
        session._responses.put(_EOF)
        session._reject_unsolicited(proc, "after", "transform")  # must NOT raise
        assert session._proc is None

        # A frame in the very same slot is still fatal, and still named as unsolicited.
        # Rebind the queue first, for the same reason `_spawn` does: the kill above makes the dead
        # worker's reader thread hit EOF on a closed stdout and push a `_EOF` of its OWN. On a
        # fast-teardown platform that lands BEFORE the frame planted here, so `_reject_unsolicited`
        # — which drains exactly one item — would consume the benign corpse signal and correctly not
        # raise, failing this assertion for a reason that has nothing to do with the frame. Windows
        # tears down slowly enough to hide it; Linux does not. Dropping the dead generation's sink
        # makes the planted frame provably the first item.
        session._responses = queue.Queue()
        session._responses.put(b"\x00\x00\x00\x02{}")
        with pytest.raises(SandboxError, match="unsolicited"):
            session._reject_unsolicited(session._proc, "after", "transform")

        # Either way the next message is served by a clean child, identically to mode=off.
        assert _deliveries(registry, "h_ok", sandbox=session, run_context=RunContext()) == expected
    finally:
        session.close()


def test_request_ids_are_unpredictable_and_never_reused(
    graph: tuple[Registry, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The id has to be unguessable to code that has already seen an earlier one — a per-spawn nonce
    plus a counter let the Handler running dispatch N compute N+1's and pre-stage its answer."""
    registry, config_dir = graph
    seen: list[str] = []
    real_encode = codec.encode_request

    def _spy(*, request_id: str, **kw: Any) -> bytes:
        seen.append(request_id)
        return real_encode(request_id=request_id, **kw)

    monkeypatch.setattr(codec, "encode_request", _spy)
    session = _session(config_dir)
    try:
        for _ in range(3):
            _deliveries(registry, "h_ok", sandbox=session, run_context=RunContext())
    finally:
        session.close()
    assert len(set(seen)) == 3
    assert all(len(rid) == 32 for rid in seen)  # secrets.token_hex(16), not a counter
    # No id is derivable from another: no shared prefix, no ordering relationship.
    assert len({rid[:8] for rid in seen}) == 3


def _stray_during_encode(
    monkeypatch: pytest.MonkeyPatch, session: SandboxSession, times: int = 1
) -> list[str]:
    """Patch ``encode_request`` to queue a stray frame on ``session`` after the call's first check
    and before its request is written, ``times`` times. Returns the request ids encoded."""
    real_encode = codec.encode_request
    ids: list[str] = []

    def _encode(*, request_id: str, **kw: Any) -> bytes:
        ids.append(request_id)
        out = real_encode(request_id=request_id, **kw)
        if len(ids) <= times:
            session._responses.put(b"\x00\x00\x00\x02{}")
        return out

    monkeypatch.setattr(codec, "encode_request", _encode)
    return ids


def test_a_stray_frame_queued_after_the_check_is_found_before_the_request_is_written(
    graph: tuple[Registry, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Vault BACKLOG #3135 steps 7 and 13: the AC-10 window is narrowed by a second check.

    A frame queued after :meth:`SandboxSession._live_worker`'s check and before the request is
    written used to be read in that call's answer slot, which killed the worker as an invalid frame
    and failed a message that never reached it. The check now runs again once the request is
    encoded, right before the write, so that frame is found there: the worker is killed as
    unsolicited and the message is retried once on a fresh worker, as for a frame found at the
    first check."""
    registry, config_dir = graph
    expected = _deliveries(registry, "h_ok")
    session = _session(config_dir)
    try:
        _deliveries(registry, "h_ok", sandbox=session, run_context=RunContext())
        first = session._proc
        generation = session._generation
        ids = _stray_during_encode(monkeypatch, session)
        assert _deliveries(registry, "h_ok", sandbox=session, run_context=RunContext()) == expected
        assert len(ids) == 1  # encoded once: the retry writes the same request to the new worker
        assert session.last_kill_cause is KillCause.UNSOLICITED_BEFORE
        assert session.kill_counts[KillCause.UNSOLICITED_BEFORE] == 1
        assert KillCause.INVALID_FRAME not in session.kill_counts
        assert first is not None and first.poll() is not None
        assert session._generation == generation + 1
    finally:
        session.close()


def test_the_second_check_shares_the_one_retry_a_dispatch_gets(
    graph: tuple[Registry, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A stray frame at the first check uses the dispatch's one retry, so a second one found by the
    check before the write fails the call rather than retry again (vault BACKLOG #3135 step 7)."""
    registry, config_dir = graph
    session = _session(config_dir)
    try:
        _deliveries(registry, "h_ok", sandbox=session, run_context=RunContext())
        session._responses.put(b"\x00\x00\x00\x02{}")
        _stray_during_encode(monkeypatch, session)
        with pytest.raises(SandboxError, match="unsolicited"):
            _deliveries(registry, "h_ok", sandbox=session, run_context=RunContext())
        assert session.kill_counts[KillCause.UNSOLICITED_BEFORE] == 2
    finally:
        session.close()


# A Handler that spawns a grandchild the ordinary way, inheriting its standard streams, and reports
# whether the grandchild's fd 0 is a pipe. Before vault BACKLOG #3135 step 8 fd 0 was the worker's
# request pipe, through which the grandchild could read a later request's id and forge its answer.
_FD0_GRAPH = """
from messagefoundry import inbound, outbound, router, handler, MLLP, Send

inbound("IB_F", MLLP(port=19353), router="r")
outbound("OB_F", MLLP(host="127.0.0.1", port=19354))


@router("r")
def r(msg):
    return "h_fd0"


@handler("h_fd0")
def h_fd0(msg):
    import subprocess
    import sys

    probe = (
        "import os, stat, sys\\n"
        "mode = os.fstat(0).st_mode\\n"
        "sys.exit(3 if stat.S_ISFIFO(mode) or stat.S_ISSOCK(mode) else 0)\\n"
    )
    argv = [sys.executable, "-c", probe]
    inherited = subprocess.run(argv, timeout=30).returncode
    every_fd = subprocess.run(argv, timeout=30, close_fds=False).returncode
    # The negative control: the probe must see a pipe it is handed.
    piped = subprocess.run(argv, timeout=30, stdin=subprocess.PIPE).returncode
    return Send("OB_F", f"{inherited},{every_fd},{piped}")
"""


# A sandbox worker boot plus six interpreter starts, each a fresh process: unloaded this took
# about 14 s on Windows (2026-11-24), and under a loaded runner it has reached the 60 s per-test cap
# the Ubuntu leg passes with --timeout, which this marker overrides. Each probe keeps its own 30 s
# subprocess timeout, so 240 s still bounds a hang. Starting with -I -S measured no faster.
@pytest.mark.timeout(240)
def test_a_process_a_handler_spawns_does_not_get_the_request_pipe_on_fd_0(tmp_path: Path) -> None:
    """Vault BACKLOG #3135 steps 8 and 13: a process a Handler spawns finds no pipe on its fd 0.

    The worker moves the pipe to a private, non-inheritable descriptor before it reads the boot
    frame, and points fd 0 at the null device, so a process a Handler spawns, with its descriptors
    inherited or not, finds no pipe on fd 0. Exit status 3 means the grandchild's fd 0 was a pipe;
    the third probe is handed one, to show the probe can see it.

    This proves only what fd 0 is, not that the grandchild cannot reach the request pipe another
    way. On Windows, a worker started through a virtual environment's ``python.exe`` launcher
    holds a second inheritable handle to the pipe, which the ``close_fds=False`` probe inherits
    while its fd 0 is not the pipe (ADR 0087, the step 8 notes)."""
    (tmp_path / "graph.py").write_text(_FD0_GRAPH, encoding="utf-8")
    registry = load_config(tmp_path)
    # Each dispatch starts three interpreters, so the default 15 s wall cap would fail it on the
    # loaded runner the marker above is for.
    session = _session(
        str(tmp_path),
        inbound="IB_F",
        policy=SandboxPolicy(mode=SandboxMode.SUBPROCESS, wall_seconds=120.0),
    )
    try:
        assert _deliveries(registry, "h_fd0", sandbox=session, run_context=RunContext()) == [
            ("OB_F", "0,0,3")
        ]
        # The worker still reads its requests: a second message is answered by the same worker.
        proc = session._proc
        assert _deliveries(registry, "h_fd0", sandbox=session, run_context=RunContext()) == [
            ("OB_F", "0,0,3")
        ]
        assert session._proc is proc
    finally:
        session.close()


def test_the_request_pipe_leaves_fd_0_before_any_admin_code_runs() -> None:
    """Vault BACKLOG #3135 step 8: the detach must come before the boot frame is read, since the
    boot frame's reply path runs ``load_snapshot()``, the earliest admin code, which can start a
    process of its own. The Handler-time test above cannot see a detach moved below that point, so
    this reads the order of the calls in ``main`` from its syntax tree, never from its text."""
    import ast
    import inspect
    import textwrap

    from messagefoundry.pipeline import _sandbox_worker

    tree = ast.parse(textwrap.dedent(inspect.getsource(_sandbox_worker.main)))
    first: dict[str, int] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            called = func.id if isinstance(func, ast.Name) else getattr(func, "attr", None)
            if called is not None:
                first[called] = min(first.get(called, node.lineno), node.lineno)
    assert first["_detach_request_pipe"] < first["_read_frame_bytes"]
    assert first["_detach_request_pipe"] < first["load_snapshot"]


_DETACH_PROBE = """
import os, stat, sys
from messagefoundry.pipeline._sandbox_worker import _detach_request_pipe

reader = _detach_request_pipe()
fd0_is_pipe = stat.S_ISFIFO(os.fstat(0).st_mode)
sys.stderr.write(
    f"{os.get_inheritable(reader.fileno())},{fd0_is_pipe},{reader.readline().decode().strip()}"
)
"""


def test_the_private_request_pipe_is_not_inheritable() -> None:
    """Vault BACKLOG #3135 step 8: the private copy of the request pipe is non-inheritable, fd 0 is
    no longer a pipe, and the copy still reads what the parent writes. A grandchild that keeps
    every inheritable descriptor (``close_fds=False``) therefore does not get the copy either."""
    proc = subprocess.run(
        [sys.executable, "-c", _DETACH_PROBE],
        input=b"hello\n",
        capture_output=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stderr.decode().splitlines()[-1] == "False,False,hello"


# The detach failing after its os.dup: the null device cannot be opened. The refusal must carry a
# reader on the private copy, so the caller can drain the boot frame and close it, and fd 0 must
# still be the pipe, since nothing was moved.
_DETACH_FAIL_PROBE = """
import os, stat, sys
from messagefoundry.pipeline import _sandbox_worker

def _no_devnull(*a, **k):
    raise OSError("no null device")

os.open = _no_devnull
try:
    _sandbox_worker._detach_request_pipe()
except _sandbox_worker._RequestPipeRefused as exc:
    with exc.reader as reader:
        line = reader.readline().decode().strip()
    fd0_is_pipe = stat.S_ISFIFO(os.fstat(0).st_mode)
    sys.stderr.write(f"{line},{fd0_is_pipe},{reader.closed}")
"""


def test_a_detach_that_fails_after_its_dup_hands_back_the_private_copy() -> None:
    """Vault BACKLOG #3135 step 8: a detach that fails once the pipe is duplicated does not leak
    the copy. The refusal hands it back as a reader, which the caller drains and closes."""
    proc = subprocess.run(
        [sys.executable, "-c", _DETACH_FAIL_PROBE],
        input=b"hello\n",
        capture_output=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stderr.decode().splitlines()[-1] == "hello,True,True"


def test_a_detach_refusal_drains_the_boot_frame_and_reports_its_reason(
    monkeypatch: pytest.MonkeyPatch,
    sandbox_run_one: Any,  # noqa: F811 - imports the worker without keeping its root handler
) -> None:
    """Vault BACKLOG #3135 step 8: a worker that refuses to detach its request pipe reads the boot
    frame before it replies, so the parent's boot write completes and the parent reads the
    refusal's reason as a failed boot, rather than recording a failed boot write."""
    from messagefoundry.config.snapshot import ConfigSnapshot
    from messagefoundry.pipeline import _sandbox_worker

    class _Tracked(io.BytesIO):
        # Where the reader stood when it was closed: a drain reads to the end of the boot frame.
        closed_at = -1

        def close(self) -> None:
            if not self.closed:
                self.closed_at = self.tell()
            super().close()

    stdin, stdout = _Tracked(), io.BytesIO()
    boot = codec.encode_boot(
        snapshot=ConfigSnapshot(directory=Path("."), files={}),
        forbidden=(),
        mem_mb=None,
        code_sets=None,
    )
    sandbox_mod._write_frame(stdin, boot)
    size = stdin.tell()
    stdin.seek(0)

    def _refuse() -> io.BufferedReader:
        raise _sandbox_worker._RequestPipeRefused("the request pipe stays", reader=stdin)

    monkeypatch.setattr(_sandbox_worker, "_detach_request_pipe", _refuse)
    monkeypatch.setattr(sys, "stdout", SimpleNamespace(buffer=stdout))
    assert _sandbox_worker.main() == 1
    assert stdin.closed
    assert stdin.closed_at == size > 0  # read to the end of the boot frame before it was closed
    stdout.seek(0)
    reply = sandbox_mod._read_frame_bytes(stdout)
    assert reply is not None
    worker_graph, why = codec.decode_boot_reply(reply)
    assert worker_graph is None
    assert "the request pipe stays" in why


def test_a_worker_booted_in_the_dispatch_that_dies_during_encode_is_recorded(
    graph: tuple[Registry, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Vault BACKLOG #3135 step 7: a worker spawned by a dispatch's first check and dead by its
    second is recorded as ``EXITED_AFTER_BOOT``, not reaped silently by the respawn."""
    registry, config_dir = graph
    expected = _deliveries(registry, "h_ok")
    session = _session(config_dir)
    try:
        real_encode = codec.encode_request

        def _encode(**kw: Any) -> bytes:
            doomed = session._proc
            assert doomed is not None
            doomed.kill()
            _wait_exited(doomed)
            return real_encode(**kw)

        monkeypatch.setattr(codec, "encode_request", _encode)
        assert _deliveries(registry, "h_ok", sandbox=session, run_context=RunContext()) == expected
        assert session.kill_counts[KillCause.EXITED_AFTER_BOOT] == 1
        assert session._generation == 2
    finally:
        session.close()


def test_a_worker_that_dies_while_its_request_is_encoded_is_replaced_before_the_write(
    graph: tuple[Registry, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Vault BACKLOG #3135 step 7: the second check also finds a worker that exited while the
    request was encoded, and the request goes to a fresh worker rather than a dead pipe."""
    registry, config_dir = graph
    expected = _deliveries(registry, "h_ok")
    session = _session(config_dir)
    try:
        _deliveries(registry, "h_ok", sandbox=session, run_context=RunContext())
        doomed = session._proc
        assert doomed is not None
        generation = session._generation
        real_encode = codec.encode_request

        def _encode(**kw: Any) -> bytes:
            doomed.kill()
            _wait_exited(doomed)
            return real_encode(**kw)

        monkeypatch.setattr(codec, "encode_request", _encode)
        assert _deliveries(registry, "h_ok", sandbox=session, run_context=RunContext()) == expected
        assert session._proc is not doomed
        assert session._generation == generation + 1
        assert KillCause.REQUEST_WRITE not in session.kill_counts
        # It died during this dispatch, so the death is recorded, as a write to it would have been.
        assert session.kill_counts[KillCause.CRASH] == 1
    finally:
        session.close()


def test_a_kept_worker_already_dying_at_the_first_check_is_not_recorded_as_a_crash(
    graph: tuple[Registry, str], monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Vault BACKLOG #3135 step 7: a kept worker that died between dispatches, and was still in its
    exit tail at the dispatch's first check (not yet a zombie, its EOF not yet queued), is found
    dead by the second check. Its response pipe closed before the first check ended, so it did not
    die during this dispatch: it is replaced as the first check replaces such a worker, with no
    kill recorded and no WARNING, not as a ``CRASH``. The test above is the control: a worker that
    dies while the request is encoded is still recorded."""
    registry, config_dir = graph
    expected = _deliveries(registry, "h_ok")
    session = _session(config_dir)
    try:
        _deliveries(registry, "h_ok", sandbox=session, run_context=RunContext())
        doomed = session._proc
        assert doomed is not None
        generation = session._generation
        doomed.kill()
        _wait_exited(doomed)
        # Hold the EOF the reader queued, and hide the exit from the first check, so the first
        # check meets the exit tail: a running process with nothing queued.
        eof = session._responses.get(timeout=10.0)
        assert eof is sandbox_mod._EOF
        real_exited = sandbox_mod._has_exited
        monkeypatch.setattr(sandbox_mod, "_has_exited", lambda proc: False)
        real_encode = codec.encode_request

        def _encode(**kw: Any) -> bytes:
            # The tail ends while the request is encoded: the exit and the EOF become visible.
            monkeypatch.setattr(sandbox_mod, "_has_exited", real_exited)
            session._responses.put(eof)
            return real_encode(**kw)

        monkeypatch.setattr(codec, "encode_request", _encode)
        with caplog.at_level(logging.WARNING, logger=sandbox_mod.log.name):
            assert (
                _deliveries(registry, "h_ok", sandbox=session, run_context=RunContext()) == expected
            )
        assert session._proc is not doomed
        assert session._generation == generation + 1
        assert not session.kill_counts, session.kill_counts
        assert session.last_kill_cause is None
        assert not [r for r in caplog.records if "cause=" in r.getMessage()]
    finally:
        session.close()


def test_response_view_reaches_a_sandboxed_handler(graph: tuple[Registry, str]) -> None:
    """New capability, not a regression guard: ``response_view`` carries ``CapturedResponse`` objects,
    which used to live in ``messagefoundry.store`` — a FORBIDDEN import inside the child, raised from
    inside its frame read (outside any ``try``). So ``[sandbox].mode=subprocess`` plus a LOOPBACK
    inbound with a correlated reply was 100% non-functional. The record now lives in the store-free
    config layer, so the child rebuilds the identical class."""
    registry, config_dir = graph
    reply = CapturedResponse(
        message_id="m1",
        destination_name="OB_T",
        response_seq=1,
        outcome="ok",
        detail=None,
        captured_at=1.0,
        body="MSA|AA|MSG00001",
        headers={"x-trace": "abc"},
    )
    rc = RunContext(response_view={"OB_T": reply})
    session = _session(config_dir)
    try:
        deliver = _deliveries(registry, "h_reply", sandbox=session, run_context=rc)
    finally:
        session.close()
    assert deliver == [("OB_T", "MSA|AA|MSG00001")]
    # Identical to mode=off. In-process the CALLER activates the run-scoped providers (the sandbox
    # child re-establishes them on the far side of the pipe), so bracket the comparison run the same way.
    with run_contexts(rc, phase="transform"):
        assert deliver == _deliveries(registry, "h_reply", run_context=rc)


def test_setstate_tuple_and_nonfinite_values_survive_mode_subprocess(
    graph: tuple[Registry, str],
) -> None:
    """Two parity gaps a plain-JSON codec would have shipped as silent narrowings: a tuple value
    flattened to a list, and ``float('nan')`` (which ``SetState`` accepts today, because its validator
    calls ``json.dumps`` with the default ``allow_nan=True``) turned into a fresh dead-letter."""
    registry, config_dir = graph
    session = _session(config_dir)
    try:
        _, ops, _, _ = transform_one(
            registry, "h_state", RAW, sandbox=session, run_context=RunContext()
        )
    finally:
        session.close()
    by_key = {op.key: op.value for op in ops}
    assert by_key["tup"] == (1, 2) and isinstance(by_key["tup"], tuple)
    assert math.isnan(by_key["nan"])
    _, off_ops, _, _ = transform_one(registry, "h_state", RAW)
    assert [(o.namespace, o.key) for o in ops] == [(o.namespace, o.key) for o in off_ops]


# --- the code-set hoist keeps the engine authoritative ------------------------


def test_code_sets_reach_the_child_without_travelling_per_dispatch() -> None:
    """The tables ride the one-per-spawn boot frame; the per-dispatch request frame must carry none of
    their bytes (that redundancy was ~430 KB and ~4.6 ms per message)."""
    name = "SECRET_CODE_SET_NAME"
    rc = RunContext(code_sets={name: CodeSet(name, {"A": "SECRET_CODE_SET_VALUE"})})
    frame = encode_request(
        request_id="n:1",
        phase="router",
        name="r",
        payload=None,
        origin=(RAW, "hl7v2"),
        run_context=rc,
    )
    assert b"SECRET_CODE_SET_VALUE" not in frame
    assert name.encode() not in frame


def _codeset_graph(tmp_path: Path, mapped: str) -> Registry:
    (tmp_path / "codesets").mkdir(exist_ok=True)
    (tmp_path / "codesets" / "cs.csv").write_text(f"key,value\nA,{mapped}\nR,h\n", encoding="utf-8")
    (tmp_path / "graph.py").write_text(
        "from messagefoundry import inbound, outbound, router, handler, MLLP, Send, code_set\n"
        'inbound("IB_C", MLLP(port=19331), router="r")\n'
        'inbound("IB_C_GEN", MLLP(port=19333), router="r_gen_cs")\n'
        'inbound("IB_C_MISS", MLLP(port=19334), router="r_gen_missing")\n'
        'outbound("OB_C", MLLP(host="127.0.0.1", port=19332))\n'
        '@router("r")\n'
        "def r(msg):\n"
        '    return "h"\n'
        '@router("r_gen_cs")\n'
        "def r_gen_cs(msg):\n"
        "    # A GENERATOR Router whose body reads a run-scoped provider (BACKLOG #5780).\n"
        '    yield code_set("cs")["R"]\n'
        '@router("r_gen_missing")\n'
        "def r_gen_missing(msg):\n"
        "    # A GENERATOR Router whose body raises a code_set error (BACKLOG #5780).\n"
        '    yield code_set("no_such_set")["R"]\n'
        '@handler("h")\n'
        "def h(msg):\n"
        '    return Send("OB_C", code_set("cs")["A"])\n'
        '@handler("h_gen_cs")\n'
        "def h_gen_cs(msg):\n"
        "    # A GENERATOR whose BODY reads a run-scoped provider. The read happens when something\n"
        "    # iterates the generator, so this probes WHERE that materialization runs in the child.\n"
        '    yield Send("OB_C", code_set("cs")["A"])\n',
        encoding="utf-8",
    )
    return load_config(tmp_path)


def test_code_sets_are_loaded_by_the_child_and_resolve(tmp_path: Path) -> None:
    """The positive half of the hoist: a call-time ``code_set(...)`` inside a sandboxed Handler
    resolves against the ENGINE's tables, with none of them on the per-dispatch wire."""
    registry = _codeset_graph(tmp_path, "MAPPED")
    session = _session(str(tmp_path), code_sets=registry.code_sets)
    try:
        ds, _, _, _ = transform_one(
            registry,
            "h",
            RAW,
            sandbox=session,
            run_context=RunContext(code_sets=registry.code_sets),
        )
    finally:
        session.close()
    assert [(d.to, d.payload) for d in ds] == [("OB_C", "MAPPED")]


def test_a_generator_handlers_body_runs_inside_the_childs_run_context(tmp_path: Path) -> None:
    """A generator Handler's body executes LAZILY — at the instant something materialises it. In the
    child that instant must fall INSIDE ``with run_contexts(...)``.

    The codec's ``enc_result`` is called from ``_respond``, *outside* that block, so materialising
    there would run the Handler body with no active run context: a ``code_set(...)`` inside a
    generator Handler would raise ``CodeSetError`` under ``mode=subprocess`` while working fine under
    ``mode=off``. That is a mode-dependent disposition — the exact class of failure ADR 0087's parity
    rule forbids, and the reason the worker materialises the result itself."""
    registry = _codeset_graph(tmp_path, "MAPPED")
    session = _session(str(tmp_path), code_sets=registry.code_sets)
    rc = RunContext(code_sets=registry.code_sets)
    try:
        ds, _, _, _ = transform_one(registry, "h_gen_cs", RAW, sandbox=session, run_context=rc)
    finally:
        session.close()
    assert [(d.to, d.payload) for d in ds] == [("OB_C", "MAPPED")]
    # And byte-identical to mode=off, which activates the same providers around the same call.
    with run_contexts(rc, phase="transform"):
        off, _, _, _ = transform_one(registry, "h_gen_cs", RAW, run_context=rc)
    assert [(d.to, d.payload) for d in ds] == [(d.to, d.payload) for d in off]


def test_a_generator_routers_body_runs_inside_the_childs_run_context(tmp_path: Path) -> None:
    """BACKLOG #5780: a generator Router's body runs when something iterates it. The child must do
    that inside ``with run_contexts(...)`` and inside its exception arms, as ``mode=off`` does.

    Iterated anywhere else, a ``code_set(...)`` read in the body raises "called with no active code
    sets" under ``mode=subprocess`` while it resolves under ``mode=off``, and a body error comes back
    as an "unmarshallable result" instead of the Router's own error. So each half compares with
    ``mode=off`` exactly. The worker survives either way, because ``_respond`` has caught every raise
    since BACKLOG #5890; survival is checked here, but it is not what pins this fix."""
    registry = _codeset_graph(tmp_path, "MAPPED")
    gen_ic = registry.inbound["IB_C_GEN"]
    miss_ic = registry.inbound["IB_C_MISS"]
    rc = RunContext(code_sets=registry.code_sets)
    with run_contexts(rc, phase="router"):
        off = route_only(registry, gen_ic, RAW, run_context=rc)
        with pytest.raises(Exception, match="no such code set 'no_such_set'") as off_err:
            route_only(registry, miss_ic, RAW, run_context=rc)
    assert off == ["h"]
    off_text = f"{type(off_err.value).__name__}: {off_err.value}"

    # One session per inbound, as production runs them.
    gen_session = _session(str(tmp_path), inbound="IB_C_GEN", code_sets=registry.code_sets)
    try:
        assert route_only(registry, gen_ic, RAW, sandbox=gen_session, run_context=rc) == off
    finally:
        gen_session.close()
    assert type(off_err.value) is WiringError  # BACKLOG #5780 item D: the exact mode=off error
    miss_session = _session(str(tmp_path), inbound="IB_C_MISS", code_sets=registry.code_sets)
    try:
        procs: list[object] = []
        for _ in range(2):
            with pytest.raises(SandboxError) as sub_err:
                route_only(registry, miss_ic, RAW, sandbox=miss_session, run_context=rc)
            assert str(sub_err.value) == f"sandbox failed router 'r_gen_missing': {off_text}"
            proc = miss_session._proc
            assert proc is not None and proc.poll() is None
            procs.append(proc)
        # The SAME worker answered both (item D): a respawn after a crash would also read as alive,
        # and could even reuse the PID, so the Popen object itself is compared.
        assert procs[0] is procs[1]
    finally:
        miss_session.close()


def _router_shape_graph(tmp_path: Path) -> Registry:
    """Routers whose return ``route_only`` refuses, and an ``accepts=`` verdict whose truth value
    reads a code set (BACKLOG #5780 items A and B)."""
    (tmp_path / "codesets").mkdir(exist_ok=True)
    (tmp_path / "codesets" / "cs.csv").write_text("key,value\nA,MAPPED\n", encoding="utf-8")
    (tmp_path / "graph.py").write_text(
        "from messagefoundry import inbound, outbound, router, handler, MLLP, Send, code_set\n"
        'inbound("IB_R_INT", MLLP(port=19461), router="r_int")\n'
        'inbound("IB_R_NONSTR", MLLP(port=19462), router="r_nonstr")\n'
        'inbound("IB_R_UNKNOWN_FIRST", MLLP(port=19463), router="r_unknown_first")\n'
        'inbound("IB_R_ACC", MLLP(port=19464), router="r_acc")\n'
        'inbound("IB_R_UNKNOWN_ONLY", MLLP(port=19466), router="r_unknown_only")\n'
        'inbound("IB_R_SPOOF", MLLP(port=19467), router="r_spoof")\n'
        'outbound("OB_R", MLLP(host="127.0.0.1", port=19465))\n'
        '@router("r_int")\n'
        "def r_int(msg):\n"
        "    return 5\n"
        '@router("r_nonstr")\n'
        "def r_nonstr(msg):\n"
        '    yield "h"\n'
        "    yield 7\n"
        '@router("r_unknown_first")\n'
        "def r_unknown_first(msg):\n"
        '    return ["nope", 7]\n'
        "class _LooksLikeStr:\n"
        "    @property\n"
        "    def __class__(self):\n"
        "        return str\n"
        '@router("r_spoof")\n'
        "def r_spoof(msg):\n"
        '    return ["h", _LooksLikeStr()]\n'
        '@router("r_unknown_only")\n'
        "def r_unknown_only(msg):\n"
        '    return ["nope"]\n'
        '@router("r_acc")\n'
        "def r_acc(msg):\n"
        '    return "h_acc"\n'
        "class _Verdict:\n"
        "    def __bool__(self):\n"
        '        return code_set("cs")["A"] == "MAPPED"\n'
        "def _accepts(msg):\n"
        "    return _Verdict()\n"
        '@handler("h")\n'
        "def h(msg):\n"
        '    return Send("OB_R", str(msg))\n'
        '@handler("h_acc", accepts=_accepts)\n'
        "def h_acc(msg):\n"
        '    return Send("OB_R", str(msg))\n',
        encoding="utf-8",
    )
    return load_config(tmp_path)


@pytest.mark.parametrize("inbound", ["IB_R_INT", "IB_R_NONSTR", "IB_R_UNKNOWN_FIRST", "IB_R_SPOOF"])
def test_a_routers_refused_return_reads_the_same_in_the_child(tmp_path: Path, inbound: str) -> None:
    """BACKLOG #5780 item B: a Router returning a non-iterable, or a name that is not a str, is
    refused at ``mode=subprocess`` with the text ``route_only`` gives it at ``mode=off``, rather than
    the codec's own "unmarshallable result" text. The first unknown name is the one named, in order.
    ``r_spoof`` holds an object whose ``__class__`` claims ``str``: the child reads ``type()``, so it
    is still refused in mode=off's words, named by its type, not its ``repr()``."""
    registry = _router_shape_graph(tmp_path)
    ic = registry.inbound[inbound]
    rc = RunContext(code_sets=registry.code_sets)
    with run_contexts(rc, phase="router"), pytest.raises(Exception) as off_err:
        route_only(registry, ic, RAW, run_context=rc)
    off_text = f"{type(off_err.value).__name__}: {off_err.value}"
    session = _session(str(tmp_path), inbound=inbound, code_sets=registry.code_sets)
    try:
        with pytest.raises(SandboxError) as sub_err:
            route_only(registry, ic, RAW, sandbox=session, run_context=rc)
        assert str(sub_err.value) == f"sandbox failed router {ic.router!r}: {off_text}"
    finally:
        session.close()


def test_an_unknown_str_router_name_is_refused_unwrapped_in_both_modes(tmp_path: Path) -> None:
    """BACKLOG #5780 item B, the other side: an all-``str`` return goes back from the child as it
    is, so the parent's route_only refuses an unknown name with the bare ``ValueError`` it raises at
    ``mode=off``, not a ``SandboxError`` wrapping it."""
    registry = _router_shape_graph(tmp_path)
    ic = registry.inbound["IB_R_UNKNOWN_ONLY"]
    rc = RunContext(code_sets=registry.code_sets)
    with run_contexts(rc, phase="router"), pytest.raises(ValueError) as off_err:
        route_only(registry, ic, RAW, run_context=rc)
    session = _session(str(tmp_path), inbound="IB_R_UNKNOWN_ONLY", code_sets=registry.code_sets)
    try:
        with pytest.raises(ValueError) as sub_err:
            route_only(registry, ic, RAW, sandbox=session, run_context=rc)
    finally:
        session.close()
    assert type(sub_err.value) is ValueError and type(off_err.value) is ValueError
    assert str(sub_err.value) == str(off_err.value)


def test_an_accepts_verdicts_truth_value_is_read_inside_the_childs_run_context(
    tmp_path: Path,
) -> None:
    """BACKLOG #5780 item A: the child reads an ``accepts=`` verdict's truth value inside the run
    context (fixed by c783a70d232, BACKLOG #5514). Read after the context exits, a ``__bool__`` that
    reads a code set raises "no active code sets" at ``mode=subprocess`` while it accepts at
    ``mode=off``."""
    registry = _router_shape_graph(tmp_path)
    ic = registry.inbound["IB_R_ACC"]
    rc = RunContext(code_sets=registry.code_sets)
    with run_contexts(rc, phase="router"):
        off = route_only(registry, ic, RAW, run_context=rc)
    assert off == ["h_acc"]
    session = _session(str(tmp_path), inbound="IB_R_ACC", code_sets=registry.code_sets)
    try:
        assert route_only(registry, ic, RAW, sandbox=session, run_context=rc) == off
    finally:
        session.close()


def test_an_unreloaded_codeset_edit_does_not_brick_the_inbound(tmp_path: Path) -> None:
    """Regression for the fail-closed cure that was worse than the disease.

    Hoisting the tables to the child's OWN bootstrap load is fail-OPEN (an operator who edits
    ``codesets/`` without a ``POST /config/reload`` would get a value the engine never published), and
    pinning a digest to detect that turned it into a hard, permanent outage: every message on the
    inbound dead-lettered forever after the next ROUTINE respawn (a wall-cap kill, a worker crash),
    burning a full config load per attempt. Sending the engine's tables in the boot frame removes both
    — the child cannot diverge because it is not the source. The sequence below is the real one:
    dispatch, edit the file on disk with no reload, force a respawn, dispatch again."""
    registry = _codeset_graph(tmp_path, "ENGINE_VALUE")
    session = _session(str(tmp_path), code_sets=registry.code_sets)
    rc = RunContext(code_sets=registry.code_sets)
    try:
        first, _, _, _ = transform_one(registry, "h", RAW, sandbox=session, run_context=rc)
        assert [(d.to, d.payload) for d in first] == [("OB_C", "ENGINE_VALUE")]

        # An operator edits the crosswalk and does NOT reload; then anything routine drops the worker.
        (tmp_path / "codesets" / "cs.csv").write_text(
            "key,value\nA,EDITED_ON_DISK\n", encoding="utf-8"
        )
        session._reap(session._proc)  # exactly what a wall-cap kill or a crash does

        second, _, _, _ = transform_one(registry, "h", RAW, sandbox=session, run_context=rc)
    finally:
        session.close()
    # Still the engine's value, still delivering — byte-identical to mode=off, which reads the live
    # registry the same way.
    assert [(d.to, d.payload) for d in second] == [("OB_C", "ENGINE_VALUE")]
    # In-process the CALLER activates the run-scoped providers (the sandbox child re-establishes them
    # on the far side of the pipe), so bracket the comparison run the same way.
    with run_contexts(rc, phase="transform"):
        off, _, _, _ = transform_one(registry, "h", RAW, run_context=rc)
    assert [(d.to, d.payload) for d in second] == [(d.to, d.payload) for d in off]


def test_the_engines_code_sets_win_over_the_childs_own_load(graph: tuple[Registry, str]) -> None:
    """The same rule stated the other way: what the parent publishes is what the child serves, even
    when the child's own ``load_config`` found different tables (here: none at all)."""
    registry, config_dir = graph
    assert registry.code_sets == {}  # this graph ships none
    session = _session(config_dir, code_sets={"cs": CodeSet("cs", {"A": "1"})})
    try:
        # The bootstrap succeeds (no skew to detect) and the worker serves normally.
        assert _deliveries(registry, "h_ok", sandbox=session, run_context=RunContext()) == (
            _deliveries(registry, "h_ok")
        )
    finally:
        session.close()


# --- (BACKLOG #342) killing the worker reaps its whole process tree ----------

# A graph whose Handler spawns a GRANDCHILD that inherits fd 1 (the response pipe). `close_fds=False`
# plus un-redirected stdout makes the grandchild inherit the worker's fd 1 on BOTH platforms; it then
# sleeps well past the test, so absent a tree-reap it lingers as an orphan STILL HOLDING the pipe (the
# #342 defect). `subprocess`/`sys` are not in DEFAULT_FORBIDDEN_MODULES, so the Handler may import them.
_ORPHAN_GRAPH = """
from messagefoundry import inbound, outbound, router, handler, MLLP, Send

inbound("IB_O", MLLP(port=19351), router="r")
outbound("OB_O", MLLP(host="127.0.0.1", port=19352))


@router("r")
def r(msg):
    return "h_orphan"


@handler("h_orphan")
def h_orphan(msg):
    import subprocess
    import sys

    child = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        close_fds=False,  # inherit the worker's open fds, fd 1 (the response pipe) among them
    )
    with open(__PIDFILE__, "w", encoding="utf-8") as fh:
        fh.write(str(child.pid))
    return Send("OB_O", "SPAWNED")
"""


def _orphan_graph(tmp_path: Path) -> tuple[Registry, str, Path]:
    """Write the orphan-spawning graph and return ``(registry, config_dir, pidfile)`` — mirrors the
    ``_codeset_graph`` pattern. ``pidfile`` is where the Handler records the grandchild's pid."""
    pidfile = tmp_path / "grandchild.pid"
    source = _ORPHAN_GRAPH.replace("__PIDFILE__", repr(str(pidfile)))
    (tmp_path / "graph.py").write_text(source, encoding="utf-8")
    return load_config(tmp_path), str(tmp_path), pidfile


def _proc_state(pid: int) -> str | None:
    """The Linux ``/proc/<pid>/stat`` process-state field, or ``None`` where ``/proc`` is absent.

    Only ``Z`` is load-bearing here: exited, every fd already released, but the pid is still in the
    table because nobody has ``waitpid``-ed it yet."""
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8") as fh:
            text = fh.read()
    # UnicodeDecodeError is not an OSError, and a non-Linux /proc need not be text at all — a
    # platform we cannot read is a "cannot tell", never a crash in a helper the asserts depend on.
    except (OSError, UnicodeDecodeError):
        return None
    if ")" not in text:  # pragma: no cover - a Linux /proc always parenthesises comm
        return None
    # Field 2 (`comm`) can contain spaces and parens, so everything after the LAST ')' is field 3
    # onward and field N sits at index N-3 — the idiom `_posix_stat_ppid_starttime` already uses in
    # harness/load/connscale/probe.py. State is field 3, hence index 0.
    after = text.rpartition(")")[2].split()
    return after[0] if after else None


def _pid_running(pid: int) -> bool | None:
    """Whether ``pid`` names a process that is still RUNNING. ``None`` = this platform cannot tell a
    runner from an exited-but-unreaped pid.

    Deliberately NOT "does this pid exist", because on POSIX those are different questions and the
    difference is the whole point of the caller below. ``os.kill(pid, 0)`` keeps succeeding for a
    ZOMBIE: a process that has already exited and released every fd it held, but whose pid stays in
    the table until its reaper calls ``waitpid``. Terminating a process is something a caller can
    demand; retiring its pid afterwards is the reaper's business and on its schedule.

    Windows has no zombie state — there is no exited-but-unretired pid to be fooled by, and
    ``GetExitCodeProcess`` stops reporting ``STILL_ACTIVE`` once the process has terminated — so the
    plain liveness check already IS the running/not-running answer there."""
    if sys.platform == "win32":
        import ctypes

        process_query_limited_information = 0x1000
        still_active = 259
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        handle = kernel32.OpenProcess(process_query_limited_information, False, pid)
        if not handle:
            return False  # no such pid (or already fully gone)
        try:
            code = ctypes.c_ulong()
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return False
            return code.value == still_active
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False  # reaped: out of the process table entirely
    except PermissionError:
        return True  # exists but owned by someone else — still "running" as far as we can see
    state = _proc_state(pid)
    if state is None:
        # `_proc_state` returns None for TWO situations that must not be collapsed, and collapsing
        # them turns a SUCCESS into a red on Linux. `os.kill(pid, 0)` above and the `/proc` read here
        # are two syscalls with a gap between them, and a reaper can retire the pid inside that gap --
        # so a MISSING `/proc/<pid>` on a kernel that HAS `/proc` is a definite answer, "gone", not an
        # inability to answer. Only a platform with no `/proc` at all (macOS) genuinely cannot tell a
        # zombie from a runner, and that is the case `None` is reserved for.
        #
        # Reading the directory rather than the platform string: `sys.platform` says which OS, and the
        # question here is whether THIS kernel exposes the interface. They agree today and the second
        # is what the code actually depends on.
        if os.path.isdir("/proc"):
            return False  # /proc exists and this pid is not in it: retired between the two calls
        return None  # no /proc at all: a zombie and a runner are indistinguishable here
    return state != "Z"


def _wait_until_not_running(pid: int, timeout: float) -> bool | None:
    """Poll :func:`_pid_running` until ``pid`` stops running, returning its last answer.

    Bounded rather than instantaneous because a POSIX exit is not atomic: the kernel closes the
    dying process's fds — which is what releases a pipe — BEFORE it marks the task a zombie, so a
    single check taken at the instant of pipe-EOF can still land inside that tail. This waits for
    TERMINATION only and never for the reap, so it asks for nothing the engine does not guarantee."""
    deadline = time.monotonic() + timeout
    while True:
        running = _pid_running(pid)
        if running is not True or time.monotonic() >= deadline:
            return running
        time.sleep(0.01)


def _best_effort_kill_pid(pid: int) -> None:
    """Kill ``pid`` if it is still around, swallowing every failure. Keeps a FALSIFY run (where the
    reap is disabled and the grandchild survives) from leaking a 30s sleeper."""
    try:
        if sys.platform == "win32":
            import ctypes

            process_terminate = 0x0001
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            handle = kernel32.OpenProcess(process_terminate, False, pid)
            if handle:
                try:
                    kernel32.TerminateProcess(handle, 1)
                finally:
                    kernel32.CloseHandle(handle)
        else:
            os.kill(pid, signal.SIGKILL)
    except OSError:
        pass


def _wait_exited(proc: Any) -> None:
    """Wait for ``proc`` to exit WITHOUT reaping it on POSIX, as the session's own check reads it.
    Reaping it here would send the session's reap down its already-reaped path,
    ``proctree.kill_reaped_leader_group``. That signals the same group while it has a member, but
    once the group is empty and the pid reused it writes a WARNING these tests do not expect."""
    deadline = time.monotonic() + 10.0
    while not sandbox_mod._has_exited(proc):
        assert time.monotonic() < deadline, "the worker did not exit"
        time.sleep(0.01)


def test_worker_kill_reaps_the_whole_process_tree(tmp_path: Path) -> None:
    """Killing the worker must take down the WHOLE tree, not just the immediate child.

    A Handler spawns a grandchild that inherits fd 1 (the response pipe). Before the fix a bare
    ``proc.kill()`` terminated only the worker, leaving the grandchild alive — an orphan still holding
    the pipe, so the pipe never reached EOF and the kill was incomplete. The fix takes down the tree:
    a Windows ``JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`` job object (exercised locally, this host is
    Windows) or a POSIX new-session process group killed with ``killpg`` (exercised by the CI
    ubuntu-latest leg).

    Note the two senses of "reap" that meet here. ``_reap_process_tree`` reaps in this codebase's
    sense — TERMINATE every process in the tree. POSIX ``waitpid`` reaping is a different act —
    RETIRE an already-exited pid from the process table — and the engine neither performs nor can
    bound it for an orphan. The asserts below are split along exactly that line:

    * PRIMARY, pipe-EOF: proves every holder of fd 1 has EXITED and released it — the worker AND the
      grandchild. That is precisely what ``_reap_process_tree`` guarantees, so it is the pass/fail
      proof of the fix.
    * SECONDARY, the process half: proves the grandchild is NOT RUNNING. It must not ask whether the
      pid was ``waitpid``-ed, which an earlier version of this test did by asserting
      ``os.kill(pid, 0)`` raises the instant EOF landed. That ordering is not available: this
      grandchild is an ORPHAN — its parent was killed and ``proc.wait()``-ed first, so pytest cannot
      ``waitpid`` it and the reap falls to PID 1 or the nearest ``PR_SET_CHILD_SUBREAPER`` ancestor.
      A reap is therefore STRICTLY AFTER the exit that produced the EOF, by an interval nothing in
      this repo controls. Measured on Linux with the same shape: microseconds under systemd, and
      never at all inside a 5s busy-poll under a subreaper that is not in a ``waitpid`` loop — which
      is what a containerised CI leg or a ``systemd --user`` session supplies. Windows has no zombie
      state to be caught by, and measured on this host it never once reported ``STILL_ACTIVE`` at
      pipe-EOF (0 of 30, plain and slow-teardown grandchildren both), so the exposure is a POSIX one.

    The secondary is not redundant with the primary: it is the guard against the primary going
    VACUOUSLY green if someone later edits ``_ORPHAN_GRAPH`` so the grandchild no longer holds fd 1,
    in which case EOF would fire on the worker's death alone and say nothing about the tree.

    See the FALSIFICATION recorded in the lane report: forcing ``_assign_kill_on_close_job`` to
    return ``None`` degrades the Windows path to a bare ``proc.kill()``, the grandchild survives,
    the pipe never EOFs, and this test goes red."""
    registry, config_dir, pidfile = _orphan_graph(tmp_path)
    session = _session(config_dir)
    grandchild_pid: int | None = None
    try:
        # Drive the Handler so the worker spawns the fd-1-holding grandchild.
        assert _deliveries(registry, "h_orphan", sandbox=session, run_context=RunContext()) == [
            ("OB_O", "SPAWNED")
        ]
        grandchild_pid = int(pidfile.read_text())
        proc = session._proc
        assert proc is not None
        responses = session._responses  # capture THIS generation's queue before the kill

        # The single funnel for a wall-cap kill / crash cleanup / shutdown.
        session._reap(proc)

        # PRIMARY: the response pipe reaches EOF only once EVERY holder of fd 1 is gone — the worker
        # AND the grandchild. The reader thread enqueues `_EOF` at that point.
        try:
            frame = responses.get(timeout=8.0)
        except queue.Empty:
            frame = None
        assert frame is _EOF, (
            "response pipe never reached EOF -- a grandchild still holds it; the worker tree "
            "was not reaped"
        )
        # SECONDARY: the process half, asserted directly — NOT-RUNNING, not reaped (see docstring).
        # The 5s bound is derived from the FALSIFICATION MARGIN, not from any reaper's latency: the
        # grandchild sleeps 30s, so one that genuinely survived the kill is still running through
        # every one of these seconds and the assert stays red. It also matches `_kill`'s own
        # `proc.wait(timeout=5)`. Waiting here can therefore only absorb a process's exit tail; it
        # can never convert the defect into a pass.
        running = _wait_until_not_running(grandchild_pid, timeout=5.0)
        # `None` means the platform cannot separate a zombie from a runner (POSIX without /proc,
        # e.g. macOS) and there is no sound process-half assertion to make there. Neither CI
        # platform is one — Windows has no zombie state, Linux has /proc — so pin that: a `None`
        # on either is `_pid_running` having broken, and must not slip through as "nothing to say".
        if sys.platform == "win32" or sys.platform.startswith("linux"):
            assert running is not None, "_pid_running went blind on a platform CI actually runs"
        assert running is not True, "the grandchild is still running after the worker kill"
    finally:
        if grandchild_pid is not None:
            _best_effort_kill_pid(grandchild_pid)
        session.close()


# --- (e) child stderr is captured and relayed, content confined below INFO -----
# BACKLOG #343 / ADR 0176. Two problems share one root: (a) a sandboxed Handler's line was
# byte-indistinguishable from an engine line, and (b) a Handler that printed a message body wrote a
# full payload into the general log. (b) is the one CLAUDE.md section 9 forbids, and the tests below
# pin the property that closes it BY CONSTRUCTION: no call site above DEBUG carries child content.

_STDERR_GRAPH = """
import sys

from messagefoundry import inbound, outbound, router, handler, MLLP, Send

inbound("IB_ERR", MLLP(port=19341), router="r_err")
outbound("OB_ERR", MLLP(host="127.0.0.1", port=19342))


@router("r_err")
def r_err(msg):
    return "h_body"


@handler("h_body")
def h_body(msg):
    # ADR 0176 (b): a Handler writing a full message body to stderr. Synthetic HL7 only.
    print(str(msg), file=sys.stderr)
    return Send("OB_ERR", "OK")


@handler("h_ctrl")
def h_ctrl(msg):
    # A CR and an ANSI escape. Both must be neutralised, or one child write is not one log record.
    sys.stderr.write("MEFOR_RELAY_MARKER\\x1b[31m\\rtail\\n")
    sys.stderr.flush()
    return Send("OB_ERR", "OK")


@handler("h_raw_stdout")
def h_raw_stdout(msg):
    # A RAW write past the text layer the bootstrap rebind moves. WITH the rebind sys.stdout IS
    # stderr, so this lands on fd 2 and the dispatch is unaffected. WITHOUT it, a COMPLETE forged
    # frame reaches fd 1 ahead of the real answer and the parent decodes it as this dispatch's reply.
    sys.stdout.buffer.write(b"\\x00\\x00\\x00\\x07garbage")
    sys.stdout.buffer.flush()
    return Send("OB_ERR", "OK")
"""

#: Writes 1 MiB to stderr at MODULE scope, i.e. inside ``load_config()`` -- before the child can write
#: its boot reply. This is the deadlock ADR 0176 says the decision CREATES: a PIPE nobody drains blocks
#: its writer once the OS buffer fills (order 64 KiB).
_FLOOD_GRAPH = """
import sys

from messagefoundry import inbound, outbound, router, handler, MLLP, Send

sys.stderr.write("x" * (1024 * 1024) + "\\n")
sys.stderr.flush()

inbound("IB_FLOOD", MLLP(port=19343), router="r_flood")
outbound("OB_FLOOD", MLLP(host="127.0.0.1", port=19344))


@router("r_flood")
def r_flood(msg):
    return "h_flood_ok"


@handler("h_flood_ok")
def h_flood_ok(msg):
    return Send("OB_FLOOD", "OK")
"""


def _stderr_graph(tmp_path: Path) -> tuple[Registry, str]:
    (tmp_path / "graph.py").write_text(_STDERR_GRAPH, encoding="utf-8")
    return load_config(tmp_path), str(tmp_path)


def _notices(caplog: pytest.LogCaptureFixture) -> list[logging.LogRecord]:
    """The relay's attributed count records -- identity and counts, never content."""
    return [
        r
        for r in list(caplog.records)
        if r.levelno == logging.WARNING and "wrote to stderr" in r.getMessage()
    ]


def _content_records(caplog: pytest.LogCaptureFixture) -> list[logging.LogRecord]:
    return [r for r in list(caplog.records) if r.getMessage().startswith("sandbox stderr [")]


def _await(predicate: Callable[[], bool], timeout: float = 10.0) -> bool:
    """Poll ``predicate`` to a deadline. The relay is a THREAD, so a record it emits is not ordered
    against the dispatch that provoked it; and polling inside the test body keeps the assertion clear
    of conftest's teardown quiescing of the ``messagefoundry`` logger."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.05)
    return False


def test_at_info_a_printed_message_body_never_reaches_a_log_record(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """THE section 9 property, end to end through a real spawned worker.

    A Handler prints the whole message to stderr. At INFO the operator must learn THAT the inbound's
    Handler wrote to stderr -- attributed, with a count -- and must not receive one byte of the body.

    FALSIFICATION, and it is worth recording precisely because it took two edits rather than one: the
    property is held by two INDEPENDENT mechanisms, and breaking either alone leaves it standing.
    Deleting the ``log.isEnabledFor(logging.DEBUG)`` guard changes nothing while the only content call
    site is ``log.debug``; raising that call site to ``log.info`` changes nothing while the guard
    stands. Break BOTH and this goes red with ``DOE^JANE`` in a record at INFO (measured)."""
    registry, config_dir = _stderr_graph(tmp_path)
    caplog.set_level(logging.INFO)
    session = _session(config_dir, inbound="IB_ERR")
    try:
        assert _deliveries(registry, "h_body", sandbox=session, run_context=RunContext()) == [
            ("OB_ERR", "OK")
        ]
        assert _await(lambda: bool(_notices(caplog))), "no attributed stderr notice was emitted"
    finally:
        session.close()

    notice = _notices(caplog)[0]
    assert "IB_ERR" in notice.getMessage(), "the notice does not attribute the line to its inbound"
    assert not _content_records(caplog), "child stderr CONTENT was relayed at INFO"
    joined = "\n".join(r.getMessage() for r in caplog.records)
    for token in ("DOE", "JANE", "900001", "ADT^A01"):
        assert token not in joined, f"{token!r} from a printed message body reached a log at INFO"


def test_at_debug_content_is_relayed_attributed_and_control_scrubbed(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """The diagnosability half: at DEBUG the operator does get the content, attributed to the inbound,
    the child pid and the worker generation, with control bytes neutralised so one child write cannot
    become two log lines or drive a terminal.

    ``caplog``'s handler carries NO filters, so what this measures is the relay's OWN scrub -- which is
    the point: that scrub is the relay's framing contract and must not depend on how the host process
    configured logging. Redaction is deliberately NOT asserted here; it is a property of the engine's
    handlers, which ``caplog`` does not install.

    FALSIFICATION: remove the ``scrub_control_chars`` call in ``_StderrRelay._line`` and the raw ESC/CR
    assertions below fail."""
    registry, config_dir = _stderr_graph(tmp_path)
    caplog.set_level(logging.DEBUG)
    session = _session(config_dir, inbound="IB_ERR")
    try:
        assert _deliveries(registry, "h_ctrl", sandbox=session, run_context=RunContext()) == [
            ("OB_ERR", "OK")
        ]
        assert _await(
            lambda: any("MEFOR_RELAY_MARKER" in r.getMessage() for r in _content_records(caplog))
        ), "the child's stderr line was not relayed at DEBUG"
    finally:
        session.close()

    line = next(r for r in _content_records(caplog) if "MEFOR_RELAY_MARKER" in r.getMessage())
    message = line.getMessage()
    assert "IB_ERR" in message and "pid " in message and "gen " in message, message
    assert "\x1b" not in message and "\r" not in message, "a raw control byte survived the relay"
    assert "\\u001b" in message and "\\r" in message, "the control bytes were dropped, not escaped"
    assert "tail" in message, "the text after the CR was lost instead of being kept on one record"


def test_a_raw_write_to_fd_1_cannot_forge_a_frame_because_stdout_is_rebound(
    tmp_path: Path,
) -> None:
    """ADR 0176 D3, the adjacent defect closed with the same fd discipline.

    The Handler writes a COMPLETE forged frame through ``sys.stdout.buffer``. With the bootstrap rebind
    ``sys.stdout`` is stderr, so those bytes go to fd 2 and the dispatch answers normally. Without it
    they reach fd 1 ahead of the real reply and the parent decodes garbage as this dispatch's answer --
    deterministic, unlike a bare ``print()``, whose survival today is the buffering luck the item names.

    FALSIFICATION: delete the ``_redirect_stdout_to_stderr()`` call in ``_sandbox_worker.main`` and this
    raises ``SandboxError`` instead of delivering."""
    registry, config_dir = _stderr_graph(tmp_path)
    session = _session(config_dir, inbound="IB_ERR")
    try:
        assert _deliveries(registry, "h_raw_stdout", sandbox=session, run_context=RunContext()) == [
            ("OB_ERR", "OK")
        ]
    finally:
        session.close()


def test_a_bootstrap_stderr_flood_does_not_wedge_the_spawn(tmp_path: Path) -> None:
    """The deadlock this change CREATES, and the ordering that closes it.

    Config module scope writes 1 MiB to stderr, so the flood happens inside ``load_config()`` -- before
    the boot reply. ``startup_seconds`` is deliberately short so a regression fails fast instead of
    eating the 60s pytest-timeout budget.

    FALSIFICATION: move the drain-thread start below the point where the boot **reply** is read in
    ``_spawn`` and this hangs to ``startup_seconds`` and raises ``SandboxError``.

    NOT below the boot-frame WRITE, which is what this said first and is measurably wrong: starting
    the drain immediately after the write does NOT wedge, because the parent then blocks on the reply
    while the drain is already running (ADR 0176 records the measurement). A falsification that does
    not falsify is worse than none -- it reads as a checked escape hatch, and the one person who
    follows it concludes the guard is untestable rather than that the instruction was wrong."""
    (tmp_path / "graph.py").write_text(_FLOOD_GRAPH, encoding="utf-8")
    session = SandboxSession(
        SandboxPolicy(mode=SandboxMode.SUBPROCESS, wall_seconds=15.0, startup_seconds=10.0),
        inbound="IB_FLOOD",
        config_dir=str(tmp_path),
        env=None,
        graph=None,
    )
    try:
        started = time.monotonic()
        session._spawn()  # the whole bootstrap: boot frame -> load_config() -> ready reply
        assert time.monotonic() - started < 10.0
        assert session._proc is not None
    finally:
        session.close()


def test_the_relay_thread_ends_when_the_worker_tree_is_reaped(tmp_path: Path) -> None:
    """A second drain thread is a second teardown obligation (ADR 0176), and it is EOF-driven.

    Reuses the orphan graph so a GRANDCHILD also holds fd 2 -- which is the case the EOF argument
    actually rests on, since the immediate worker dying is not enough to close a pipe another process
    still holds. Nothing signals the thread and nothing closes the pipe: the tree reap EOFs fd 2 and the
    drain returns.

    FALSIFICATION: force ``_assign_kill_on_close_job`` to return ``None`` (the BACKLOG #342
    falsification) and the grandchild survives, fd 2 never EOFs, and this thread stays alive."""
    registry, config_dir, pidfile = _orphan_graph(tmp_path)
    session = _session(config_dir, inbound="IB_ORPH")
    grandchild_pid: int | None = None
    try:
        assert _deliveries(registry, "h_orphan", sandbox=session, run_context=RunContext()) == [
            ("OB_O", "SPAWNED")
        ]
        grandchild_pid = int(pidfile.read_text())
        relay = next(t for t in session._threads if t.name.startswith("mf-sandbox-stderr-"))
        assert relay.name == "mf-sandbox-stderr-IB_ORPH-1", relay.name
        assert relay.is_alive()

        session._reap(session._proc)
        assert _await(lambda: not relay.is_alive()), (
            "the stderr relay thread outlived the worker tree reap -- fd 2 never reached EOF"
        )
    finally:
        if grandchild_pid is not None:
            _best_effort_kill_pid(grandchild_pid)
        session.close()


def test_notices_carry_a_generation_so_a_recycled_pid_cannot_confuse_two_workers(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Attribution is per worker GENERATION, not per pid.

    A stale generation's relay can still be draining a killed child while the live one runs, and an OS
    recycles pids -- so ``(inbound, pid)`` alone can make two generations' records byte-identical, which
    is the very defect this change exists to fix. Also pins that the second generation's counters start
    clean rather than inheriting the first's.

    FALSIFICATION: hoist the relay's counters onto the session and generation 2's running total is
    inflated by generation 1's lines."""
    registry, config_dir = _stderr_graph(tmp_path)
    caplog.set_level(logging.INFO)
    session = _session(config_dir, inbound="IB_ERR")
    try:
        _deliveries(registry, "h_ctrl", sandbox=session, run_context=RunContext())
        assert _await(lambda: len(_notices(caplog)) >= 1)
        session._reap(session._proc)  # forces a fresh generation on the next dispatch
        _deliveries(registry, "h_ctrl", sandbox=session, run_context=RunContext())
        assert _await(lambda: len(_notices(caplog)) >= 2)
    finally:
        session.close()

    generations = [_arg(r, 2) for r in _notices(caplog)]
    assert generations[:2] == [1, 2], generations
    second = next(r for r in _notices(caplog) if _arg(r, 2) == 2)
    assert _arg(second, 4) == 1, (
        "generation 2's running total inherited generation 1's lines -- the counters are shared"
    )


# --- the relay in isolation (no spawn) ----------------------------------------


def _arg(record: logging.LogRecord, index: int) -> int:
    """One positional ``%``-arg off a relay record, as an int. The notice reports identity and counts
    as discrete args precisely so a test can read them without parsing prose."""
    assert isinstance(record.args, tuple)
    value = record.args[index]
    assert isinstance(value, int)
    return value


def _relay() -> _StderrRelay:
    return _StderrRelay("IB_U", 4242, 7)


def test_the_notice_is_rate_limited_and_reports_every_suppressed_line(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """The notice is what an operator at INFO gets INSTEAD of content, so it must not become the flood
    it reports -- and a throttled line must be COUNTED, never silently dropped (the count-and-log
    invariant applied to the relay's own records).

    FALSIFICATION: remove the window check in ``_notice`` and 500 lines produce 500 notices."""
    monkeypatch.setattr(sandbox_mod, "_STDERR_NOTICE_SECONDS", 3600.0)
    caplog.set_level(logging.INFO)
    relay = _relay()
    relay.feed(b"line\n" * 500)
    relay.close()

    notices = _notices(caplog)
    assert 1 <= len(notices) <= 2, f"{len(notices)} notices for one throttle window"
    counted = sum(_arg(r, 3) for r in notices)
    assert counted == 500, f"{counted} lines reported, 500 written -- suppressed lines were dropped"


def test_the_line_cap_bounds_a_record_without_discarding_a_byte(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The cap is a MEMORY bound on the parent, never a redaction -- which is what distinguishes it
    from the per-line byte cap ADR 0176 rejected. Reaching it splits one write across several records
    and discards nothing. (The rejected cap would have kept MSH and PID and thrown the rest away: the
    worst available redaction for an HL7 v2 payload, since that is precisely the identifying part.)"""
    caplog.set_level(logging.DEBUG)
    cap = sandbox_mod._STDERR_LINE_CAP
    relay = _relay()
    relay.feed(b"X" * (3 * cap))
    relay.close()

    records = _content_records(caplog)
    assert records, "nothing was relayed at DEBUG"
    for record in records:
        assert isinstance(record.args, tuple)
        text = record.args[3]
        assert isinstance(text, str) and len(text) <= cap
    total = sum(r.getMessage().count("X") for r in records)
    assert total == 3 * cap, f"{total} bytes relayed of {3 * cap} written -- the cap DISCARDED"

    # A terminator landing exactly ON the bound is a complete cap-length line, not an over-length run:
    # one record, and no spurious empty one behind it.
    caplog.clear()
    boundary = _relay()
    boundary.feed(b"Y" * cap + b"\n")
    boundary.close()
    exact = _content_records(caplog)
    assert len(exact) == 1, [r.getMessage()[:60] for r in exact]
    assert exact[0].getMessage().count("Y") == cap


def test_the_relay_survives_hostile_bytes_and_a_dead_pipe(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The relay is the sole drainer, so it must never raise out of ``run()``: an escaping exception
    ends the drain, and an undrained pipe blocks the child. Covers a multi-byte character split across
    two reads, invalid UTF-8, an embedded NUL, and an ``OSError`` mid-read."""
    caplog.set_level(logging.DEBUG)
    relay = _relay()
    relay.feed(b"caf\xc3")  # a UTF-8 sequence split across the read boundary
    relay.feed(b"\xa9\n")
    relay.feed(b"\xff\xfe bad utf-8\n")
    relay.feed(b"nul\x00here\n")
    relay.close()

    joined = "\n".join(r.getMessage() for r in _content_records(caplog))
    assert "café" in joined, "a character split across two reads was corrupted"
    assert "bad utf-8" in joined  # decoded with replacement rather than raising
    assert "\x00" not in joined and "\\u0000" in joined, "a raw NUL survived the relay"

    class _Exploding:
        def read(self, _n: int) -> bytes:
            raise OSError("pipe died with the worker")

        def close(self) -> None:
            # The relay closes the stream it drained (BACKLOG #6831); this one fails that too.
            raise OSError("pipe died with the worker")

    _StderrRelay("IB_U", 1, 1).run(_Exploding())  # type: ignore[arg-type]


# --- (l) one default, in one place, all the way to the runner policy ---------


def test_the_sandbox_mode_default_is_off_and_lives_in_exactly_one_place() -> None:
    """The shipped mode is ``off``, and only ONE object is allowed to say so.

    BACKLOG #1278 proposed flipping this default to ``subprocess``; the owner ruled on 2026-09-09
    that it stays ``off`` and the mode stays available opt-in. What survives from that work is the
    single-default discipline, which is what this test pins. Three separate objects could each answer
    "which mode does a stock engine run?", and a test on any one of them alone would pass while
    another quietly disagreed:

    1. ``SandboxSettings.mode`` — the setting itself, and the only place a default belongs.
    2. ``Engine(sandbox_settings=None)`` — the caller that passes nothing. It must resolve to the
       same mode as the setting, not to something it chose for itself.
    3. ``SandboxPolicy`` — which used to carry ``mode = SandboxMode.OFF`` as a SECOND default. It no
       longer carries one at all, and this pins that: a default there would be free to disagree with
       the setting silently, and the two agreeing today is what makes such a drift invisible.

    Deliberately NOT a subprocess round-trip — the parity and isolation behaviour is covered above.
    This asserts only which mode a stock engine resolves to, and where that answer comes from."""
    import dataclasses

    from messagefoundry.config.settings import SandboxSettings, ServiceSettings
    from messagefoundry.pipeline.engine import Engine

    assert SandboxSettings().mode == "off"
    assert ServiceSettings().sandbox.mode == "off"

    # An Engine handed no [sandbox] section renders the SAME mode, not a quietly different one.
    engine = Engine(
        store=None,  # type: ignore[arg-type]
        sandbox_settings=None,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    assert engine._sandbox_settings.mode == "off"

    # SandboxPolicy must have NO default for `mode`, so it can never contradict the setting.
    mode_field = next(f for f in dataclasses.fields(SandboxPolicy) if f.name == "mode")
    assert mode_field.default is dataclasses.MISSING, (
        "SandboxPolicy.mode grew a default again. The one default lives in SandboxSettings; a "
        "second one here is free to drift away from it without any test noticing."
    )

    # Both modes stay constructible. mode=subprocess is the opt-in isolation posture; mode=off is
    # also the supported escape for a Handler needing db_lookup/fhir_lookup, which fail closed
    # inside the child.
    assert SandboxSettings(mode="subprocess").mode == "subprocess"
    assert SandboxPolicy(mode=SandboxMode.SUBPROCESS).mode is SandboxMode.SUBPROCESS
    assert SandboxPolicy(mode=SandboxMode.OFF).mode is SandboxMode.OFF


# --- kill causes (vault BACKLOG #3135) ---------------------------------------


def _kill_warnings(caplog: pytest.LogCaptureFixture) -> list[logging.LogRecord]:
    return [
        r for r in caplog.records if r.name == sandbox_mod.log.name and "(cause=" in r.getMessage()
    ]


def test_a_forged_frame_kill_records_its_cause_and_warns_without_content(
    graph: tuple[Registry, str], caplog: pytest.LogCaptureFixture
) -> None:
    """Steps 1 and 2: the kill records a cause from the closed set and writes one WARNING built
    from the inbound, the phase and the cause token. That no error text reaches it is pinned with a
    positive control in the request-write test below."""
    registry, config_dir = graph
    session = _session(config_dir)
    caplog.set_level(logging.WARNING, logger=sandbox_mod.log.name)
    try:
        assert session.last_kill_cause is None
        with pytest.raises(SandboxError, match="invalid frame"):
            _deliveries(registry, "h_forge", sandbox=session, run_context=RunContext())
        assert session.last_kill_cause is KillCause.INVALID_FRAME
        warnings = _kill_warnings(caplog)
        assert len(warnings) == 1
        assert warnings[0].levelno == logging.WARNING
        assert warnings[0].args == ("IB_T", "transform", "invalid_frame")
    finally:
        session.close()


def test_an_unsolicited_frame_before_a_dispatch_is_its_own_cause(
    graph: tuple[Registry, str], caplog: pytest.LogCaptureFixture
) -> None:
    registry, config_dir = graph
    session = _session(config_dir)
    caplog.set_level(logging.WARNING, logger=sandbox_mod.log.name)
    try:
        expected = _deliveries(registry, "h_ok", sandbox=session, run_context=RunContext())
        session._responses.put(b"{}")  # a frame nobody asked for, waiting before the next dispatch
        # Step 4: the message never reached that worker, so it is retried once on a fresh one.
        assert _deliveries(registry, "h_ok", sandbox=session, run_context=RunContext()) == expected
        assert session.last_kill_cause is KillCause.UNSOLICITED_BEFORE
        assert [r.args for r in _kill_warnings(caplog)] == [
            ("IB_T", "transform", "unsolicited_before")
        ]
    finally:
        session.close()


def test_a_stray_frame_on_the_fresh_worker_too_dead_letters_the_message(
    graph: tuple[Registry, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The retry happens once: a stray frame waiting on the fresh worker as well fails closed."""
    registry, config_dir = graph
    session = _session(config_dir)
    try:
        _deliveries(registry, "h_ok", sandbox=session, run_context=RunContext())
        session._responses.put(b"{}")
        real_spawn = session._spawn
        spawns: list[int] = []

        def _spawn_with_a_stray(phase: str = "spawn") -> None:
            real_spawn(phase)
            spawns.append(session._generation)
            session._responses.put(b"{}")

        monkeypatch.setattr(session, "_spawn", _spawn_with_a_stray)
        with pytest.raises(SandboxError, match="unsolicited response frame before"):
            _deliveries(registry, "h_ok", sandbox=session, run_context=RunContext())
        assert len(spawns) == 1  # one retry, not a loop
        assert session._proc is None
        assert session.kill_counts[KillCause.UNSOLICITED_BEFORE] == 2
    finally:
        session.close()


def test_an_unsolicited_frame_after_an_answer_still_dead_letters(
    graph: tuple[Registry, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Step 4 covers only the check before a request: a frame after an answer still fails it."""
    registry, config_dir = graph
    session = _session(config_dir)
    try:
        real_await = session._await_answer

        def _await_then_stray(*args: Any) -> codec.Response:
            answer = real_await(*args)
            session._responses.put(b"{}")
            return answer

        monkeypatch.setattr(session, "_await_answer", _await_then_stray)
        with pytest.raises(SandboxError, match="unsolicited response frame after"):
            _deliveries(registry, "h_ok", sandbox=session, run_context=RunContext())
        assert session.last_kill_cause is KillCause.UNSOLICITED_AFTER
    finally:
        session.close()


def test_a_reap_that_is_not_a_kill_records_nothing_and_does_not_warn(
    graph: tuple[Registry, str], caplog: pytest.LogCaptureFixture
) -> None:
    """A queued EOF only says the peer died, and with no worker there is nothing to kill: neither is
    a kill, so neither records a cause or writes a WARNING. Closing a session with no worker is the
    same."""
    registry, config_dir = graph
    session = _session(config_dir)
    caplog.set_level(logging.INFO, logger=sandbox_mod.log.name)
    try:
        session._spawn("transform")
        proc = session._proc
        assert proc is not None
        # Dead for real, as a crash leaves it: a queued EOF from a RUNNING worker is a kill (see
        # test_a_queued_eof_from_a_running_worker_is_a_recorded_kill).
        proc.kill()
        _wait_exited(proc)
        session._responses.put(_EOF)
        session._reject_unsolicited(proc, "before", "transform")
        assert session._proc is None
        session._kill(None, KillCause.CRASH, "transform")  # no worker: nothing to kill
        assert session.last_kill_cause is None
        assert _kill_warnings(caplog) == []
    finally:
        session.close()
    assert session.last_kill_cause is None  # no live worker at close: nothing was killed
    assert _kill_warnings(caplog) == []


def test_closing_a_live_session_records_shutdown_at_info(
    graph: tuple[Registry, str], caplog: pytest.LogCaptureFixture
) -> None:
    """An orderly close is a kill with a cause, but not a fault, so its line is INFO."""
    registry, config_dir = graph
    session = _session(config_dir)
    caplog.set_level(logging.INFO, logger=sandbox_mod.log.name)
    try:
        _deliveries(registry, "h_ok", sandbox=session, run_context=RunContext())
    finally:
        session.close()
    assert session.last_kill_cause is KillCause.SHUTDOWN
    lines = _kill_warnings(caplog)
    assert [(r.levelno, r.args) for r in lines] == [(logging.INFO, ("IB_T", "close", "shutdown"))]


def test_closing_a_session_whose_worker_died_records_no_kill(
    graph: tuple[Registry, str],
) -> None:
    _, config_dir = graph
    session = _session(config_dir)
    try:
        session._spawn("transform")
        proc = session._proc
        assert proc is not None
        proc.kill()
        _wait_exited(proc)
    finally:
        session.close()
    assert session.last_kill_cause is None
    assert not session.kill_counts


def test_a_graph_refusal_records_its_cause_and_leaves_the_warning_to_the_runner(
    graph: tuple[Registry, str], caplog: pytest.LogCaptureFixture
) -> None:
    """The runner already raises the ``sandbox_worker_refused`` alert for this, so the session
    records the cause and writes no second line."""
    registry, config_dir = graph
    shape = graph_shape(registry)
    differs = dataclasses.replace(shape, handlers=shape.handlers | {"h_not_in_the_worker"})
    session = _session(config_dir, graph=lambda: differs)
    caplog.set_level(logging.WARNING, logger=sandbox_mod.log.name)
    try:
        with pytest.raises(SandboxWorkerRefused):
            session._spawn("transform")
        assert session.last_kill_cause is KillCause.GRAPH_MISMATCH
        assert _kill_warnings(caplog) == []
    finally:
        session.close()


def test_a_request_the_codec_refuses_keeps_the_worker(
    graph: tuple[Registry, str], caplog: pytest.LogCaptureFixture
) -> None:
    """Step 3: a payload outside the closed grammar is refused before a byte is written, so the
    worker is still in step. Only that message fails, and the next one reuses the same worker."""
    registry, config_dir = graph
    session = _session(config_dir)
    caplog.set_level(logging.WARNING, logger=sandbox_mod.log.name)
    try:
        expected = _deliveries(registry, "h_ok", sandbox=session, run_context=RunContext())
        proc = session._proc
        assert proc is not None
        with pytest.raises(SandboxError, match="failed to marshal"):
            session.dispatch("transform", "h_ok", object(), RunContext())
        assert session._proc is proc
        assert proc.poll() is None
        assert session.last_kill_cause is None
        assert _kill_warnings(caplog) == []
        assert _deliveries(registry, "h_ok", sandbox=session, run_context=RunContext()) == expected
        assert session._proc is proc
    finally:
        session.close()


def test_an_oserror_while_encoding_is_wrapped_and_keeps_the_worker(
    graph: tuple[Registry, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """An OSError raised by the encoder comes before any byte is written, so it is wrapped as a
    marshal SandboxError like a codec refusal, and the worker is kept.

    FALSIFICATION: narrow the encode ``except`` to ``SandboxError`` alone and the OSError escapes
    ``dispatch`` unwrapped, so ``pytest.raises(SandboxError)`` fails."""
    registry, config_dir = graph
    session = _session(config_dir)
    try:
        expected = _deliveries(registry, "h_ok", sandbox=session, run_context=RunContext())
        proc = session._proc
        assert proc is not None

        def _fails(**kwargs: Any) -> bytes:
            raise OSError("the encoder failed")

        monkeypatch.setattr(codec, "encode_request", _fails)
        with pytest.raises(SandboxError, match="failed to marshal") as caught:
            _deliveries(registry, "h_ok", sandbox=session, run_context=RunContext())
        assert isinstance(caught.value.__cause__, OSError)
        assert session._proc is proc
        assert proc.poll() is None
        assert session.last_kill_cause is None
        monkeypatch.undo()
        assert _deliveries(registry, "h_ok", sandbox=session, run_context=RunContext()) == expected
        assert session._proc is proc
    finally:
        session.close()


def test_an_over_cap_length_header_from_a_live_worker_is_an_invalid_frame(
    graph: tuple[Registry, str], caplog: pytest.LogCaptureFixture
) -> None:
    """A length header over the cap is written by the worker, which may still be alive, so the
    kill is recorded as an invalid frame, not as a crash (vault BACKLOG #3135, finding 2).

    FALSIFICATION: have the reader enqueue ``_EOF`` for the over-cap header again and the kill is
    recorded as ``crash``."""
    registry, config_dir = graph
    session = _session(config_dir)
    caplog.set_level(logging.WARNING, logger=sandbox_mod.log.name)
    try:
        with pytest.raises(SandboxError, match="invalid frame: its length is over the frame cap"):
            _deliveries(registry, "h_oversize", sandbox=session, run_context=RunContext())
        assert session.last_kill_cause is KillCause.INVALID_FRAME
        assert [r.args for r in _kill_warnings(caplog)] == [("IB_T", "transform", "invalid_frame")]
        assert _deliveries(registry, "h_ok", sandbox=session, run_context=RunContext()) == (
            _deliveries(registry, "h_ok")
        )
    finally:
        session.close()


@pytest.mark.parametrize("when", ["before", "after"])
def test_a_queued_over_cap_header_kills_as_an_unsolicited_write(
    graph: tuple[Registry, str], when: str
) -> None:
    """Between dispatches the same header is a stray write from a worker that may be alive, so it
    is treated as a stray frame: the worker is killed as an unsolicited write, and one left after
    an answer fails that call closed, where a queued EOF only reaps a dead peer."""
    registry, config_dir = graph
    session = _session(config_dir)
    try:
        _deliveries(registry, "h_ok", sandbox=session, run_context=RunContext())
        proc = session._proc
        assert proc is not None
        session._responses.put(_OVERSIZE)
        with pytest.raises(SandboxError, match="unsolicited"):
            session._reject_unsolicited(proc, when, "transform")
        assert session._proc is None
        assert proc.poll() is not None
        assert session.last_kill_cause is sandbox_mod._UNSOLICITED[when]
    finally:
        session.close()


def test_a_queued_eof_from_a_running_worker_is_a_recorded_kill(
    graph: tuple[Registry, str], caplog: pytest.LogCaptureFixture
) -> None:
    """EOF on fd 1 says every holder closed it, not that the worker exited. A worker still running
    after the grace is killed with a recorded cause and a WARNING, never reaped silently; the call
    still carries on (vault BACKLOG #3135, finding 2).

    FALSIFICATION: reap on every queued EOF again and ``last_kill_cause`` stays ``None``."""
    registry, config_dir = graph
    session = _session(config_dir)
    caplog.set_level(logging.WARNING, logger=sandbox_mod.log.name)
    try:
        _deliveries(registry, "h_ok", sandbox=session, run_context=RunContext())
        proc = session._proc
        assert proc is not None
        session._responses.put(_EOF)  # the worker is alive: only its pipe "closed"
        session._reject_unsolicited(proc, "after", "transform")  # must NOT raise
        assert session._proc is None
        assert proc.poll() is not None
        assert session.last_kill_cause is KillCause.STDOUT_CLOSED
        assert [r.args for r in _kill_warnings(caplog)] == [("IB_T", "transform", "stdout_closed")]
    finally:
        session.close()


def test_a_respawn_after_a_queued_eof_is_checked_for_a_stray_frame(
    graph: tuple[Registry, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The worker spawned after a leftover EOF is checked like any fresh worker: a stray frame
    waiting on it kills it and the call goes to one more fresh worker, rather than read the stray
    as its answer."""
    registry, config_dir = graph
    session = _session(config_dir)
    try:
        expected = _deliveries(registry, "h_ok", sandbox=session, run_context=RunContext())
        assert session._proc is not None
        session._responses.put(_EOF)
        real_spawn = session._spawn
        spawned: list[int] = []

        def _spawn_with_a_stray(phase: str = "spawn") -> None:
            real_spawn(phase)
            spawned.append(session._generation)
            if len(spawned) == 1:
                session._responses.put(b"{}")  # any frame body is a stray here

        monkeypatch.setattr(session, "_spawn", _spawn_with_a_stray)
        assert _deliveries(registry, "h_ok", sandbox=session, run_context=RunContext()) == expected
        assert len(spawned) == 2
        assert session.last_kill_cause is KillCause.UNSOLICITED_BEFORE
    finally:
        session.close()


def test_the_reader_tells_an_over_cap_header_from_a_closed_pipe() -> None:
    """The parent's reader returns the over-cap sentinel; the child's ``_read_frame_bytes`` keeps
    reading it as a dead peer."""
    header = sandbox_mod._LEN.pack(sandbox_mod._MAX_FRAME + 1)
    assert sandbox_mod._read_frame_or_oversize(io.BytesIO(header)) is _OVERSIZE
    assert sandbox_mod._read_frame_bytes(io.BytesIO(header)) is None
    assert sandbox_mod._read_frame_or_oversize(io.BytesIO(b"")) is None


def test_a_request_write_that_fails_still_kills_the_worker(
    graph: tuple[Registry, str],
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The control for step 3: a broken pipe or a partial write may leave part of a frame in the
    worker, so that path still fails closed and kills it."""
    registry, config_dir = graph
    session = _session(config_dir)
    try:
        _deliveries(registry, "h_ok", sandbox=session, run_context=RunContext())
        proc = session._proc
        assert proc is not None

        def _broken(stream: object, body: bytes) -> None:
            # The error text carries a body token, so the WARNING check below can fail.
            raise BrokenPipeError("the pipe broke on DOE^JANE")

        monkeypatch.setattr(sandbox_mod, "_write_frame", _broken)
        caplog.set_level(logging.WARNING, logger=sandbox_mod.log.name)
        with pytest.raises(SandboxError, match="failed to send") as caught:
            _deliveries(registry, "h_ok", sandbox=session, run_context=RunContext())
        assert session._proc is None
        assert proc.poll() is not None
        assert session.last_kill_cause is KillCause.REQUEST_WRITE
        # Positive control: the error text has the token; the WARNING does not.
        assert "DOE^JANE" in str(caught.value)
        warnings = _kill_warnings(caplog)
        assert [r.args for r in warnings] == [("IB_T", "transform", "request_write")]
        assert "DOE" not in warnings[0].getMessage()
    finally:
        session.close()


def test_a_request_over_the_frame_cap_keeps_the_worker(
    graph: tuple[Registry, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A frame over the cap is refused before a byte is written, like a codec refusal."""
    registry, config_dir = graph
    session = _session(config_dir)
    try:
        _deliveries(registry, "h_ok", sandbox=session, run_context=RunContext())
        proc = session._proc
        assert proc is not None
        monkeypatch.setattr(sandbox_mod, "_MAX_FRAME", 16)
        with pytest.raises(SandboxError, match="frame too large"):
            _deliveries(registry, "h_ok", sandbox=session, run_context=RunContext())
        assert session._proc is proc
        assert proc.poll() is None
        assert session.last_kill_cause is None
    finally:
        session.close()


def test_a_boot_frame_over_the_frame_cap_spawns_no_worker(
    graph: tuple[Registry, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The boot frame's cap check runs before the child exists, so a refusal leaves no worker."""
    _registry, config_dir = graph
    session = _session(config_dir)
    started: list[object] = []

    def _no_popen(*args: object, **kwargs: object) -> None:
        started.append(args)
        raise OSError("spawn intercepted")

    try:
        monkeypatch.setattr(subprocess, "Popen", _no_popen)
        # Positive control: under the real cap the spawn reaches this patch, so a later empty
        # ``started`` means the cap check refused first, not that the patch missed the spawn.
        with pytest.raises(OSError, match="spawn intercepted"):
            session._spawn("transform")
        assert len(started) == 1
        started.clear()
        monkeypatch.setattr(sandbox_mod, "_MAX_FRAME", 16)
        with pytest.raises(SandboxError, match="frame too large"):
            session._spawn("transform")
        assert started == []
        assert session.kill_counts == {}
        assert session.last_kill_cause is None
    finally:
        session.close()


# --- vault BACKLOG #3135, repair round 3 -------------------------------------

# A Handler that starts a grandchild NOT holding the response pipe, then has its worker exit on its
# own after it answers. The grandchild stays in the worker's process group.
_SELF_EXIT_GRAPH = """
from messagefoundry import inbound, outbound, router, handler, MLLP, Send

inbound("IB_X", MLLP(port=19353), router="r")
outbound("OB_X", MLLP(host="127.0.0.1", port=19354))


@router("r")
def r(msg):
    return "h_spawn_then_exit"


@handler("h_spawn_then_exit")
def h_spawn_then_exit(msg):
    import os
    import subprocess
    import sys
    import threading
    import time

    child = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    with open(__PIDFILE__, "w", encoding="utf-8") as fh:
        fh.write(str(child.pid))

    def _exit_on_go():
        # The test creates the go file only after this dispatch has returned, so the exit can
        # never race the after-answer check.
        while not os.path.exists(__GOFILE__):
            time.sleep(0.01)
        os._exit(0)

    threading.Thread(target=_exit_on_go, daemon=True).start()
    return Send("OB_X", "SPAWNED")


@handler("h_plain")
def h_plain(msg):
    return Send("OB_X", "PLAIN")
"""


@pytest.mark.skipif(sys.platform == "win32", reason="the POSIX process-group reap")
@pytest.mark.parametrize("after", ["dispatch", "close", "reaped_elsewhere"])
def test_a_worker_that_died_on_its_own_still_has_its_group_reaped(
    tmp_path: Path, after: str
) -> None:
    """A worker that exits on its own leaves a grandchild in its process group. The next dispatch's
    respawn, or ``close``, must still reach that group (vault BACKLOG #3135, the WNOWAIT fix). The
    liveness check leaves the worker unreaped, so the reap takes the ordinary group kill; a reaped
    worker's group with a member left is still reached, as the next arm shows.

    The ``reaped_elsewhere`` arm reaps the worker behind the session's back first, so the reap
    must go through :func:`proctree.kill_reaped_leader_group`.

    POSIX-only, so NOT RUN on the Windows host this was written on. FALSIFICATION: make
    :func:`_reap_process_tree` return without a signal for a worker already reaped, and the
    ``reaped_elsewhere`` arm reds; make :func:`_has_exited` reap with ``proc.poll()`` too, and
    every arm reds, since the poll leaves every reap with an already-reaped worker. Making
    ``_has_exited`` reap alone no longer reds: the reuse-safe signal still reaches the group.

    The worker exits only once the test creates a go file, after the dispatch has returned, so
    its exit cannot race the after-answer check."""
    pidfile = tmp_path / "grandchild.pid"
    gofile = tmp_path / "exit.go"
    source = _SELF_EXIT_GRAPH.replace("__PIDFILE__", repr(str(pidfile))).replace(
        "__GOFILE__", repr(str(gofile))
    )
    (tmp_path / "graph.py").write_text(source, encoding="utf-8")
    registry = load_config(tmp_path)
    session = _session(str(tmp_path), inbound="IB_X")
    grandchild_pid: int | None = None
    try:
        assert _deliveries(
            registry, "h_spawn_then_exit", sandbox=session, run_context=RunContext()
        ) == [("OB_X", "SPAWNED")]
        grandchild_pid = int(pidfile.read_text())
        proc = session._proc
        assert proc is not None
        gofile.write_text("go", encoding="utf-8")  # only now may the worker exit
        # The worker exits on its own; it is a zombie now, which nothing has reaped.
        assert _wait_until_not_running(proc.pid, timeout=10.0) is not True
        assert _pid_running(grandchild_pid) is True  # the control: the grandchild outlived it
        if after == "dispatch":
            assert _deliveries(registry, "h_plain", sandbox=session, run_context=RunContext()) == [
                ("OB_X", "PLAIN")
            ]
        else:
            if after == "reaped_elsewhere":
                # Reaped behind the session's back. The grandchild keeps the group's id taken,
                # so the pid is free and the reuse-safe group signal still reaches it.
                os.waitpid(proc.pid, 0)
            session.close()
        assert _wait_until_not_running(grandchild_pid, timeout=5.0) is not True, (
            "the grandchild of a worker that died on its own survived the reap of its group"
        )
    finally:
        if grandchild_pid is not None:
            _best_effort_kill_pid(grandchild_pid)
        session.close()


def test_a_memory_cap_exit_is_never_recorded_as_a_closed_pipe(
    graph: tuple[Registry, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A worker that answered with the memory cap exits, and on a loaded host its EOF can land
    before the exit does. That EOF is still the memory cap, not a closed pipe.

    FALSIFICATION: give the memory-cap EOF the grace again, and with the slow exit below the kill is
    recorded as ``stdout_closed``."""
    registry, config_dir = graph
    session = _session(config_dir)
    real_await = session._await_answer

    def _answer_then_eof(*args: Any) -> Any:
        answer = real_await(*args)
        session._responses.put(_EOF)  # its exit EOF, queued before the check reads the queue
        return answer

    try:
        monkeypatch.setattr(session, "_await_answer", _answer_then_eof)
        monkeypatch.setattr(sandbox_mod, "_has_exited", lambda proc: False)  # a slow exit
        with pytest.raises(SandboxError, match="ran out of memory"):
            _deliveries(registry, "h_oom", sandbox=session, run_context=RunContext())
        assert session.kill_counts == {KillCause.MEMORY_CAP: 1}
        assert session._proc is None
    finally:
        monkeypatch.undo()
        session.close()


def test_the_eof_grace_is_one_budget_per_dispatch(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every EOF a dispatch meets draws on one grace, so the wait under the session lock is
    bounded by the grace, not by the grace times the EOFs."""
    monkeypatch.setattr(sandbox_mod, "_has_exited", lambda proc: False)  # never exits
    session = _session(".")
    proc: Any = object()
    try:
        started = time.monotonic()
        for _ in range(3):
            assert session._eof_cause(proc, KillCause.CRASH) is KillCause.STDOUT_CLOSED
        # Three graces would be 1.5 s; one grace and two floors are 0.7 s. The rest is margin for
        # a slow host's sleeps.
        assert time.monotonic() - started < 2.8 * sandbox_mod._EOF_EXIT_GRACE_SECONDS
        assert session._eof_grace_left == 0.0
    finally:
        session.close()


def test_a_fresh_worker_that_keeps_exiting_records_a_cause_and_says_so(
    graph: tuple[Registry, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A worker that exits right after its boot, three times in a row, is a crash loop: each one is
    recorded, and the error says the worker kept exiting.

    FALSIFICATION: reap a fresh worker's queued EOF with no cause again, and ``kill_counts`` stays
    empty."""
    registry, config_dir = graph
    session = _session(config_dir)
    real_spawn = session._spawn

    def _spawn_then_die(phase: str = "spawn") -> None:
        real_spawn(phase)
        proc = session._proc
        assert proc is not None
        proc.kill()
        _wait_exited(proc)
        session._responses.put(_EOF)

    try:
        monkeypatch.setattr(session, "_spawn", _spawn_then_die)
        with pytest.raises(SandboxError, match="kept exiting, or closing its pipe") as caught:
            _deliveries(registry, "h_ok", sandbox=session, run_context=RunContext())
        assert "3 workers in a row" in str(caught.value)
        assert session.kill_counts == {KillCause.EXITED_AFTER_BOOT: 3}
    finally:
        session.close()


def test_a_second_spawn_over_a_live_worker_is_refused(graph: tuple[Registry, str]) -> None:
    """A spawn replaces only a worker that is gone, so a second one cannot kill a live worker
    without a cause."""
    _, config_dir = graph
    session = _session(config_dir)
    try:
        session._spawn("transform")
        proc = session._proc
        assert proc is not None
        with pytest.raises(SandboxError, match="still running"):
            session._spawn("transform")
        assert session._proc is proc
        assert proc.poll() is None
        assert session._generation == 1
        assert not session.kill_counts
    finally:
        session.close()


# --- vault BACKLOG #3135, repair round 4 -------------------------------------


@pytest.mark.skipif(sys.platform == "win32", reason="the POSIX process-group reap")
@pytest.mark.parametrize("pid_now", ["free", "reused"])
def test_a_worker_reaped_elsewhere_has_its_group_signalled_only_while_its_pid_is_free(
    graph: tuple[Registry, str],
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    pid_now: str,
) -> None:
    """A worker that something else reaped never has its pid's group signalled unread: the reap
    goes through :func:`proctree.kill_reaped_leader_group`, which signals the old group while the
    pid names no live process and refuses, with a WARNING naming the inbound, once it names one.

    POSIX-only, so NOT RUN on the Windows host this was written on. FALSIFICATION: drop the
    ``_posix_child_state`` check from :func:`_reap_process_tree`, and ``kill_process_group`` is
    called with the reaped pid."""
    _, config_dir = graph
    session = _session(config_dir)
    unread: list[int] = []
    killpg_calls: list[int] = []
    real_killpg = os.killpg
    real_reaped = proctree.kill_reaped_leader_group
    reaped: list[int] = []
    reaped_results: list[bool | None] = []

    def _spy_unread(pid: int, **kwargs: Any) -> proctree.GroupKill:
        unread.append(pid)
        return _NOT_SENT

    def _spy_reaped(pid: int) -> bool | None:
        reaped.append(pid)
        result = real_reaped(pid)
        reaped_results.append(result)
        return result

    def _spy_killpg(pgid: int, sig: int) -> None:
        killpg_calls.append(pgid)
        real_killpg(pgid, sig)

    try:
        session._spawn("transform")
        proc = session._proc
        assert proc is not None
        os.kill(proc.pid, signal.SIGKILL)
        os.waitpid(proc.pid, 0)  # reaped behind the session's back; Popen does not know
        monkeypatch.setattr(proctree, "kill_process_group", _spy_unread)
        monkeypatch.setattr(os, "killpg", _spy_killpg)  # the module proctree calls
        if pid_now == "reused":
            monkeypatch.setattr(os, "getpgid", lambda pid: pid)  # a live process has it
        monkeypatch.setattr(proctree, "kill_reaped_leader_group", _spy_reaped)
        caplog.set_level(logging.WARNING, logger=sandbox_mod.log.name)
        session.close()
        assert unread == []
        # The refusal WARNING is written exactly when the reap returns None, so the return value
        # is the positive observation in both arms; the log check below only pins the wording.
        assert reaped == [proc.pid]
        reused = pid_now == "reused"
        assert (reaped_results[0] is None) is reused
        assert killpg_calls == ([] if reused else [proc.pid])
        # In-arm control: the capture sees a WARNING from this logger, so an empty scan in the
        # "free" arm means nothing was logged, not that nothing could have been captured.
        assert_capture_sees(caplog, sandbox_mod.log)
        refused = [
            (r.levelno, r.args)
            for r in caplog.records
            if r.name == sandbox_mod.log.name and "not be signalled safely" in r.getMessage()
        ]
        assert refused == ([(logging.WARNING, ("IB_T", proc.pid))] if reused else [])
    finally:
        monkeypatch.undo()
        session.close()


# --- vault BACKLOG #5314: a failed group read does not drop to a single-process kill -----------


_SENT, _EMPTY, _NOT_SENT = (
    proctree.GroupKill.SENT,
    proctree.GroupKill.EMPTY,
    proctree.GroupKill.NOT_SENT,
)


def _single_kill_warnings(caplog: pytest.LogCaptureFixture) -> list[object]:
    """The args of each single-process-kill WARNING the reap wrote, matched on a fragment of that
    line and of no other line it writes."""
    return [
        r.args
        for r in caplog.records
        if r.name == sandbox_mod.log.name and "kill of the worker itself is tried" in r.getMessage()
    ]


@pytest.mark.parametrize(
    ("state", "group", "reaped", "calls", "single"),
    [
        # The guarded group kill sent its signal: nothing else runs.
        ("running", _SENT, None, ["group"], False),
        ("zombie", _SENT, None, ["group"], False),
        # It found the group empty: nothing is left to kill, and the reuse-safe signal, with its
        # pid-reuse gap, is not sent.
        ("running", _EMPTY, None, ["group"], False),
        ("zombie", _EMPTY, None, ["group"], False),
        # It sent nothing (the worker was reaped after the state check, or its zombie's group
        # could not be read): the reuse-safe signal reaches the group, and no single kill.
        ("running", _NOT_SENT, True, ["group", "reaped"], False),
        ("zombie", _NOT_SENT, True, ["group", "reaped"], False),
        # The reuse-safe signal found the group empty: nothing is left to kill.
        ("zombie", _NOT_SENT, False, ["group", "reaped"], False),
        ("running", _NOT_SENT, False, ["group", "reaped"], False),
        # Neither sent anything and members may remain, as for a reused pid that leads no group:
        # the single kill is the fallback, under a WARNING.
        ("running", _NOT_SENT, None, ["group", "reaped"], True),
        ("zombie", _NOT_SENT, None, ["group", "reaped"], True),
        # Already reaped: only the reuse-safe signal, as before (vault BACKLOG #3135), whose own
        # WARNING, pinned elsewhere, is not the single kill's.
        ("reaped", None, True, ["reaped"], False),
        ("reaped", None, None, ["reaped"], False),
        ("reaped", None, False, ["reaped"], False),
    ],
)
def test_the_posix_reap_reaches_the_group_before_any_single_kill(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    state: str,
    group: proctree.GroupKill | None,
    reaped: bool | None,
    calls: list[str],
    single: bool,
) -> None:
    """The POSIX reap's decision table, with the process calls replaced, so it runs on every host.

    FALSIFICATION: restore ``if not proctree.kill_process_group(proc.pid): _kill_single(proc)``
    as the last step of :func:`_reap_process_tree`, and the arms where the group kill sent nothing
    red: the single kill runs and the reuse-safe signal is never sent. Test the guarded kill's
    result as a bool instead of against ``NOT_SENT``, and the ``EMPTY`` arms red: the reuse-safe
    signal is sent to a group already found empty."""
    seen: list[str] = []
    singles: list[object] = []
    proc: Any = SimpleNamespace(pid=4242)

    def _group(pid: int, **kwargs: Any) -> proctree.GroupKill:
        seen.append("group")
        assert (pid, kwargs) == (proc.pid, {})
        assert group is not None, "the guarded group kill ran for an already-reaped worker"
        return group

    def _reaped(pid: int) -> bool | None:
        seen.append("reaped")
        assert pid == proc.pid
        return reaped

    monkeypatch.setattr(sandbox_mod, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(sandbox_mod, "_posix_child_state", lambda p: state)
    monkeypatch.setattr(proctree, "kill_process_group", _group)
    monkeypatch.setattr(proctree, "kill_reaped_leader_group", _reaped)
    monkeypatch.setattr(sandbox_mod, "_kill_single", singles.append)
    caplog.set_level(logging.WARNING, logger=sandbox_mod.log.name)
    sandbox_mod._reap_process_tree(proc, None, "IB_T")
    assert seen == calls
    assert singles == ([proc] if single else [])
    assert_capture_sees(caplog, sandbox_mod.log)  # so an empty scan below means nothing logged
    assert _single_kill_warnings(caplog) == ([("IB_T", proc.pid)] if single else [])


@pytest.mark.parametrize(
    ("killpg_error", "expected", "logged"),
    [
        (None, _SENT, False),
        (ProcessLookupError(3, "No such process"), _EMPTY, False),
        (PermissionError(1, "Operation not permitted"), _NOT_SENT, True),
    ],
)
def test_kill_process_group_tells_an_empty_group_from_a_failed_signal(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    killpg_error: OSError | None,
    expected: proctree.GroupKill,
    logged: bool,
) -> None:
    """``killpg`` failing with ``ESRCH`` reads as an empty group, with nothing logged; any other
    failure reads as nothing sent, under the module's WARNING; only a sent signal is truthy, so
    the DR hook's bool test of the result is unchanged. The process calls are replaced, so this
    runs on every host. FALSIFICATION: drop the ``ProcessLookupError`` arm in
    ``proctree._killpg``, and the ``ESRCH`` case returns ``NOT_SENT`` and logs, here and in
    :func:`proctree.kill_reaped_leader_group` (which then returns ``None``, not ``False``)."""
    sent: list[int] = []

    def _killpg(pgid: int, sig: int) -> None:
        sent.append(pgid)
        if killpg_error is not None:
            raise killpg_error

    fake_os = SimpleNamespace(getpgid=lambda pid: pid, getpgrp=lambda: 1, killpg=_killpg)
    monkeypatch.setattr(proctree, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(proctree, "os", fake_os)
    monkeypatch.setattr(proctree, "signal", SimpleNamespace(SIGKILL=9))
    caplog.set_level(logging.WARNING, logger=proctree.log.name)
    for started_as_leader in (False, True):
        caplog.clear()
        sent.clear()
        result = proctree.kill_process_group(4242, started_as_leader=started_as_leader)
        assert result is expected
        assert bool(result) is (expected is _SENT)
        assert sent == [4242]
        assert_capture_sees(caplog, proctree.log)  # so an empty scan below means nothing logged
        lines = [r.getMessage() for r in caplog.records if r.name == proctree.log.name]
        assert lines == (
            [
                "could not signal process group 4242 (Operation not permitted), so a process in it "
                "may survive"
            ]
            if logged
            else []
        )
    # The reuse-safe signal shares the helper, so it maps the same outcomes to True/False/None.
    fake_os.getpgid = _no_such_pid
    caplog.clear()
    sent.clear()
    reaped_result = proctree.kill_reaped_leader_group(4242)
    assert reaped_result is {_SENT: True, _EMPTY: False, _NOT_SENT: None}[expected]
    assert sent == [4242]


def _no_such_pid(pid: int) -> int:
    raise ProcessLookupError(3, "No such process")


@pytest.mark.parametrize(
    ("getpgid", "started_as_leader"),
    [
        (_no_such_pid, False),  # the group cannot be read
        (lambda pid: pid + 1, False),  # pid leads no group of its own
        (lambda pid: pid, True),  # the caller's own group, with started_as_leader=True
    ],
)
def test_kill_process_group_refuses_before_any_signal_and_logs_nothing(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    getpgid: Callable[[int], int],
    started_as_leader: bool,
) -> None:
    """Each refusal before the signal returns ``NOT_SENT``, not ``EMPTY``, and logs nothing: the
    group may still have members, so the sandbox must go on to its next step."""
    sent: list[int] = []
    fake_os = SimpleNamespace(
        getpgid=getpgid, getpgrp=lambda: 4242, killpg=lambda pgid, sig: sent.append(pgid)
    )
    monkeypatch.setattr(proctree, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(proctree, "os", fake_os)
    monkeypatch.setattr(proctree, "signal", SimpleNamespace(SIGKILL=9))
    caplog.set_level(logging.WARNING, logger=proctree.log.name)
    assert proctree.kill_process_group(4242, started_as_leader=started_as_leader) is _NOT_SENT
    assert sent == []
    assert_capture_sees(caplog, proctree.log)  # so an empty scan below means nothing logged
    assert [r for r in caplog.records if r.name == proctree.log.name] == []


@pytest.mark.skipif(sys.platform == "win32", reason="the POSIX process-group reap")
@pytest.mark.skipif(
    not os.path.isdir("/proc"), reason="_pid_running needs /proc to tell a zombie from a runner"
)
def test_a_worker_reaped_after_the_state_check_still_has_its_group_killed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A group leader that starts a grandchild, then exits and is reaped by something other than
    ``Popen`` AFTER the reap read it as a zombie, still has its group killed: the grandchild dies.

    The state check is replaced to return what it read before the reap, so the window is
    deterministic. POSIX with ``/proc`` only, without which :func:`_pid_running` cannot tell a
    running grandchild from a zombie, so it is NOT RUN on the Windows host this was written on; the
    Linux CI leg runs it. FALSIFICATION: as in
    :func:`test_the_posix_reap_reaches_the_group_before_any_single_kill`, and the grandchild
    survives, since the single-process kill that follows sends nothing to a reaped child."""
    pidfile = tmp_path / "grandchild.pid"
    script = (
        "import subprocess, sys\n"
        "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
        f"with open({str(pidfile)!r}, 'w') as f:\n"
        "    f.write(str(p.pid))\n"
    )
    proc = subprocess.Popen([sys.executable, "-c", script], start_new_session=True)
    grandchild_pid: int | None = None
    grandchild_dead = False
    try:
        os.waitpid(proc.pid, 0)  # the leader exited and was reaped; Popen does not know
        grandchild_pid = int(pidfile.read_text())
        assert proc.returncode is None
        assert _pid_running(grandchild_pid) is True  # the control: it outlived the leader
        monkeypatch.setattr(sandbox_mod, "_posix_child_state", lambda p: "zombie")
        caplog.set_level(logging.WARNING, logger=sandbox_mod.log.name)
        sandbox_mod._reap_process_tree(proc, None, "IB_T")
        assert _wait_until_not_running(grandchild_pid, timeout=5.0) is False, (
            "the grandchild of a worker reaped after the state check survived the reap"
        )
        grandchild_dead = True  # its pid may be reused now, so the cleanup below must not kill it
        assert_capture_sees(caplog, sandbox_mod.log)  # so an empty scan below means nothing logged
        assert _single_kill_warnings(caplog) == [], (
            "the reap fell back to a single-process kill though the group was signalled"
        )
    finally:
        if grandchild_pid is not None:
            if not grandchild_dead:
                _best_effort_kill_pid(grandchild_pid)

        elif proc.poll() is not None:  # a leader that failed before writing the sleeper's pid
            proctree.kill_reaped_leader_group(proc.pid)
        proc.poll()  # already reaped: this only records it, so Popen does not warn on collection


def test_a_fresh_worker_exited_before_its_eof_is_queued_is_respawned(
    graph: tuple[Registry, str], monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A fresh worker that exits after its boot reply, with its EOF not yet in the queue, is
    found by the exit probe, recorded as ``exited_after_boot`` and replaced, so the message is
    served rather than dead-lettered as a write failure or a crash.

    FALSIFICATION: return the fresh worker from ``_live_worker`` without probing its exit, and the
    request goes to a dead worker: the dispatch raises, recorded under another cause such as ``request_write``."""
    registry, config_dir = graph
    session = _session(config_dir)
    real_spawn = session._spawn
    spawns = 0

    def _first_spawn_dies_quietly(phase: str = "spawn") -> None:
        nonlocal spawns
        real_spawn(phase)
        spawns += 1
        if spawns > 1:
            return
        proc = session._proc
        assert proc is not None
        proc.kill()
        _wait_exited(proc)
        # Stand in for a reader thread that has not queued the EOF yet.
        session._responses = queue.Queue()

    try:
        monkeypatch.setattr(session, "_spawn", _first_spawn_dies_quietly)
        caplog.set_level(logging.WARNING, logger=sandbox_mod.log.name)
        assert _deliveries(registry, "h_ok", sandbox=session, run_context=RunContext())
        assert spawns == 2
        assert session.kill_counts == {KillCause.EXITED_AFTER_BOOT: 1}
        # A self-exit, so its line does not say the engine killed it.
        [line] = _kill_warnings(caplog)
        assert "sandbox worker exited during" in line.getMessage()
    finally:
        monkeypatch.undo()
        session.close()
