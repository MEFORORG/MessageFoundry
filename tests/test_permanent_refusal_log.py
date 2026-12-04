# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #3043: a permanent refusal that dead-letters writes one content-free WARNING.

The delivery worker's ``except NegativeAckError`` arm used to dead-letter a permanent refusal with
no log line at all, on the single-row path and the batch path. These tests drive the REAL worker
(the runner's own delivery loop, or its batch body) and read what it logged. Each one plants a
distinctive token in the message and asserts no captured record carries it anywhere: message, args,
the record's other attributes, exc_info or stack_info. Where the connector's own refusal text
carries the token too, as a partner echoing the message in its reject would, the same assertion
proves the line does not log the refusal's text either.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncIterator, Mapping
from pathlib import Path
from typing import cast

import pytest

from messagefoundry.config.models import BatchConfig, ConnectorType, RetryPolicy
from messagefoundry.config.settings import EgressSettings
from messagefoundry.config.wiring import (
    ConnectionSpec,
    InboundConnection,
    OutboundConnection,
    Registry,
    Send,
)
from messagefoundry.pipeline.wiring_runner import RegistryRunner, _RefusalLog
from messagefoundry.store import MessageStatus, MessageStore, OutboxStatus
from messagefoundry.transports.base import ENCODING_CODE, DestinationConnector, NegativeAckError
from messagefoundry.transports.framing import FRAMING_CODE, MULTIPLE_MESSAGES_CODE
from tests._mllp_recorder import MllpRecorder, run_one_batch
from tests._refusal_log_capture import TOKEN, until
from tests._refusal_log_capture import assert_no_token as _assert_no_token

OUT = "file_out"
LOGGER = "messagefoundry.pipeline.wiring_runner"


def _adt(n: int, name: str = TOKEN) -> str:
    return (
        f"MSH|^~\\&|SENDINGAPP|SENDINGFAC|RECV|RFAC|20260604||ADT^A01|MSG{n}|P|2.5.1\r"
        "EVN|A01|20260604\r"
        f"PID|1||{n}00^^^H^MR||{name}^JANE\r"
    )


@pytest.fixture
async def store(tmp_path: Path) -> AsyncIterator[MessageStore]:
    s = await MessageStore.open(tmp_path / "engine.db")
    yield s
    await s.close()


def _registry(inbox: Path, outdir: Path, **out_settings: object) -> Registry:
    reg = Registry()
    reg.add_inbound(
        InboundConnection(
            "file_in",
            ConnectionSpec(
                ConnectorType.FILE,
                {"directory": str(inbox), "pattern": "*.hl7", "poll_seconds": 0.02},
            ),
            router="r",
        )
    )
    reg.add_outbound(
        OutboundConnection(
            OUT,
            ConnectionSpec(
                ConnectorType.FILE,
                {"directory": str(outdir), "filename": "{MSH-10}.hl7", **out_settings},
            ),
            retry=RetryPolicy(),  # retry forever: only the permanent arm can dead-letter here
        )
    )
    reg.add_router("r", lambda m: ["h"])
    reg.add_handler("h", lambda m: Send(OUT, m))
    return reg


async def _until_dead(store: MessageStore, expected: int, timeout: float = 5.0) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while (await store.stats()).get(OutboxStatus.DEAD.value, 0) != expected:
        if loop.time() > deadline:
            raise AssertionError(f"{expected} dead row(s) not reached within {timeout}s")
        await asyncio.sleep(0.02)


class _Refuses:
    """A stub connector whose refusal TEXT echoes a value from the message, as a partner's reject
    reason can (MSA-3 "unknown patient X"). Plain text, not an HL7 shape, so ``safe_exc`` cannot
    scrub it: logging ``safe_exc(exc)`` fails these tests, which is the mutation they guard."""

    def __init__(self, code: str = "AR") -> None:
        self.code = code
        self.calls = 0

    async def send(self, payload: str) -> None:
        self.calls += 1
        assert TOKEN in payload  # the echoed value really is the message's
        raise NegativeAckError(
            f"negative ACK (MSA-1=AR): unknown patient {TOKEN}", code=self.code, permanent=True
        )

    async def aclose(self) -> None:
        return None


def _refusal_lines(caplog: pytest.LogCaptureFixture) -> list[logging.LogRecord]:
    return [
        r
        for r in caplog.records
        if r.name == LOGGER and r.levelno == logging.WARNING and "refused permanently" in r.msg
    ]


def _file_runner(
    store: MessageStore, tmp_path: Path, caplog: pytest.LogCaptureFixture, **out_settings: object
) -> tuple[RegistryRunner, Path, Path]:
    # Engine loggers at DEBUG, so every record they write is scanned. Not the root: aiosqlite's DEBUG
    # lines echo SQL parameters, payloads included, and they are not the engine's own log.
    caplog.set_level(logging.DEBUG, logger="messagefoundry")
    inbox, outdir = tmp_path / "in", tmp_path / "out"
    inbox.mkdir()
    runner = RegistryRunner(
        _registry(inbox, outdir, **out_settings),
        store,
        poll_interval=0.02,
        egress=EgressSettings(deny_by_default=False),
    )
    return runner, inbox, outdir


async def test_charset_refusal_through_the_real_worker_logs_one_content_free_warning(
    store: MessageStore, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    # The Lander's measured shape, on a real File connector: a payload the outbound's charset cannot
    # encode is a permanent refusal (code "encoding"). It used to dead-letter with zero WARNING lines.
    runner, inbox, outdir = _file_runner(store, tmp_path, caplog, encoding="ascii")
    await runner.start()
    (inbox / "a.hl7").write_bytes(_adt(1, name=TOKEN + "é").encode("utf-8"))
    try:
        await _until_dead(store, 1)
        await until(lambda: len(_refusal_lines(caplog)) == 1, "the refusal line")
    finally:
        await runner.stop()

    (msg,) = await store.list_messages(channel_id="file_in", allowed_channels=None)
    assert msg["status"] == MessageStatus.ERROR.value  # the dead-letter itself is unchanged
    (line,) = _refusal_lines(caplog)
    text = line.getMessage()
    assert repr(OUT) in text and str(msg["id"]) in text
    assert "NegativeAckError" in text and "code 'encoding'" in text
    assert "dead-lettered" in text
    assert not outdir.exists() or not any(outdir.iterdir())  # nothing was written
    _assert_no_token(caplog.records)


async def test_a_refusal_whose_text_echoes_the_payload_logs_none_of_it(
    store: MessageStore, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    # The refusal's own text carries the token here, so this also proves the line logs neither
    # str(exc) nor safe_exc(exc).
    runner, inbox, _ = _file_runner(store, tmp_path, caplog)
    await runner.start()
    dest = _Refuses()
    await runner._destinations[OUT].aclose()  # the File connector start() built
    runner._destinations[OUT] = cast(DestinationConnector, dest)
    (inbox / "a.hl7").write_bytes(_adt(1).encode("utf-8"))
    try:
        await _until_dead(store, 1)
        await until(lambda: len(_refusal_lines(caplog)) == 1, "the refusal line")
    finally:
        await runner.stop()

    assert dest.calls == 1
    (line,) = _refusal_lines(caplog)
    assert "code 'AR'" in line.getMessage()
    _assert_no_token(caplog.records)


async def test_the_warning_is_throttled_per_connection_and_code_and_reports_what_it_held(
    store: MessageStore, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    runner, inbox, _ = _file_runner(store, tmp_path, caplog)
    now = [1000.0]
    runner._refusal_log = _RefusalLog(window=60.0, clock=lambda: now[0])
    await runner.start()
    await runner._destinations[OUT].aclose()  # the File connector start() built
    runner._destinations[OUT] = cast(DestinationConnector, _Refuses())
    try:
        for n in (1, 2, 3):
            (inbox / f"{n}.hl7").write_bytes(_adt(n).encode("utf-8"))
        await _until_dead(store, 3)
        # Wait until rows 2 and 3 are counted, or a clock moved early would let row 3 log itself.
        await until(
            lambda: runner._refusal_log.held(OUT, "AR") == 2,
            "two held rows",
        )
        # Every refused row was still dead-lettered: only the log line is throttled.
        (only,) = _refusal_lines(caplog)
        assert "more row(s) refused" not in only.getMessage()

        now[0] += 61.0  # past the window: the next refusal logs and reports the two it held
        (inbox / "4.hl7").write_bytes(_adt(4).encode("utf-8"))
        await _until_dead(store, 4)
        await until(lambda: len(_refusal_lines(caplog)) == 2, "the second refusal line")
    finally:
        await runner.stop()

    _first, second = _refusal_lines(caplog)
    assert "(2 more row(s) refused with this code on this connection" in second.getMessage()
    _assert_no_token(caplog.records)


def _nak(code: str) -> NegativeAckError:
    return NegativeAckError(f"refused {TOKEN}", code=code, permanent=True)


_COUNTED = "; more with this code in the next 60 s are counted, not logged"


def test_the_throttle_keys_on_connection_and_code_and_counts_rows(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.WARNING, logger=LOGGER)
    now = [0.0]
    refusals = _RefusalLog(window=60.0, clock=lambda: now[0])
    for name, code in [("a", "AR"), ("a", "AR"), ("a", "encoding"), ("b", "AR"), ("a", "AR")]:
        refusals.warning(name, _nak(code), 1, "refused on %s", name)
    assert [r.getMessage() for r in caplog.records] == [
        "refused on a (NegativeAckError, code 'AR')" + _COUNTED,
        "refused on a (NegativeAckError, code 'encoding')" + _COUNTED,
        "refused on b (NegativeAckError, code 'AR')" + _COUNTED,
    ]
    now[0] = 59.9  # still inside ("a", "AR")'s window: a batch of 20 adds 20 rows, not 1
    refusals.warning("a", _nak("AR"), 20, "refused on %s", "a")
    assert len(caplog.records) == 3
    now[0] = 60.0  # the window has closed: logs, with the 22 rows held since the first line
    refusals.warning("a", _nak("AR"), 1, "refused on %s", "a")
    assert caplog.records[-1].getMessage() == (
        "refused on a (NegativeAckError, code 'AR') (22 more row(s) refused with this code on "
        "this connection since its last line)" + _COUNTED
    )
    now[0] = 60.0 + 60.0  # a fresh window, nothing held: no count suffix
    refusals.warning("a", _nak("AR"), 1, "refused on %s", "a")
    assert (
        caplog.records[-1].getMessage() == "refused on a (NegativeAckError, code 'AR')" + _COUNTED
    )
    _assert_no_token(caplog.records)


class _CodelessRefusal(NegativeAckError):
    """A connector's subclass that never called the base initialiser, so it has no ``code``."""

    def __init__(self) -> None:  # deliberately skips NegativeAckError.__init__
        Exception.__init__(self, f"refused {TOKEN}")
        self.permanent = True


def test_a_refusal_with_no_code_still_logs(caplog: pytest.LogCaptureFixture) -> None:
    # _lane_stopping_fault reads its markers with getattr for this case; the log must not raise
    # either, or the fail-fast dead-letter's caller would see an AttributeError instead.
    caplog.set_level(logging.WARNING, logger=LOGGER)
    _RefusalLog().warning("a", _CodelessRefusal(), 1, "refused on %s", "a")
    (record,) = caplog.records
    assert "(_CodelessRefusal, code '?')" in record.getMessage()
    _assert_no_token(caplog.records)


def _batch_runner(store: MessageStore, connector: object) -> RegistryRunner:
    runner = RegistryRunner(
        Registry(), store, poll_interval=0.02, egress=EgressSettings(deny_by_default=False)
    )
    runner._batch[OUT] = BatchConfig(max_count=5, max_wait_ms=1)
    runner._destinations[OUT] = cast(DestinationConnector, connector)
    runner._retry[OUT] = RetryPolicy()
    runner._simulate[OUT] = False
    return runner


async def _run_one_batch(store: MessageStore, runner: RegistryRunner, bodies: list[str]) -> str:
    for n, body in enumerate(bodies, start=1):
        await store.enqueue_message(
            channel_id="c1", raw=body, deliveries=[(OUT, body)], now=100.0 + n
        )
    return await run_one_batch(runner, OUT)  # closes the connector wired on OUT


async def test_a_permanently_refused_batch_logs_one_content_free_warning(
    store: MessageStore, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG, logger="messagefoundry")
    runner = _batch_runner(store, _Refuses())
    head_id = await _run_one_batch(store, runner, [_adt(n) for n in (1, 2, 3)])

    assert await store.count_dead(allowed_channels=None) == 3  # the batch dead-letter is unchanged
    (line,) = _refusal_lines(caplog)
    text = line.getMessage()
    assert repr(OUT) in text and "a batch of 3" in text and head_id in text
    assert "NegativeAckError" in text and "code 'AR'" in text
    _assert_no_token(caplog.records)


#: The reason each refused member's line gives, by its refusal's code.
_REASONS = {
    FRAMING_CODE: "its frame cannot carry it",
    MULTIPLE_MESSAGES_CODE: "it holds more than one message",
    ENCODING_CODE: "its charset cannot encode it",
    "reattach": "its document cannot be re-attached",
}


@pytest.mark.parametrize(
    ("bad", "encoding", "code"),
    [
        # ADR 0205 rule 1: a member holding a frame byte.
        (_adt(2, name=TOKEN + chr(0x1C)), "utf-8", FRAMING_CODE),
        # ADR 0209: a member holding a second MSH line. The frame could carry it; the line must not
        # say otherwise, or triage looks for a frame byte that is not there (BACKLOG #3759 item 1).
        (_adt(2) + _adt(4), "utf-8", MULTIPLE_MESSAGES_CODE),
        # A member the outbound's charset cannot encode: no frame byte either.
        (_adt(2, name=TOKEN + chr(0xE9)), "ascii", ENCODING_CODE),
    ],
    ids=["frame-byte", "two-messages", "charset"],
)
async def test_a_refused_batch_member_logs_its_own_reason_content_free(
    store: MessageStore, caplog: pytest.LogCaptureFixture, bad: str, encoding: str, code: str
) -> None:
    # One refused member is dead-lettered alone. Its line shares the phrase and the throttle of the
    # other permanent-refusal lines, and names the reason its own refusal gives, and no other.
    caplog.set_level(logging.DEBUG, logger="messagefoundry")
    rec = MllpRecorder(OUT, encoding=encoding)
    runner = _batch_runner(store, rec)
    await _run_one_batch(store, runner, [_adt(1, name="DOE"), bad, _adt(3, name="DOE")])

    assert len(rec.sent) == 1 and await store.count_dead(allowed_channels=None) == 1
    (line,) = _refusal_lines(caplog)
    text = line.getMessage()
    assert repr(OUT) in text and "batch member" in text and "dead-lettered alone" in text
    assert "NegativeAckError" in text and f"code {code!r}" in text
    assert [reason for reason in _REASONS.values() if reason in text] == [_REASONS[code]]
    _assert_no_token(caplog.records)


def _unhashable_code_refusal() -> NegativeAckError:
    """A connector's refusal whose code is not a string, nor hashable: the reason lookup must not
    raise a TypeError after the dead-letter."""
    refusal = NegativeAckError("refused", code="ZX", permanent=True)
    refusal.code = ["ZX"]  # type: ignore[assignment]
    return refusal


class _RefusesMember2(DestinationConnector):
    """A connector whose own frame check refuses member 2 permanently, with ``refusal``."""

    def __init__(self, refusal: NegativeAckError) -> None:
        self.refusal = refusal
        self.sent: list[str] = []

    def check_frame(self, payload: str, *, rewrite: bool = True) -> None:
        if "MSG2" in payload:
            raise self.refusal

    async def send(self, payload: str, *, metadata: Mapping[str, str] | None = None) -> None:
        self.sent.append(payload)

    async def aclose(self) -> None:
        return None


@pytest.mark.parametrize(
    "refusal",
    [
        NegativeAckError("refused", code="ZX", permanent=True),
        _CodelessRefusal(),
        _unhashable_code_refusal(),
    ],
    ids=["unnamed-code", "no-code", "unhashable-code"],
)
async def test_a_member_refused_with_another_code_logs_the_neutral_reason(
    store: MessageStore, caplog: pytest.LogCaptureFixture, refusal: NegativeAckError
) -> None:
    # A code the reasons do not name, or none, claims no cause it cannot know (BACKLOG #3759).
    caplog.set_level(logging.DEBUG, logger="messagefoundry")
    rec = _RefusesMember2(refusal)
    runner = _batch_runner(store, rec)
    await _run_one_batch(store, runner, [_adt(n) for n in (1, 2, 3)])

    assert len(rec.sent) == 1 and await store.count_dead(allowed_channels=None) == 1
    (line,) = _refusal_lines(caplog)
    text = line.getMessage()
    assert "its frame check refused it" in text
    assert [reason for reason in _REASONS.values() if reason in text] == []
    _assert_no_token(caplog.records)


class _SplitThenTransient(DestinationConnector):
    """Frames: refuses member 2 permanently, then member 3 transiently, so the whole batch re-pends."""

    def __init__(self) -> None:
        self.sent: list[str] = []

    def check_frame(self, payload: str, *, rewrite: bool = True) -> None:
        if "MSG2" in payload:
            raise NegativeAckError("frame byte", code="framing", permanent=True)
        if "MSG3" in payload:
            raise NegativeAckError("try later", code="AE", permanent=False)

    async def send(self, payload: str, *, metadata: Mapping[str, str] | None = None) -> None:
        self.sent.append(payload)

    async def aclose(self) -> None:
        return None


async def test_a_refused_member_sent_back_with_its_batch_is_not_logged_as_dead_lettered(
    store: MessageStore, caplog: pytest.LogCaptureFixture
) -> None:
    # A later member's transient refusal re-pends the WHOLE batch, member 2 included. The member line
    # used to be written in the split, before any write, so it claimed a dead-letter that never ran.
    caplog.set_level(logging.DEBUG, logger="messagefoundry")
    rec = _SplitThenTransient()
    runner = _batch_runner(store, rec)
    await _run_one_batch(store, runner, [_adt(n) for n in (1, 2, 3)])

    assert rec.sent == [] and await store.count_dead(allowed_channels=None) == 0
    assert (await store.pending_depth(OUT))[0] == 3  # the whole batch went back, member 2 too
    assert _refusal_lines(caplog) == []


def test_the_cross_pair_cap_holds_a_peer_that_cycles_its_code(
    caplog: pytest.LogCaptureFixture,
) -> None:
    # A peer can vary its code (an HTTP status, a DICOM status). Past the cap the pair is counted,
    # not logged, and keeps no delay: its next line, in the next window, reports what it held.
    caplog.set_level(logging.WARNING, logger=LOGGER)
    now = [0.0]
    refusals = _RefusalLog(window=60.0, clock=lambda: now[0], max_lines=3)
    for status in range(500, 510):
        refusals.warning("a", _nak(str(status)), 1, "refused on %s", "a")
    assert len(caplog.records) == 3
    now[0] = 60.0
    refusals.warning("a", _nak("509"), 1, "refused on %s", "a")
    assert "(1 more row(s) refused with this code" in caplog.records[-1].getMessage()


def test_the_table_forgets_only_pairs_that_carry_nothing(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.WARNING, logger=LOGGER)
    now = [0.0]
    refusals = _RefusalLog(window=60.0, clock=lambda: now[0], max_pairs=3)
    refusals.warning("a", _nak("AR"), 1, "refused on %s", "a")
    refusals.warning("a", _nak("AR"), 5, "refused on %s", "a")  # held: 5 rows
    refusals.warning("b", _nak("AR"), 1, "refused on %s", "b")
    refusals.warning("c", _nak("AR"), 1, "refused on %s", "c")
    now[0] = 60.0  # every window has closed; the table is full, so this line prunes
    refusals.warning("d", _nak("AR"), 1, "refused on %s", "d")
    # The private table, on purpose: held() reads 0 for a pair forgotten and for one kept empty.
    assert set(refusals._state) == {("a", "AR", False), ("d", "AR", False)}  # b, c held nothing
    refusals.warning("a", _nak("AR"), 1, "refused on %s", "a")
    assert "(5 more row(s) refused with this code" in caplog.records[-1].getMessage()


def test_held_pairs_past_the_cap_do_not_grow_the_table_without_bound(
    caplog: pytest.LogCaptureFixture,
) -> None:
    # BACKLOG #6775: a peer that sends a fresh code on every refusal past the cross-pair cap made a
    # held pair per code. A held pair was never forgotten and the hold path never pruned, so the
    # table, and the prune threshold with it, grew with every code. Now a full table folds the held
    # counts of pairs whose window closed into one count, which the next line reports.
    caplog.set_level(logging.WARNING, logger=LOGGER)
    now = [0.0]
    refusals = _RefusalLog(window=60.0, clock=lambda: now[0], max_lines=1, max_pairs=8)
    refusals.warning("a", _nak("first"), 1, "refused on %s", "a")
    for status in range(1000):
        refusals.warning("a", _nak(str(status)), 1, "refused on %s", "a")
    assert len(caplog.records) == 1
    assert len(refusals._state) <= 8  # the private table, on purpose: its size is the defect
    # No held row is lost: each is in a pair's count or in the folded count.
    assert refusals._overflow + sum(held for _, held in refusals._state.values()) == 1000
    folded = refusals._overflow
    assert folded > 0
    now[0] = 60.0
    refusals.warning("b", _nak("AR"), 1, "refused on %s", "b")
    assert f"({folded} more row(s) on other connections or codes were counted, not logged" in (
        caplog.records[-1].getMessage()
    )
    assert refusals._overflow == 0  # reported once


# --- the line says what the store wrote (BACKLOG #5724, review F1, F3 and F6) -------------------


def test_the_batch_tail_words_each_outcome() -> None:
    from messagefoundry.pipeline.wiring_runner import (  # noqa: PLC0415
        _DEAD_LETTERED,
        _NOT_DEAD_LETTERED,
        _batch_dead_letter_tail,
    )

    assert _batch_dead_letter_tail(3, 3) == _DEAD_LETTERED
    assert (
        _batch_dead_letter_tail(2, 3) == "2 of them dead-lettered, the rest already settled or gone"
    )
    none = _batch_dead_letter_tail(0, 3)
    assert none.startswith("no member written by this call") and "re-pends" in none
    # A search for "dead-lettered" finds only lines that wrote something (review F1).
    assert _DEAD_LETTERED not in none and _DEAD_LETTERED not in _NOT_DEAD_LETTERED
    assert "re-pends" in _NOT_DEAD_LETTERED  # a fenced row is not left as it was (review F3)
    assert _batch_dead_letter_tail(0, 0) == none  # an empty batch is never logged as written


class _Crashes:
    """A connector whose send fails with an engine-side error, so the internal-error arm runs."""

    async def send(self, payload: str) -> None:
        raise RuntimeError("synthetic")

    async def aclose(self) -> None:
        return None


@pytest.mark.parametrize("connector", [_Refuses, _Crashes], ids=["permanent", "internal"])
async def test_a_batch_the_store_wrote_none_of_says_so(
    store: MessageStore,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
    connector: type,
) -> None:
    caplog.set_level(logging.WARNING, logger=LOGGER)

    async def writes_none(*_a: object, **_kw: object) -> int:
        return 0  # every member already settled, or the fence rolled the batch back

    monkeypatch.setattr(store, "dead_letter_batch", writes_none)
    runner = _batch_runner(store, connector())
    await _run_one_batch(store, runner, [_adt(n) for n in (1, 2)])

    lines = [
        r.getMessage()
        for r in caplog.records
        if r.name == LOGGER and "a batch of 2" in r.getMessage()
    ]
    assert len(lines) == 1, lines
    assert "no member written by this call" in lines[0] and "dead-lettered" not in lines[0]
    _assert_no_token(caplog.records)


async def test_an_internal_error_is_still_named_when_the_dead_letter_write_raises(
    store: MessageStore, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A network store can raise from its commit after the server committed. So an ``Exception``
    from the write says nothing about whether the rows are DEAD. The line names the error class
    and says the outcome is unknown, never that the write failed (the Lander's hold on PR 3454)."""
    caplog.set_level(logging.WARNING, logger=LOGGER)

    async def fails(*_a: object, **_kw: object) -> int:
        raise OSError("synthetic store fault")

    monkeypatch.setattr(store, "dead_letter_batch", fails)
    runner = _batch_runner(store, _Crashes())
    with pytest.raises(OSError):
        await _run_one_batch(store, runner, [_adt(n) for n in (1, 2)])

    lines = [r.getMessage() for r in caplog.records if "the dead-letter write" in r.getMessage()]
    (line,) = lines
    assert "the dead-letter write raised OSError, so its outcome is unknown" in line
    assert "failed" not in line
    assert "RuntimeError" in line and "a batch of 2" in line
    _assert_no_token(caplog.records)


async def test_a_cancelled_batch_dead_letter_write_does_not_say_it_failed(
    store: MessageStore, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A cancellation can land after the write committed, so the rows may already be DEAD and the
    line says the outcome is unknown rather than that the write failed (the Lander's hold on PR
    3454). The cancellation still propagates."""
    caplog.set_level(logging.WARNING, logger=LOGGER)

    async def cancelled(*_a: object, **_kw: object) -> int:
        raise asyncio.CancelledError

    monkeypatch.setattr(store, "dead_letter_batch", cancelled)
    runner = _batch_runner(store, _Crashes())
    with pytest.raises(asyncio.CancelledError):
        await _run_one_batch(store, runner, [_adt(n) for n in (1, 2)])

    lines = [r.getMessage() for r in caplog.records if "the dead-letter write" in r.getMessage()]
    (line,) = lines
    assert "the dead-letter write raised CancelledError, so its outcome is unknown" in line
    assert "failed" not in line
    assert "RuntimeError" in line and "a batch of 2" in line
    _assert_no_token(caplog.records)


@pytest.mark.parametrize(
    ("raised", "wording"),
    [
        (OSError, "the dead-letter write raised OSError, so its outcome is unknown"),
        (asyncio.CancelledError, "the dead-letter write raised CancelledError, so its outcome"),
    ],
    ids=["exception", "cancelled"],
)
async def test_the_single_row_dead_letter_write_line_words_how_it_raised(
    store: MessageStore,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
    raised: type[BaseException],
    wording: str,
) -> None:
    caplog.set_level(logging.WARNING, logger=LOGGER)

    async def raises(*_a: object, **_kw: object) -> bool:
        raise raised()  # a fresh instance per run, so no traceback outlives the test

    monkeypatch.setattr(store, "dead_letter_now", raises)
    body = _adt(1)
    await store.enqueue_message(channel_id="c1", raw=body, deliveries=[(OUT, body)], now=100.0)
    item = await store.claim_next_fifo(OUT, now=200.0)
    assert item is not None
    runner = RegistryRunner(
        Registry(), store, poll_interval=0.02, egress=EgressSettings(deny_by_default=False)
    )
    runner._destinations[OUT] = cast(DestinationConnector, _Crashes())
    runner._retry[OUT] = RetryPolicy()
    runner._simulate[OUT] = False
    with pytest.raises(raised):
        await runner._process_delivery_item(OUT, item)

    lines = [r.getMessage() for r in caplog.records if "the dead-letter write" in r.getMessage()]
    (line,) = lines
    assert wording in line and "RuntimeError" in line and item.id in line
    assert "failed" not in line
    _assert_no_token(caplog.records)
