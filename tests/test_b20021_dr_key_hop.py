# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""DR backup key resolution and failure records (vault BACKLOG #5886, #5887, #5888).

* #5888: ``run_restore_verify`` and a backup pass resolve the store key off the event loop for the
  providers that read no key file and write no custody, so a key service that does not answer
  neither stalls the loop nor keeps a caller's timeout from firing.
* #5886: a key that will not resolve, or a store key that is not base64, reaches the caller as the
  typed error its key handling already reports, through the new hop too.
* #5887: a failed backup's audit row records a staging leftover whole in its own field, and its
  ``error`` keeps the ``.part`` name and the cause.

Synthetic settings and keys only; no real key service is dialled."""

from __future__ import annotations

import asyncio
import gc
import json
import sqlite3
import threading
import time
import weakref
from pathlib import Path
from typing import Any, cast

import pytest

from messagefoundry.config.settings import BackupSettings, StoreSettings
from messagefoundry.pipeline import dr_backup
from messagefoundry.pipeline.dr_backup import BackupError, BackupRunner
from messagefoundry.store import base as store_base
from messagefoundry.store.base import StoreCipherConfigError
from messagefoundry.store.keyprovider import KeyProviderError

#: How long a blocked fake provider stays blocked from its entry before it gives up by itself, so
#: a run of the old code ends instead of hanging the suite. It is a cap, not the bound a passing
#: hop is held to: that is _LOOP_TURN. The off-loop tests release the provider once the caller has
#: given up, so they never wait it out; the control that holds the loop waits it out by design.
_BLOCK = 2.0

#: How soon after the call starts the loop must run the provider's callback: as strict as
#: origin/main's one-second bound on the whole give-up, which this span is part of.
_LOOP_TURN = 1.0


class _SlowKeys:
    """A key resolve that blocks until released, or until _BLOCK passes from its entry, and
    records its thread. Build it inside the running loop that will run the hop.

    While blocked it schedules a callback on the loop and records when the loop ran it, which the
    check holds to _LOOP_TURN from the call's start, and whether the cap ran out first. On the
    loop's own thread it returns at once, since the loop could not run anything while it waited.
    ``left`` is set before the answer is returned, so a check reads it gone from the moment a
    resolve held on the loop could hand control back to it."""

    def __init__(self, answer: object) -> None:
        self.release = threading.Event()
        self.entered = threading.Event()
        self.loop_ran = threading.Event()
        self.loop_ran_at = 0.0
        # Set when the cap ran out before the loop ran the callback: the callback can still run
        # later, once the loop is free, so ``loop_ran`` alone cannot say it ran in time.
        self.missed_the_loop = threading.Event()
        self.left = threading.Event()
        self.threads: list[threading.Thread] = []
        self._answer = answer
        self._loop = asyncio.get_running_loop()
        self._loop_thread = threading.current_thread()

    def _ran(self) -> None:
        self.loop_ran_at = time.monotonic()
        self.loop_ran.set()

    def __call__(self, *_a: object, **_kw: object) -> Any:
        self.threads.append(threading.current_thread())
        self.entered.set()
        try:
            if threading.current_thread() is not self._loop_thread:
                deadline = time.monotonic() + _BLOCK
                self._loop.call_soon_threadsafe(self._ran)
                if self.loop_ran.wait(max(0.0, deadline - time.monotonic())):
                    self.release.wait(max(0.0, deadline - time.monotonic()))
                else:
                    self.missed_the_loop.set()
        finally:
            self.left.set()
        return self._answer


def _fail_unless_blocked(slow: _SlowKeys, *, given_up: bool) -> None:
    """Fail, naming the cause, unless ``slow`` is still inside its provider."""
    # One read of each event, in this order, so a provider entering between two reads of
    # ``entered`` is not taken for one that entered and left.
    left = slow.left.is_set()
    entered = slow.entered.is_set()
    if entered and not left:
        return
    when = "once the caller had given up" if given_up else "as the loop woke on its entry"
    if not entered:
        pytest.fail(f"the key provider was not entered within {_BLOCK}s of the start")
    if slow.threads[0] is threading.current_thread():
        why = "the key resolved on the event loop's own thread"
    elif slow.missed_the_loop.is_set():
        why = (
            f"the loop did not run the provider's callback within {_BLOCK}s of its entry: the "
            "hop held the loop while the provider was blocked, or the runner stalled it that long"
        )
    elif given_up:
        why = (
            "the provider answered after the loop ran, before the give-up was done: the give-up "
            f"waited for it, or the loop was held until {_BLOCK}s from its entry"
        )
    else:
        why = f"the provider answered before the loop woke, {_BLOCK}s after its entry"
    pytest.fail(f"the key provider was no longer blocked {when}: {why}")


def _fail_unless_the_loop_turned(slow: _SlowKeys, start: float) -> None:
    """Fail unless the loop ran ``slow``'s callback within _LOOP_TURN of the call's start."""
    if not slow.loop_ran.is_set():
        pytest.fail("the loop had not run the provider's callback by the time the caller gave up")
    took = slow.loop_ran_at - start
    if took > _LOOP_TURN:
        pytest.fail(
            f"the loop ran the provider's callback {took:.2f}s after the call started, past "
            f"{_LOOP_TURN}s: the hop held the loop, before or while the provider was blocked"
        )


async def _give_up_once_entered(
    call: Any, entered: threading.Event, slow: _SlowKeys | None = None
) -> BaseException:
    """Run ``call`` and cancel it, as a caller's timeout would, once the resolve has entered its
    provider, and return the error the cancel raised. Waiting for the entry, not a fixed timeout,
    keeps a thread that a slow runner starts late from being cancelled before it runs. A call
    that ends before the entry is awaited, so what it raised is what the test reports.

    With ``slow``, which is released only after this returns, the provider must still be blocked
    as the loop wakes on the entry, and again once the give-up is done: the loop ran while the
    provider was blocked, and the caller gave up before the provider answered. The loop must also
    have run the provider's callback within ``_LOOP_TURN`` of the call's start, so a hop that
    holds the loop for that long, before or after it starts the resolve, fails; a shorter hold
    passes. That is as strict as origin/main's bound on the seconds the whole give-up took. These
    replaced a count of a ticker task's ticks, which read 0 on a loaded runner when the cancel
    landed before the ticker's first tick, though the resolve was off the loop (vault BACKLOG
    #8639)."""
    start = time.monotonic()
    task = asyncio.ensure_future(call)
    try:
        while not entered.is_set() and not task.done() and time.monotonic() - start < _BLOCK:
            await asyncio.sleep(0.01)
        if not entered.is_set() and task.done():
            await task
            pytest.fail("the call finished without entering the key provider")
        if slow is not None:
            _fail_unless_blocked(slow, given_up=False)
        task.cancel()
        with pytest.raises(asyncio.CancelledError) as caught:
            await task
        if slow is not None:
            _fail_unless_blocked(slow, given_up=True)
            _fail_unless_the_loop_turned(slow, start)
    finally:
        # Reap the task on a failed check too, so nothing it raised is left unretrieved.
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
    return caught.value


async def _gives_up_while_the_loop_runs(call: Any, slow: _SlowKeys) -> None:
    """The caller gives up before ``slow`` answers, the loop runs promptly while ``slow`` is
    blocked, and ``slow`` ran in a daemon thread of its own."""
    try:
        await _give_up_once_entered(call, slow.entered, slow)
    finally:
        slow.release.set()
    assert slow.threads[0] is not threading.main_thread()
    assert slow.threads[0].daemon


async def test_the_off_loop_check_fails_a_resolve_held_on_the_loop(tmp_path: Path) -> None:
    """A negative control for the first read: the production hop with a key kept on the loop
    (``host``) fails it rather than passing."""
    slow = _SlowKeys([])
    settings = StoreSettings(path=str(tmp_path / "msg.db"), key_provider="host")
    try:
        with pytest.raises(
            pytest.fail.Exception, match="as the loop woke on its entry: the key resolved"
        ):
            await _give_up_once_entered(
                dr_backup._resolve_off_loop(settings, slow), slow.entered, slow
            )
    finally:
        slow.release.set()


async def test_the_off_loop_check_fails_a_hop_that_holds_the_loop() -> None:
    """A negative control for the first read: a resolve in a thread of its own, which the hop
    then waits for synchronously, holding the loop, fails it rather than passing. It takes
    ``_BLOCK``, the provider's cap."""
    slow = _SlowKeys([])

    async def holds_the_loop() -> None:
        thread = threading.Thread(target=slow, daemon=True)
        thread.start()
        thread.join(2 * _BLOCK)
        await asyncio.sleep(0)

    try:
        with pytest.raises(
            pytest.fail.Exception, match="as the loop woke on its entry: the loop did not run"
        ):
            await _give_up_once_entered(holds_the_loop(), slow.entered, slow)
    finally:
        slow.release.set()


async def test_the_off_loop_check_fails_a_hop_that_holds_the_loop_past_the_bound() -> None:
    """A negative control for the bound: a resolve in a thread of its own, after which the hop
    holds the loop a little past ``_LOOP_TURN`` but inside the provider's cap, fails it rather
    than passing."""
    slow = _SlowKeys([])

    async def holds_the_loop_briefly() -> None:
        threading.Thread(target=slow, daemon=True).start()
        time.sleep(_LOOP_TURN + 0.2)
        await asyncio.sleep(_BLOCK)

    try:
        with pytest.raises(pytest.fail.Exception, match="callback .* after the call started"):
            await _give_up_once_entered(holds_the_loop_briefly(), slow.entered, slow)
    finally:
        slow.release.set()


async def test_the_off_loop_check_fails_a_give_up_that_waits_for_the_provider(
    tmp_path: Path,
) -> None:
    """A negative control for the second read: a hop off the loop whose give-up waits for the
    provider to answer fails it rather than passing."""
    slow = _SlowKeys([])
    settings = StoreSettings(path=str(tmp_path / "msg.db"), key_provider="vault")

    async def waits_on_cancel() -> object:
        try:
            return await dr_backup._resolve_off_loop(settings, slow)
        except asyncio.CancelledError:
            slow.release.set()
            while not slow.left.is_set():
                await asyncio.sleep(0.01)
            raise

    try:
        with pytest.raises(
            pytest.fail.Exception, match="once the caller had given up: the provider"
        ):
            await _give_up_once_entered(waits_on_cancel(), slow.entered, slow)
    finally:
        slow.release.set()


async def test_a_call_that_fails_before_the_entry_reports_its_own_error() -> None:
    """What a hop raises before it reaches the provider is the test's failure, not a report that
    the provider was never entered."""
    slow = _SlowKeys([])

    async def fails_first() -> None:
        raise KeyProviderError("synthetic failure before the key provider")

    with pytest.raises(KeyProviderError, match="synthetic failure before"):
        await _give_up_once_entered(fails_first(), slow.entered, slow)


async def test_restore_verify_resolves_a_slow_key_off_the_loop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The DR takeover's timeout fires on a key service that does not answer, and the loop keeps
    running meanwhile. On origin/main the resolve ran on the loop, so neither held."""
    slow = _SlowKeys([])
    monkeypatch.setattr(dr_backup, "resolve_decrypt_keys", slow)
    monkeypatch.setattr(
        dr_backup, "_verify_archive_blocking", lambda **_kw: dr_backup.VerifyResult("PASS")
    )
    settings = StoreSettings(path=str(tmp_path / "msg.db"), key_provider="vault")
    await _gives_up_while_the_loop_runs(
        dr_backup.run_restore_verify(str(tmp_path / "a.mfbak"), store_settings=settings), slow
    )


async def test_a_backup_pass_resolves_a_slow_key_off_the_loop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A scheduled backup on a key service that does not answer stalls that pass, not the engine."""
    slow = _SlowKeys(None)
    monkeypatch.setattr(dr_backup, "resolve_active_key", slow)
    runner = BackupRunner(
        cast(Any, None),
        BackupSettings(enabled=True, destination=str(tmp_path / "dest")),
        store_settings=StoreSettings(path=str(tmp_path / "msg.db"), key_provider="env"),
        config_dir=None,
        instance="dev",
    )
    await _gives_up_while_the_loop_runs(runner._do_backup(1.0), slow)


@pytest.mark.parametrize(
    ("settings", "off_loop"),
    [
        ({"key_provider": "vault"}, True),
        ({"key_provider": "env"}, True),
        ({"key_provider": "auto"}, True),
        ({"key_provider": "dpapi"}, True),
        # A key file's read runs its once-per-process access check; a thread left behind would hold it.
        ({"key_provider": "auto", "encryption_key_file": "s.key"}, False),
        ({"key_provider": "dpapi", "encryption_key_file": "s.key"}, False),
        # Any key file set keeps it on the loop, even one `auto` would not load beside an env key.
        ({"key_provider": "auto", "encryption_key": "k", "encryption_key_file": "s.key"}, False),
        # The host resolve can convert and delete a custody handoff.
        ({"key_provider": "host"}, False),
        # `vault` and `env` load no key file, so one set beside them does not keep them on the loop.
        ({"key_provider": "vault", "encryption_key_file": "s.key"}, True),
        ({"key_provider": "env", "encryption_key": "k", "encryption_key_file": "s.key"}, True),
    ],
)
def test_which_key_resolves_leave_the_loop(
    tmp_path: Path, settings: dict[str, str], off_loop: bool
) -> None:
    store = StoreSettings(path=str(tmp_path / "msg.db"), **settings)  # type: ignore[arg-type]
    assert dr_backup._key_resolves_off_loop(store) is off_loop


def test_every_known_key_provider_is_classified() -> None:
    """A provider added to the key seam is placed by a person: off the loop, off it without a key
    file, or kept on it (``host``)."""
    from messagefoundry.store.keyprovider import KNOWN_PROVIDERS

    classified = (
        *dr_backup._OFF_LOOP_KEY_PROVIDERS,
        *dr_backup._OFF_LOOP_WITHOUT_A_KEY_FILE,
        "host",
    )
    assert sorted(KNOWN_PROVIDERS) == sorted(classified)


async def test_a_key_kept_on_the_loop_resolves_in_the_callers_thread(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[threading.Thread] = []

    def _keys(*_a: object, **_kw: object) -> list[str]:
        seen.append(threading.current_thread())
        return []

    monkeypatch.setattr(dr_backup, "resolve_decrypt_keys", _keys)
    monkeypatch.setattr(
        dr_backup, "_verify_archive_blocking", lambda **_kw: dr_backup.VerifyResult("PASS")
    )
    settings = StoreSettings(path=str(tmp_path / "msg.db"), key_provider="host")
    result = await dr_backup.run_restore_verify(str(tmp_path / "a.mfbak"), store_settings=settings)
    assert result.ok
    assert seen == [threading.current_thread()]


# --- #5886: key errors stay typed, through the hop too -------------------------------------------


async def test_a_store_key_that_is_not_base64_is_a_store_cipher_config_error(
    tmp_path: Path,
) -> None:
    """Not a raw ``binascii.Error``: the type the restore-verify and restore commands report as
    could not start (BACKLOG #3471, #4878)."""
    settings = StoreSettings(
        path=str(tmp_path / "msg.db"), key_provider="env", encryption_key="not base64 at all!"
    )
    with pytest.raises(StoreCipherConfigError) as caught:
        await dr_backup.run_restore_verify(str(tmp_path / "a.mfbak"), store_settings=settings)
    assert caught.value.__cause__ is None and caught.value.__context__ is None
    with pytest.raises(StoreCipherConfigError):
        await dr_backup.run_restore(
            str(tmp_path / "a.mfbak"),
            dest_store_path=tmp_path / "restored.db",
            store_settings=settings,
        )


async def test_a_provider_that_raises_is_a_key_provider_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An untyped failure inside a provider is replaced at the key seam, so neither entry point
    lets a raw exception out."""

    def _broken(*_a: object, **_kw: object) -> object:
        raise RuntimeError("synthetic provider failure")

    monkeypatch.setattr(store_base, "resolve_key_provider", _broken)
    settings = StoreSettings(path=str(tmp_path / "msg.db"), key_provider="vault")
    with pytest.raises(KeyProviderError):
        await dr_backup.run_restore_verify(str(tmp_path / "a.mfbak"), store_settings=settings)
    with pytest.raises(KeyProviderError):
        await dr_backup.run_restore(
            str(tmp_path / "a.mfbak"),
            dest_store_path=tmp_path / "restored.db",
            store_settings=settings,
        )


async def test_a_backup_pass_reports_a_bad_store_key_as_a_backup_error(tmp_path: Path) -> None:
    recorded: list[dict[str, object]] = []

    class _Store:
        async def record_audit(self, _action: str, *, detail: str, **_kw: object) -> None:
            recorded.append(json.loads(detail))

    runner = BackupRunner(
        cast(Any, _Store()),
        BackupSettings(enabled=True, destination=str(tmp_path / "dest")),
        store_settings=StoreSettings(
            path=str(tmp_path / "msg.db"), key_provider="env", encryption_key="not base64!"
        ),
        config_dir=None,
        instance="dev",
    )
    with pytest.raises(BackupError):
        await runner.run_once(now=1.0)
    assert [r["outcome"] for r in recorded] == ["error"]


# --- #5887: the leftover is a field of the failure record ----------------------------------------


async def test_a_failed_backups_record_keeps_the_leftover_the_part_name_and_the_cause(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The leftover led the message, so the 200-character cut of the row's ``error`` dropped the
    ``.part`` name and the cause on origin/main. It is now a field of its own, whole."""
    leftover = "staging directory mefor-verify-leftover7 could not be removed " + "z" * 150

    def _faulted_verify(**_kw: object) -> object:
        exc = sqlite3.OperationalError("disk I/O error")
        exc.sqlite_errorcode = sqlite3.SQLITE_IOERR
        dr_backup._note_leftover(exc, leftover)
        raise exc

    recorded: list[dict[str, object]] = []

    class _Store:
        async def record_audit(self, _action: str, *, detail: str, **_kw: object) -> None:
            recorded.append(json.loads(detail))

    monkeypatch.setattr(dr_backup, "_verify_archive_blocking", _faulted_verify)
    runner = BackupRunner(
        cast(Any, _Store()),
        BackupSettings(enabled=True, destination=str(tmp_path / "dest"), verify_after_backup=True),
        store_settings=StoreSettings(path=str(tmp_path / "msg.db")),
        config_dir=None,
        instance="dev",
    )
    name = "mefor-backup-dev-20261128T000000Z.mfbak"
    with pytest.raises(BackupError) as caught:
        await runner._verify_and_publish(
            tmp_path / f"{name}.part",
            tmp_path / name,
            key=None,
            staging_root=tmp_path,
            secure=False,
        )
    # The message an alert carries still leads with the leftover.
    assert str(caught.value).startswith(leftover)
    await runner._record_failure(caught.value.kind, caught.value, 1.0)
    (detail,) = recorded
    assert detail["staging_leftover"] == leftover
    error = str(detail["error"])
    assert f"{name}.part" in error and "disk I/O error" in error
    assert leftover not in error


async def test_a_verify_fail_with_a_leftover_records_it_as_a_field(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The verify's own leftover ends its reason; the failure row takes it as a field and keeps
    the kept-for-diagnosis name inside the cut of ``error``."""
    leftover = (
        "the plaintext staging directory mefor-verify-left9 could not be removed " + "q" * 150
    )
    monkeypatch.setattr(
        dr_backup,
        "_verify_archive_blocking",
        lambda **_kw: dr_backup.VerifyResult(
            "FAIL", reason=f"the archive verified, but {leftover}", staging_leftover=leftover
        ),
    )
    recorded: list[dict[str, object]] = []

    class _Store:
        async def record_audit(self, _action: str, *, detail: str, **_kw: object) -> None:
            recorded.append(json.loads(detail))

    runner = BackupRunner(
        cast(Any, _Store()),
        BackupSettings(enabled=True, destination=str(tmp_path / "dest"), verify_after_backup=True),
        store_settings=StoreSettings(path=str(tmp_path / "msg.db")),
        config_dir=None,
        instance="dev",
    )
    name = "mefor-backup-dev-20261128T000000Z.mfbak"
    (tmp_path / f"{name}.part").write_bytes(b"synthetic")
    with pytest.raises(BackupError) as caught:
        await runner._verify_and_publish(
            tmp_path / f"{name}.part",
            tmp_path / name,
            key=None,
            staging_root=tmp_path,
            secure=False,
        )
    assert str(caught.value).startswith(leftover)
    assert str(caught.value).count(leftover) == 1
    await runner._record_failure(caught.value.kind, caught.value, 1.0)
    (detail,) = recorded
    assert detail["staging_leftover"] == leftover
    error = str(detail["error"])
    assert "kept for diagnosis" in error and leftover not in error


async def test_an_unexpected_error_with_a_leftover_note_records_and_alerts_it(
    tmp_path: Path,
) -> None:
    leftover = "the plaintext staging directory mefor-backup-left3 could not be removed"
    recorded: list[dict[str, object]] = []
    alerts: list[str | None] = []

    class _Store:
        async def record_audit(self, _action: str, *, detail: str, **_kw: object) -> None:
            recorded.append(json.loads(detail))

    class _Sink:
        def backup_failed(self, _name: str, *, kind: str, detail: str | None = None) -> None:
            alerts.append(detail)

    runner = BackupRunner(
        cast(Any, _Store()),
        BackupSettings(enabled=True, destination=str(tmp_path / "dest")),
        store_settings=StoreSettings(path=str(tmp_path / "msg.db")),
        config_dir=None,
        instance="dev",
        alert_sink=cast(Any, _Sink()),
    )
    exc = sqlite3.OperationalError("disk I/O error")
    exc.add_note("a note another module added, not a leftover")
    dr_backup._note_leftover(exc, leftover)
    await runner._record_failure("backup", exc, 1.0)
    (detail,) = recorded
    # Only the note this module recorded as a leftover is read as one.
    assert detail["staging_leftover"] == leftover
    assert alerts and str(alerts[0]).startswith(leftover)


def test_a_note_another_module_added_is_not_a_leftover() -> None:
    exc = RuntimeError("synthetic")
    exc.add_note("a note another module added, not a leftover")
    assert dr_backup._notes_leftover(exc) is None


async def test_a_refusal_after_a_failed_thread_start_carries_no_chain(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With no thread to be had the key resolves on the loop, and a key refusal there carries no
    cause and no context of the failed start, as on the threaded path (BACKLOG #3471)."""

    class _NoThread(threading.Thread):
        def start(self) -> None:
            raise RuntimeError("can't start new thread")

    monkeypatch.setattr(threading, "Thread", _NoThread)
    settings = StoreSettings(
        path=str(tmp_path / "msg.db"), key_provider="env", encryption_key="not base64 at all!"
    )
    with pytest.raises(StoreCipherConfigError) as caught:
        await dr_backup.run_restore_verify(str(tmp_path / "a.mfbak"), store_settings=settings)
    assert caught.value.__cause__ is None and caught.value.__context__ is None


class _Keys(list[bytes]):
    """A synthetic keyring a weak reference can watch."""


async def test_a_key_that_lands_after_the_timeout_is_not_kept(tmp_path: Path) -> None:
    """The key a provider answers after the caller gave up is not reachable from the error the
    give-up raised, which keeps the waiting frame, once the resolve's thread has ended."""
    release = threading.Event()
    made: list[weakref.ref[_Keys]] = []
    threads: list[threading.Thread] = []

    entered = threading.Event()

    def resolve() -> _Keys:
        threads.append(threading.current_thread())
        entered.set()
        release.wait(_BLOCK)
        keys = _Keys([b"\x01" * 32])
        made.append(weakref.ref(keys))
        return keys

    settings = StoreSettings(path=str(tmp_path / "msg.db"), key_provider="vault")
    try:
        error = await _give_up_once_entered(dr_backup._resolve_off_loop(settings, resolve), entered)
    finally:
        release.set()
    threads[0].join(_BLOCK)
    assert not threads[0].is_alive()
    gc.collect()
    # The error still holds the frame that waited; the key must not ride on it.
    assert error.__traceback__ is not None
    assert made and made[0]() is None
