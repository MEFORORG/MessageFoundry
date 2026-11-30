# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The store Transit cipher renews the one Vault token it holds (BACKLOG #5609).

The cipher read its token once, at build, and never renewed it, so a TTL or periodic token lapsed
and every Transit call failed from then on. The cipher now renews that token on a daemon thread of
its own, at half its TTL, through a client built the same way as every other; a failed renewal is
a log line by type, and never gates a call. A token renewal cannot keep alive gets one WARNING at
start, and ``check-privileges`` names it and asks for ``renew-self``.

Synthetic data only: the token, key names and times are made up.
"""

from __future__ import annotations

import gc
import logging
import threading
import time
import weakref
from collections.abc import Callable, Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from messagefoundry.config.settings import StoreSettings
from messagefoundry.privilege_check import (
    HopState,
    VaultConsumer,
    vault_hop,
    vault_preflight_outcome,
)
from messagefoundry.privilege_probes import VaultTokenReading
from messagefoundry.store import crypto_transit
from messagefoundry.store.crypto_transit import build_transit_cipher
from messagefoundry.store.privilege import PreflightOutcome
from tests._vault_hop_env import STORE, SYNTHETIC_VAULT_TOKEN, supply_vault_hop
from tests.test_crypto_transit import _KEY_NAME, _FakeClient, _FakeTransit

_THREAD = "mefor-transit-token-renewal"
#: Text a failing Vault reply could carry, which no log line may repeat.
_BODY = "permission denied: synthetic-secret-reply-body"


class _FakeToken:
    """hvac's ``auth.token`` for one shared synthetic token: lookup-self answers ``data``, and
    renew-self records the thread and token it ran with, then answers ``lease`` or raises ``fail``."""

    def __init__(self, data: dict[str, Any], *, lease: int = 2, renewable: bool = True) -> None:
        self.data = data
        self.lease = lease
        self.renewable = renewable
        self.fail: Exception | None = None
        self.renewals: list[tuple[int, str]] = []
        self.renewed = threading.Event()

    def lookup_self(self) -> dict[str, Any]:
        return {"data": dict(self.data)}

    def renew_for(self, token: str) -> dict[str, Any]:
        self.renewals.append((threading.get_ident(), token))
        self.renewed.set()
        if self.fail is not None:
            raise self.fail
        return {"auth": {"lease_duration": self.lease, "renewable": self.renewable}}


class _TokenApi:
    """``client.auth.token`` for a client built with ``token``."""

    def __init__(self, fake: _FakeToken, token: str) -> None:
        self._fake = fake
        self._token = token

    def lookup_self(self) -> dict[str, Any]:
        return self._fake.lookup_self()

    def renew_self(self) -> dict[str, Any]:
        return self._fake.renew_for(self._token)


class _Client(_FakeClient):
    def __init__(self, transit: _FakeTransit, fake: _FakeToken, token: str) -> None:
        super().__init__(transit)
        self.auth = SimpleNamespace(token=_TokenApi(fake, token))


def _use(monkeypatch: pytest.MonkeyPatch, fake: _FakeToken) -> list[str]:
    """Build every client from ``fake``; returns the token each build was handed."""
    supply_vault_hop(monkeypatch, STORE)
    monkeypatch.setenv("MEFOR_STORE_TRANSIT_KEY", _KEY_NAME)
    transit = _FakeTransit()
    tokens: list[str] = []

    def build(addr: str, token: str, **_: Any) -> _Client:
        tokens.append(token)
        return _Client(transit, fake, token)

    monkeypatch.setattr(crypto_transit, "_build_client", build)
    return tokens


def _renewal_threads() -> list[threading.Thread]:
    return [t for t in threading.enumerate() if t.name == _THREAD and t.is_alive()]


def _wait_until(done: Callable[[], object], what: str) -> None:
    """Poll ``done`` for up to 5 seconds, failing with ``what`` if it never holds."""
    deadline = time.monotonic() + 5
    while not done():
        assert time.monotonic() < deadline, what
        time.sleep(0.02)


@pytest.fixture(autouse=True)
def _no_leftover_threads(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    # The lapse and renewal warnings are hourly per process; each test starts with none logged.
    monkeypatch.setattr(crypto_transit, "_logged_at", {})
    yield
    gc.collect()
    _wait_until(lambda: not _renewal_threads(), "a renewal thread outlived its test")


def _renewable(ttl: int = 2, **extra: Any) -> dict[str, Any]:
    return {"ttl": ttl, "renewable": True, "explicit_max_ttl": 0, **extra}


def test_a_renewable_ttl_token_is_renewed_before_it_lapses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Red on origin/main: nothing ever calls renew-self, so a 4-second token lapses unrenewed.
    The first renewal is due at 2 seconds, which leaves 2 seconds of margin on a slow runner."""
    fake = _FakeToken(_renewable(ttl=4))
    tokens = _use(monkeypatch, fake)
    started = time.monotonic()
    cipher = build_transit_cipher(StoreSettings())
    assert fake.renewed.wait(8), "the token was never renewed"
    assert time.monotonic() - started < 4, "the renewal came after the TTL had run out"
    thread, token = fake.renewals[0]
    assert thread != threading.get_ident()  # its own thread, never the caller's
    # The one token the hop read at build, through the same builder; never re-read.
    assert token == SYNTHETIC_VAULT_TOKEN
    assert set(tokens) == {SYNTHETIC_VAULT_TOKEN}
    cipher.close_connections()


class _Clock:
    def __init__(self) -> None:
        self.now = 1000.0


class _Stop:
    """A stand-in for the thread's event: each wait advances the fake clock by its timeout and
    records it, and the run stops after ``rounds`` waits."""

    def __init__(self, clock: _Clock, rounds: int) -> None:
        self.clock = clock
        self.rounds = rounds
        self.waits: list[float] = []

    def wait(self, timeout: float) -> bool:
        self.waits.append(timeout)
        self.clock.now += timeout
        return len(self.waits) > self.rounds


def _renewal(fake: _FakeToken, ttl: int, clock: _Clock) -> Any:
    transit = _FakeTransit()
    return crypto_transit._TokenRenewal(
        lambda: _Client(transit, fake, SYNTHETIC_VAULT_TOKEN), ttl, clock=lambda: clock.now
    )


def test_renewal_runs_at_half_the_ttl_vault_gives() -> None:
    """Red on origin/main: there is no renewal to schedule."""
    clock = _Clock()
    fake = _FakeToken(_renewable(ttl=100), lease=60)
    stop = _Stop(clock, rounds=3)
    _renewal(fake, 100, clock)._run(stop)
    # The first renewal at half the TTL read at build, each later one at half the lease Vault gave.
    assert stop.waits[:3] == [50.0, 30.0, 30.0]
    assert len(fake.renewals) == 3


def test_a_very_long_ttl_waits_no_longer_than_the_event_takes() -> None:
    """A 200-day TTL: half of it is past ``threading.TIMEOUT_MAX`` on Windows, where the wait
    would raise and end the thread."""
    clock = _Clock()
    stop = _Stop(clock, rounds=0)
    _renewal(_FakeToken(_renewable()), 200 * 86400, clock)._run(stop)
    assert stop.waits == [min(100 * 86400, threading.TIMEOUT_MAX)]


def test_a_failed_renewal_retries_below_the_ttl_left() -> None:
    """Red on origin/main: there is no renewal to retry. Each retry wait stays under the TTL left
    by the clock, so the token gets several tries before it could lapse."""
    clock = _Clock()
    fake = _FakeToken(_renewable(ttl=40))
    fake.fail = ConnectionError(_BODY)
    stop = _Stop(clock, rounds=6)
    _renewal(fake, 40, clock)._run(stop)
    expires, now = 1040.0, 1000.0
    for wait in stop.waits[:6]:
        left = expires - now
        # Never past half the TTL left, unless that is under the one-second floor.
        assert wait <= max(left / 2, crypto_transit._RENEW_MIN_WAIT_S), stop.waits
        now += wait
    assert stop.waits[:2] == [20.0, 5.0]  # half the TTL, then the first backoff
    assert len(fake.renewals) == 6 and now < expires  # six tries, all inside the 40 seconds


def test_a_lapsed_token_retries_at_the_backoff_not_the_floor() -> None:
    """Once the clock says the TTL is gone, a retry waits the backoff rather than spin at the
    one-second floor and flood the log."""
    clock = _Clock()
    fake = _FakeToken(_renewable(ttl=2))
    fake.fail = ConnectionError(_BODY)
    stop = _Stop(clock, rounds=8)
    _renewal(fake, 2, clock)._run(stop)
    assert stop.waits[-1] >= crypto_transit._RENEW_RETRY_FIRST_S
    assert max(stop.waits) <= crypto_transit._RENEW_RETRY_MAX_S


def test_close_stops_the_renewal_thread_and_a_later_call_restarts_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Red on origin/main: no renewal thread is ever started."""
    fake = _FakeToken(_renewable(ttl=600))
    _use(monkeypatch, fake)
    cipher = build_transit_cipher(StoreSettings())
    assert len(_renewal_threads()) == 1
    cipher.close_connections()
    assert _renewal_threads() == []  # joined within the bound
    # The cipher stays usable after a store that holds it closes, so its renewal comes back.
    stored = cipher.encrypt("synthetic", aad=b"cell")
    assert cipher.decrypt(stored, aad=b"cell") == "synthetic"
    assert len(_renewal_threads()) == 1
    cipher.close_connections()
    assert _renewal_threads() == []


def test_the_renewal_thread_does_not_keep_the_cipher_alive(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A cipher nothing holds is collected, as a DR backup pass's is, and its thread then ends."""
    fake = _FakeToken(_renewable(ttl=600))
    _use(monkeypatch, fake)
    cipher = build_transit_cipher(StoreSettings())
    assert len(_renewal_threads()) == 1
    ref = weakref.ref(cipher)
    del cipher
    gc.collect()
    assert ref() is None
    _wait_until(lambda: not _renewal_threads(), "the collected cipher's thread kept running")


def test_a_failed_renewal_logs_its_type_only_and_refuses_no_call(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Red on origin/main: nothing renews, so nothing is logged. Neither the token nor the reply
    text reaches the log, and the cipher still serves calls."""
    fake = _FakeToken(_renewable(ttl=2))
    fake.fail = PermissionError(f"{_BODY} {SYNTHETIC_VAULT_TOKEN}")
    _use(monkeypatch, fake)
    caplog.set_level(logging.WARNING, logger=crypto_transit.log.name)
    cipher = build_transit_cipher(StoreSettings())
    assert fake.renewed.wait(5)
    _wait_until(
        lambda: any("could not renew" in r.getMessage() for r in caplog.records),
        "the failed renewal was not logged",
    )
    lines = [r.getMessage() for r in caplog.records]
    assert any("PermissionError" in line for line in lines)
    for line in lines:
        assert SYNTHETIC_VAULT_TOKEN not in line
        assert _BODY not in line
    stored = cipher.encrypt("synthetic", aad=b"cell")
    assert cipher.decrypt(stored, aad=b"cell") == "synthetic"
    cipher.close_connections()


def _lapse_lines(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [
        r.getMessage()
        for r in caplog.records
        if r.levelno == logging.WARNING and "store Vault token" in r.getMessage()
    ]


def test_a_non_renewable_ttl_token_warns_once_naming_its_lapse_and_starts_no_thread(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Red on origin/main: no WARNING. Not a refusal: the cipher still builds and serves."""
    fake = _FakeToken(
        {"ttl": 3600, "renewable": False, "expire_time": "2026-11-29T15:00:00.123456789Z"}
    )
    _use(monkeypatch, fake)
    caplog.set_level(logging.WARNING, logger=crypto_transit.log.name)
    cipher = build_transit_cipher(StoreSettings())
    lines = _lapse_lines(caplog)
    assert len(lines) == 1
    assert "not renewable" in lines[0] and "29 Nov 2026 15:00:00 +0000" in lines[0]
    assert SYNTHETIC_VAULT_TOKEN not in lines[0]
    assert _renewal_threads() == []
    assert cipher.decrypt(cipher.encrypt("synthetic", aad=b"c"), aad=b"c") == "synthetic"


def test_a_capped_renewable_token_warns_once_naming_its_cap_and_is_still_renewed(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Red on origin/main: no WARNING and no renewal."""
    fake = _FakeToken(
        _renewable(ttl=600, explicit_max_ttl=86400, issue_time="2026-11-29T10:00:00-06:00")
    )
    _use(monkeypatch, fake)
    caplog.set_level(logging.WARNING, logger=crypto_transit.log.name)
    cipher = build_transit_cipher(StoreSettings())
    lines = _lapse_lines(caplog)
    assert len(lines) == 1
    assert "explicit_max_ttl of 86400 s" in lines[0] and "30 Nov 2026 16:00:00 +0000" in lines[0]
    assert len(_renewal_threads()) == 1
    cipher.close_connections()


def test_a_token_with_no_ttl_gets_no_warning_and_no_thread(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    fake = _FakeToken({"ttl": 0, "renewable": False, "explicit_max_ttl": 0})
    _use(monkeypatch, fake)
    caplog.set_level(logging.WARNING, logger=crypto_transit.log.name)
    build_transit_cipher(StoreSettings())
    assert _lapse_lines(caplog) == []
    assert _renewal_threads() == []


def test_vault_answering_no_further_renewal_ends_the_thread_for_good() -> None:
    clock = _Clock()
    fake = _FakeToken(_renewable(ttl=100), lease=30, renewable=False)
    stop = _Stop(clock, rounds=5)
    renewal = _renewal(fake, 100, clock)
    renewal._run(stop)
    assert len(fake.renewals) == 1
    renewal.start()  # finished: starts nothing
    assert _renewal_threads() == []


def test_a_lease_shorter_than_the_last_warns_of_a_max_ttl_cap(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A role, mount or default max TTL is not in lookup-self: Vault shows it by renewing for
    less each time. Warned once, from Vault's answers rather than this process's clock."""
    clock = _Clock()
    fake = _FakeToken(_renewable(ttl=100), lease=100)
    leases = iter([100, 60, 20])

    def shrinking(token: str) -> dict[str, Any]:
        fake.renewals.append((threading.get_ident(), token))
        return {"auth": {"lease_duration": next(leases), "renewable": True}}

    fake.renew_for = shrinking  # type: ignore[method-assign]
    caplog.set_level(logging.WARNING, logger=crypto_transit.log.name)
    _renewal(fake, 100, clock)._run(_Stop(clock, rounds=3))
    capped = [r.getMessage() for r in caplog.records if "max TTL caps it" in r.getMessage()]
    assert len(capped) == 1 and "for 60 s, less than the 100 s before" in capped[0]


def test_a_thread_that_cannot_start_gates_no_call(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A process out of threads: the build and every call still succeed, with a WARNING."""
    fake = _FakeToken(_renewable(ttl=600))
    _use(monkeypatch, fake)

    def no_thread(self: threading.Thread) -> None:
        raise RuntimeError("can't start new thread")

    monkeypatch.setattr(threading.Thread, "start", no_thread)
    caplog.set_level(logging.WARNING, logger=crypto_transit.log.name)
    cipher = build_transit_cipher(StoreSettings())
    stored = cipher.encrypt("synthetic", aad=b"cell")
    assert cipher.decrypt(stored, aad=b"cell") == "synthetic"
    assert any("RuntimeError" in r.getMessage() for r in caplog.records)
    monkeypatch.undo()


def test_the_finalizer_signal_takes_no_lock() -> None:
    """Collection can run the finalizer on the renewal thread while it holds the lock."""
    clock = _Clock()
    renewal = _renewal(_FakeToken(_renewable()), 100, clock)
    with renewal._lock:
        renewal.signal()  # would deadlock if it took the lock
    assert renewal._stop.is_set()


def test_a_lifetime_past_what_datetime_holds_does_not_refuse_the_build(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = _FakeToken(
        _renewable(ttl=600, explicit_max_ttl=86400, issue_time="9999-12-31T23:00:00Z")
    )
    _use(monkeypatch, fake)
    cipher = build_transit_cipher(StoreSettings())
    cipher.close_connections()
    huge = _FakeToken({"ttl": 10**12, "renewable": False})
    _use(monkeypatch, huge)
    build_transit_cipher(StoreSettings())  # read as unreported: a WARNING, never a refusal


def test_an_unconvertible_expire_time_still_leaves_the_token_renewed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``astimezone`` overflows on an offset time at the end of datetime's range. The time only
    feeds the WARNING, so it is read as absent and the renewal still starts."""
    fake = _FakeToken(_renewable(ttl=600, expire_time="9999-12-31T23:00:00-06:00"))
    _use(monkeypatch, fake)
    cipher = build_transit_cipher(StoreSettings())
    assert len(_renewal_threads()) == 1
    cipher.close_connections()


def test_two_ciphers_over_one_token_both_renew_it_harmlessly(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The double renewal the crypto_transit comment states: two ciphers in one process (the
    engine's store and a DR backup pass) each renew the one token, and neither refuses a call."""
    fake = _FakeToken(_renewable(ttl=2))
    _use(monkeypatch, fake)
    first = build_transit_cipher(StoreSettings())
    second = build_transit_cipher(StoreSettings())
    _wait_until(
        lambda: len({thread for thread, _ in fake.renewals}) >= 2, "both ciphers did not renew"
    )
    assert {token for _, token in fake.renewals} == {SYNTHETIC_VAULT_TOKEN}
    for cipher in (first, second):
        assert cipher.decrypt(cipher.encrypt("synthetic", aad=b"c"), aad=b"c") == "synthetic"
        cipher.close_connections()


# --- check-privileges ---------------------------------------------------------------------------


def test_the_transit_hop_needs_renew_self(monkeypatch: pytest.MonkeyPatch) -> None:
    """Red on origin/main: the capability set has no auth/token path."""
    monkeypatch.setenv("MEFOR_STORE_TRANSIT_KEY", _KEY_NAME)
    needed = crypto_transit.transit_cipher_required_capabilities()
    assert needed["auth/token/renew-self"] == frozenset({"update"})
    # Every hop's probe needs lookup-self; listed here it would read as an over-grant on a token
    # the connector-secret hop shares.
    assert "auth/token/lookup-self" not in needed


def test_the_shipped_transit_grant_reads_clean_under_enforce(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The required set as it ships, each path granted exactly: still clean, so adding renew-self
    makes nothing new refuse or warn."""
    monkeypatch.setenv("MEFOR_STORE_TRANSIT_KEY", _KEY_NAME)
    needed = crypto_transit.transit_cipher_required_capabilities()
    reading = VaultTokenReading(
        looked_up=True,
        policies=("mefor-store",),
        ttl=3600,
        renewable=True,
        explicit_max_ttl=0,
        required=needed,
        capabilities={path: tuple(caps) for path, caps in needed.items()},
    )
    hop = vault_hop(_TRANSIT, reading)
    assert hop.state is HopState.CLEAN, hop.detail
    outcome = vault_preflight_outcome(hop, enforcing=True, over_grant_accepted=False)
    assert outcome is PreflightOutcome.CLEAN


_TRANSIT = VaultConsumer("vault.store", "transit", "store Transit cipher", "minimal")
_KEK = VaultConsumer("vault.store", "kek", "store key provider", "minimal")


def _reading(**token: Any) -> VaultTokenReading:
    path = "auth/token/renew-self"
    return VaultTokenReading(
        looked_up=True,
        policies=("mefor-store",),
        required={path: frozenset({"update"})},
        capabilities={path: ("update",)},
        **token,
    )


@pytest.mark.parametrize(
    ("token", "words"),
    [
        ({"ttl": 3600, "renewable": False, "explicit_max_ttl": 0}, "is not renewable"),
        ({"ttl": 3600, "renewable": True, "explicit_max_ttl": 86400}, "explicit_max_ttl of 86400s"),
    ],
)
@pytest.mark.parametrize("enforcing", [True, False])
def test_check_privileges_names_a_token_renewal_cannot_keep_alive_and_refuses_nothing(
    token: dict[str, Any], words: str, enforcing: bool
) -> None:
    """Red on origin/main: the finding is absent. A note, like a missing capability: the hop stays
    clean, so nothing new refuses under enforce."""
    hop = vault_hop(_TRANSIT, _reading(**token))
    assert words in hop.detail
    assert hop.state is HopState.CLEAN
    assert hop.refusing == ()
    outcome = vault_preflight_outcome(hop, enforcing=enforcing, over_grant_accepted=False)
    assert outcome is PreflightOutcome.CLEAN


@pytest.mark.parametrize(
    "token",
    [
        {"ttl": 3600, "renewable": True, "explicit_max_ttl": 0},
        {"ttl": 0, "renewable": False, "explicit_max_ttl": 0},
    ],
)
def test_check_privileges_says_nothing_of_a_token_renewal_keeps_alive(
    token: dict[str, Any],
) -> None:
    detail = vault_hop(_TRANSIT, _reading(**token)).detail
    assert "lapses" not in detail and "caps it" not in detail


def test_the_lapse_note_is_for_the_transit_hop_alone() -> None:
    """The KEK provider uses the token only while the store opens and renews nothing."""
    detail = vault_hop(_KEK, _reading(ttl=3600, renewable=False, explicit_max_ttl=0)).detail
    assert "not renewable, so the Transit cipher" not in detail
