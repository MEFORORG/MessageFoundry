# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5609: the Transit cipher keeps the store token it read once at build alive.

The fake Vault below holds one token with a TTL on a clock the test moves. Every Transit call after
the token's expiry is refused, as Vault refuses a lapsed token, and ``renew-self`` extends it by its
TTL again. Before the fix nothing renewed the token, so a call made past the first TTL failed.

The renewal runs on a thread of its own (``_TokenRenewal.start``), never on the caller's thread or
the event loop. ``tests/conftest.py`` turns that thread off for every test, so these tests drive
``_TokenRenewal.step`` on the clock they move, and start the real thread where the thread itself is
what they test. No test holds a credential: the hop's token is whatever ``supply_vault_hop`` set,
and the logging tests read it from the environment only to check that no record carries it.
"""

from __future__ import annotations

import asyncio
import contextlib
import gc
import logging
import os
import threading
import time
from typing import Any

import pytest
import requests
from hvac.exceptions import Forbidden  # type: ignore[import-untyped]

from messagefoundry.config.settings import ServiceSettings, StoreSettings
from messagefoundry.privilege_check import VaultConsumer, vault_consumers, vault_hop
from messagefoundry.privilege_probes import VaultTokenReading, read_vault_token
from messagefoundry.store import crypto_transit
from messagefoundry.store.crypto import CipherError, CipherUnavailableError
from messagefoundry.store.crypto_transit import StoreVaultTokenExpired, build_transit_cipher
from messagefoundry.store.keyprovider import KeyProviderError
from tests.test_crypto_transit import _FakeTransit, _use_fake

#: Text a fake Vault error and reply carry, so a test can show no log record repeats either.
_REPLY_CANARY = "reply-text-that-must-not-be-logged"


class _Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


class _Forbidden(Forbidden):  # type: ignore[misc]
    """hvac's ``Forbidden``, Vault's 403: its answer to a lapsed token."""


class _Token:
    """One Vault token with a TTL on ``clock``. ``ttl`` 0 is a token with no TTL. Each call to a
    token endpoint records the thread it ran on."""

    def __init__(self, clock: Any, *, ttl: int, renewable: bool) -> None:
        self.clock = clock
        self.ttl = ttl
        self.renewable = renewable
        self.expires_at: float | None = clock() + ttl if ttl else None
        self.renewals = 0
        self.lookups = 0
        self.threads: set[int] = set()

    def live(self) -> None:
        if self.expires_at is not None and self.clock() >= self.expires_at:
            raise _Forbidden(f"permission denied {_REPLY_CANARY}")

    def lookup_self(self) -> dict[str, Any]:
        self.threads.add(threading.get_ident())
        self.live()
        self.lookups += 1
        left = 0 if self.expires_at is None else int(self.expires_at - self.clock())
        return {"data": {"ttl": left, "renewable": self.renewable, "id_hint": _REPLY_CANARY}}

    def renew_self(self) -> dict[str, Any]:
        self.threads.add(threading.get_ident())
        self.live()
        if not self.renewable:
            raise _Forbidden("lease is not renewable")
        self.renewals += 1
        self.expires_at = self.clock() + self.ttl
        return {"auth": {"lease_duration": self.ttl, "renewable": True}}


class _ExpiringTransit(_FakeTransit):
    """The fake Transit, refusing every call once the token has lapsed, and counting calls."""

    def __init__(self, token: _Token) -> None:
        super().__init__()
        self.token = token
        self.calls = 0

    def encrypt_data(self, **kwargs: Any) -> dict[str, Any]:
        self.calls += 1
        self.token.live()
        return super().encrypt_data(**kwargs)

    def decrypt_data(self, **kwargs: Any) -> dict[str, Any]:
        self.calls += 1
        self.token.live()
        return super().decrypt_data(**kwargs)


class _Client:
    def __init__(self, transit: _ExpiringTransit) -> None:
        self.secrets = type("S", (), {"transit": transit})()
        self.auth = type("A", (), {"token": transit.token})()


def _cipher(
    monkeypatch: pytest.MonkeyPatch,
    *,
    ttl: int,
    renewable: bool,
    clock: Any = None,
) -> tuple[Any, Any, _Token, _ExpiringTransit]:
    """A cipher built through ``build_transit_cipher`` on the fake Vault, its renewal on ``clock``
    (a moved ``_Clock`` when none is given). The renewal thread is not started unless the test
    turned ``_RENEW_IN_BACKGROUND`` on."""
    clock = _Clock() if clock is None else clock
    token = _Token(clock, ttl=ttl, renewable=renewable)
    transit = _ExpiringTransit(token)
    _use_fake(monkeypatch, transit)
    # The rate limit is process-global; a fresh one per test, so no earlier warning hides this one.
    monkeypatch.setattr(crypto_transit, "_logged_at", {})
    monkeypatch.setattr(crypto_transit, "_build_client", lambda addr, tok, **_: _Client(transit))
    real = crypto_transit._TokenRenewal

    def renewal(factory: Any) -> Any:
        return real(factory, clock=clock)

    monkeypatch.setattr(crypto_transit, "_TokenRenewal", renewal)
    cipher = build_transit_cipher(StoreSettings())
    return cipher, cipher._token_renewal, token, transit


def _hop_token() -> str:
    token = os.environ.get("MEFOR_STORE_VAULT_TOKEN", "")
    assert token, "supply_vault_hop names the hop's token"
    return token


def _assert_no_secret_logged(caplog: pytest.LogCaptureFixture) -> None:
    text = caplog.text + " ".join(str(r.args) for r in caplog.records)
    assert _hop_token() not in text
    assert _REPLY_CANARY not in text


def test_a_renewable_token_is_renewed_so_calls_past_its_first_ttl_succeed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Red at origin/main: nothing renews the token, so the decrypt at 300 s is refused."""
    cipher, renewal, token, _ = _cipher(monkeypatch, ttl=100, renewable=True)
    clock = token.clock
    sealed = cipher.encrypt("value")
    assert renewal.step() == 50  # the lookup: renew once half the TTL has passed
    for _ in range(6):  # 300 s in all, three TTLs, one renewal step every 50 s
        clock.now += 50
        assert renewal.step() == 50
        assert cipher.decrypt(sealed) == "value"
    assert token.renewals == 6 and token.lookups == 1


def test_no_transit_call_renews_or_looks_up_the_token(monkeypatch: pytest.MonkeyPatch) -> None:
    """The renewal never runs on a Transit caller's thread, so a store call never waits on it,
    however far past due it is. The parked build renewed on the first call after half the TTL."""
    cipher, _, token, _ = _cipher(monkeypatch, ttl=100, renewable=True)
    sealed = cipher.encrypt("value")
    token.clock.now += 60  # past half the TTL
    assert cipher.decrypt(sealed) == "value"
    cipher.audit_hmac(b"synthetic row")
    assert token.lookups == 0 and token.renewals == 0 and not token.threads


def test_the_renewal_thread_renews_off_the_calling_thread_and_the_event_loop(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The real thread on the real clock: a 6 s token is renewed while the event loop runs
    Transit calls, and every token call ran on the renewal thread, none on the loop's."""
    cipher, renewal, token, _ = _cipher(monkeypatch, ttl=6, renewable=True, clock=time.time)
    loop_thread: set[int] = set()

    async def calls() -> None:
        loop_thread.add(threading.get_ident())
        sealed = cipher.encrypt("value")
        deadline = time.monotonic() + 20
        while token.renewals < 2 and time.monotonic() < deadline:
            # A starved runner may let the token lapse; what this test reads is the threads.
            with contextlib.suppress(CipherError):
                cipher.decrypt(sealed)
            await asyncio.sleep(0.05)

    thread = renewal.start(cipher)
    try:
        asyncio.run(calls())
    finally:
        renewal.stop()
        thread.join(timeout=5)
    assert token.renewals >= 2, "the renewal thread did not renew a 6 s token within 20 s"
    assert token.threads == {thread.ident}
    assert not token.threads & loop_thread
    assert not thread.is_alive()


def test_the_renewal_thread_stops_once_the_cipher_is_collected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cipher, renewal, _, _ = _cipher(monkeypatch, ttl=100, renewable=True, clock=time.time)
    thread = renewal.start(cipher)
    try:
        del cipher
        gc.collect()
        thread.join(timeout=5)
        assert not thread.is_alive()
    finally:
        renewal.stop()


def test_build_fails_closed_when_no_renewal_thread_can_start(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(crypto_transit, "_RENEW_IN_BACKGROUND", True)

    def refuse(self: object, owner: object) -> None:
        raise RuntimeError("can't create new thread")

    monkeypatch.setattr(crypto_transit._TokenRenewal, "start", refuse)
    _use_fake(monkeypatch)
    with pytest.raises(KeyProviderError, match="renewal thread: RuntimeError"):
        build_transit_cipher(StoreSettings())


def test_a_repeated_failure_is_logged_once_per_interval_and_a_new_kind_at_once(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING, logger=crypto_transit.log.name)
    _, renewal, token, _ = _cipher(monkeypatch, ttl=10_000, renewable=True)
    renewal.step()
    kinds = iter([ConnectionError, ConnectionError, TimeoutError])
    monkeypatch.setattr(token, "renew_self", lambda: (_ for _ in ()).throw(next(kinds)()))
    for _ in range(3):
        token.clock.now += 5_000
        renewal.step()
        token.clock.now -= 5_000  # stay before the expiry, so each step renews
    messages = [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR]
    assert len(messages) == 2
    assert "(ConnectionError)" in messages[0] and "(TimeoutError)" in messages[1]


def test_a_renewal_reply_that_leaves_out_renewable_keeps_renewing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, renewal, token, _ = _cipher(monkeypatch, ttl=100, renewable=True)
    renewal.step()
    monkeypatch.setattr(token, "renew_self", lambda: {"auth": {"lease_duration": 100}})
    token.clock.now += 50
    assert renewal.step() == 50
    assert not renewal._lookup_due


def test_the_refusal_copies_and_pickles() -> None:
    import copy
    import pickle

    refusal = StoreVaultTokenExpired()
    assert str(copy.copy(refusal)) == str(refusal)
    assert str(pickle.loads(pickle.dumps(refusal))) == str(refusal)  # noqa: S301 -- own object


def test_build_starts_the_renewal_thread_when_it_is_on(monkeypatch: pytest.MonkeyPatch) -> None:
    started: list[object] = []
    monkeypatch.setattr(crypto_transit, "_RENEW_IN_BACKGROUND", True)
    monkeypatch.setattr(
        crypto_transit._TokenRenewal, "start", lambda self, owner: started.append(owner)
    )
    _use_fake(monkeypatch)
    cipher = build_transit_cipher(StoreSettings())
    assert started == [cipher]


def test_a_failed_renewal_is_logged_at_error_by_type_and_tried_again(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING, logger=crypto_transit.log.name)
    cipher, renewal, token, _ = _cipher(monkeypatch, ttl=100, renewable=True)
    clock = token.clock
    sealed = cipher.encrypt("value")
    renewal.step()  # the lookup
    real = token.renew_self
    calls = {"n": 0}

    def flaky() -> dict[str, Any]:
        calls["n"] += 1
        if calls["n"] == 1:
            raise ConnectionError(f"vault unreachable {_REPLY_CANARY}")
        return real()

    monkeypatch.setattr(token, "renew_self", flaky)
    clock.now += 50
    assert renewal.step() == 25  # 50 s were left, so the retry comes after half of them
    errors = [r for r in caplog.records if r.levelno == logging.ERROR]
    assert len(errors) == 1
    assert "renewal failed (ConnectionError)" in errors[0].getMessage()
    assert "lapses in 50 s" in errors[0].getMessage()
    _assert_no_secret_logged(caplog)
    assert cipher.decrypt(sealed) == "value"  # the failure failed no store call
    clock.now += 25
    assert renewal.step() == 50
    assert token.renewals == 1
    clock.now += 60  # past the first TTL
    assert cipher.decrypt(sealed) == "value"


def test_a_lapsed_token_is_reported_at_error_and_every_call_is_refused_by_name(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Once a lookup past the expiry fails, the store refuses each Transit call itself, naming the
    lapsed token, and sends nothing to Vault. A decrypt reads as no verdict on the value."""
    caplog.set_level(logging.WARNING, logger=crypto_transit.log.name)
    cipher, renewal, token, transit = _cipher(monkeypatch, ttl=100, renewable=True)
    clock = token.clock
    sealed = cipher.encrypt("value")
    renewal.step()
    monkeypatch.setattr(token, "renew_self", lambda: (_ for _ in ()).throw(_Forbidden("no")))
    clock.now += 50
    renewal.step()  # fails, 50 s left
    assert not renewal.expired
    clock.now += 60  # past the expiry: the next step looks the token up, and that fails too
    assert renewal.step() == crypto_transit._RENEW_RETRY_S
    assert renewal.expired
    lapsed = [r for r in caplog.records if "has expired" in r.getMessage()]
    assert [r.levelno for r in lapsed] == [logging.ERROR]
    assert "lookup-self failed: _Forbidden" in lapsed[0].getMessage()
    _assert_no_secret_logged(caplog)
    before = transit.calls
    with pytest.raises(CipherUnavailableError) as decrypt_refusal:
        cipher.decrypt(sealed)
    with pytest.raises(CipherError) as encrypt_refusal:
        cipher.encrypt("value")
    with pytest.raises(CipherError):
        cipher.audit_hmac(b"synthetic row")
    assert transit.calls == before, "a lapsed token still sent Transit requests"
    for refusal in (decrypt_refusal, encrypt_refusal):
        assert "StoreVaultTokenExpired" in str(refusal.value)
        assert isinstance(refusal.value.__cause__, StoreVaultTokenExpired)


def test_a_lapsed_reading_is_lifted_when_the_token_answers_again(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A 403 to a lookup past the engine's reading of the expiry does not refuse calls for good:
    a later lookup that answers with a TTL lifts the refusal."""
    cipher, renewal, token, _ = _cipher(monkeypatch, ttl=100, renewable=True)
    renewal.step()
    renewal._expires_at = token.clock.now  # the engine's reading lapsed; Vault's token did not
    down = {"now": True}
    real = token.lookup_self

    def refused() -> dict[str, Any]:
        if down["now"]:
            raise _Forbidden("a proxy's 403")
        return real()

    monkeypatch.setattr(token, "lookup_self", refused)
    renewal.step()
    assert renewal.expired
    with pytest.raises(CipherError):
        cipher.encrypt("value")
    down["now"] = False
    renewal.step()
    assert not renewal.expired
    assert cipher.decrypt(cipher.encrypt("value")) == "value"


def test_a_token_that_is_not_renewable_is_warned_then_confirmed_lapsed(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING, logger=crypto_transit.log.name)
    cipher, renewal, token, _ = _cipher(monkeypatch, ttl=100, renewable=False)
    assert renewal.step() == 100 + crypto_transit._RENEW_MIN_WAIT_S
    assert "not renewable and expires in 100 s" in caplog.text
    token.clock.now += 101
    renewal.step()
    assert renewal.expired and token.renewals == 0
    with pytest.raises(CipherError, match="StoreVaultTokenExpired"):
        cipher.encrypt("value")


def test_a_token_with_no_ttl_ends_the_thread_and_is_never_renewed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cipher, renewal, token, _ = _cipher(monkeypatch, ttl=0, renewable=False)
    assert renewal.step() is None
    token.clock.now += 10_000
    assert cipher.decrypt(cipher.encrypt("value")) == "value"
    assert token.lookups == 1 and token.renewals == 0


def test_a_ttl_of_zero_after_a_known_ttl_reads_as_lapsing_not_as_never_expiring(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A token answers ttl 0 in its last second. Mutation: read it as no TTL, which ends the
    thread and leaves the lapse unreported."""
    _, renewal, token, _ = _cipher(monkeypatch, ttl=100, renewable=False)
    renewal.step()
    token.clock.now += 99.5  # the lookup rounds the half second left down to 0
    assert renewal.step() == crypto_transit._RENEW_MIN_WAIT_S
    token.clock.now += 1
    renewal.step()
    assert renewal.expired


def test_a_lookup_reply_with_no_ttl_is_logged_and_looked_up_again(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A reply whose ``ttl`` is missing or not an int, as a proxy could answer, is not read as a
    token that never expires. Mutation: read a missing ttl as no TTL; the thread then ends."""
    caplog.set_level(logging.WARNING, logger=crypto_transit.log.name)
    _, renewal, token, _ = _cipher(monkeypatch, ttl=100, renewable=True)
    real = token.lookup_self
    answers = [{"data": {"ttl": "100", "renewable": True}}]
    monkeypatch.setattr(token, "lookup_self", lambda: answers.pop() if answers else real())
    assert renewal.step() == crypto_transit._RENEW_RETRY_S
    assert [r.levelno for r in caplog.records] == [logging.ERROR]
    assert "answered with no ttl" in caplog.text
    token.clock.now += 60
    assert renewal.step() == 20  # 40 s left: renew after half of them
    token.clock.now += 20
    renewal.step()
    assert token.renewals == 1


def test_a_failed_first_lookup_is_tried_again_so_renewal_still_starts(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING, logger=crypto_transit.log.name)
    _, renewal, token, _ = _cipher(monkeypatch, ttl=100, renewable=True)
    real = token.lookup_self
    calls = {"n": 0}

    def flaky() -> dict[str, Any]:
        calls["n"] += 1
        if calls["n"] == 1:
            raise ConnectionError(_REPLY_CANARY)
        return real()

    monkeypatch.setattr(token, "lookup_self", flaky)
    assert renewal.step() == crypto_transit._RENEW_RETRY_S
    assert not renewal.expired  # nothing was known, so nothing is read as lapsed
    assert "lookup-self failed (ConnectionError)" in caplog.text
    _assert_no_secret_logged(caplog)
    token.clock.now += 60
    assert renewal.step() == 20
    token.clock.now += 20
    renewal.step()
    assert token.renewals == 1


def test_a_client_that_cannot_be_built_is_logged_by_type_and_tried_again(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING, logger=crypto_transit.log.name)

    def refuse() -> Any:
        raise ValueError(_REPLY_CANARY)

    renewal = crypto_transit._TokenRenewal(refuse, clock=_Clock())
    assert renewal.step() == crypto_transit._RENEW_RETRY_S
    assert [r.levelno for r in caplog.records] == [logging.ERROR]
    assert "could not build a Vault client (ValueError)" in caplog.text
    assert _REPLY_CANARY not in caplog.text


def test_a_renewal_with_no_lease_is_logged_and_the_token_looked_up_again(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING, logger=crypto_transit.log.name)
    _, renewal, token, _ = _cipher(monkeypatch, ttl=100, renewable=True)
    renewal.step()
    monkeypatch.setattr(token, "renew_self", lambda: {"auth": {}})
    token.clock.now += 50
    renewal.step()
    assert "renewal answered with no lease" in caplog.text
    lookups = token.lookups
    token.clock.now += 25
    renewal.step()
    assert token.lookups == lookups + 1


def test_a_shorter_lease_than_before_is_reported_as_the_max_ttl_nearing(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING, logger=crypto_transit.log.name)
    _, renewal, token, _ = _cipher(monkeypatch, ttl=100, renewable=True)
    clock = token.clock
    renewal.step()
    leases = iter([100, 40])

    def capped() -> dict[str, Any]:
        lease = next(leases)
        token.expires_at = clock.now + lease
        return {"auth": {"lease_duration": lease, "renewable": True}}

    monkeypatch.setattr(token, "renew_self", capped)
    clock.now += 50
    renewal.step()
    assert "max TTL" not in caplog.text
    clock.now += 50
    assert renewal.step() == 20
    assert "granted 40 s, less than the 100 s before" in caplog.text


def test_a_failing_log_handler_does_not_end_the_renewal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, renewal, token, _ = _cipher(monkeypatch, ttl=100, renewable=True)

    def broken(*_: object, **__: object) -> None:
        raise RuntimeError("handler down")

    monkeypatch.setattr(crypto_transit.log, "error", broken)
    monkeypatch.setattr(token, "lookup_self", lambda: (_ for _ in ()).throw(ConnectionError()))
    assert renewal.step() == crypto_transit._RENEW_RETRY_S


def test_an_outage_past_the_expiry_is_logged_and_refuses_nothing(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Only Vault's 403 to a lookup reads the token as lapsed. Mutation: read any lookup failure
    past the expiry as lapsed; the store then refuses calls Vault would still serve."""
    caplog.set_level(logging.WARNING, logger=crypto_transit.log.name)
    cipher, renewal, token, _ = _cipher(monkeypatch, ttl=100, renewable=True)
    renewal.step()
    renewal._expires_at = token.clock.now  # the engine's reading lapsed; Vault's token did not
    monkeypatch.setattr(token, "lookup_self", lambda: (_ for _ in ()).throw(ConnectionError()))
    assert renewal.step() == crypto_transit._RENEW_RETRY_S
    assert not renewal.expired
    assert "lookup-self failed (ConnectionError)" in caplog.text
    assert cipher.decrypt(cipher.encrypt("value")) == "value"


def test_a_first_lookup_of_ttl_zero_with_an_expire_time_reads_as_lapsing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A token opened in its last second answers ttl 0 with an expire_time; only a token with no
    expiry has none. Mutation: read every first ttl 0 as no expiry; the thread then ends."""
    _, renewal, token, _ = _cipher(monkeypatch, ttl=100, renewable=True)
    answers = [{"data": {"ttl": 0, "renewable": True, "expire_time": "2026-11-29T00:00:00Z"}}]
    real = token.lookup_self
    monkeypatch.setattr(token, "lookup_self", lambda: answers.pop() if answers else real())
    assert renewal.step() == crypto_transit._RENEW_MIN_WAIT_S
    assert renewal.step() == 50  # looked up again: the token, still live here, is scheduled


def test_a_wait_past_the_platform_timeout_limit_does_not_end_the_thread(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A long TTL schedules a wait past ``threading.TIMEOUT_MAX`` on Windows, where one wait that
    long raises OverflowError. The thread waits in slices instead and stays up."""
    renewal = crypto_transit._TokenRenewal(lambda: None)
    steps: list[float] = []

    def step() -> float:
        steps.append(time.time())
        return threading.TIMEOUT_MAX * 4

    monkeypatch.setattr(renewal, "step", step)
    owner = type("Owner", (), {})()
    thread = renewal.start(owner)
    try:
        deadline = time.monotonic() + 5
        while not steps and time.monotonic() < deadline:
            time.sleep(0.01)
        time.sleep(0.2)
        assert steps and thread.is_alive()
    finally:
        renewal.stop()
        thread.join(timeout=5)
    assert not thread.is_alive() and len(steps) == 1


# --- round 3 findings 1 to 5 ----------------------------------------------------------------------


def test_a_lookup_reply_that_leaves_out_renewable_is_renewed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Red before round 4: a lookup reply with no ``renewable`` read as not renewable, so the token
    was never renewed and lapsed. It is now read as the renew path reads its own reply."""
    _, renewal, token, _ = _cipher(monkeypatch, ttl=100, renewable=True)
    monkeypatch.setattr(token, "lookup_self", lambda: {"data": {"ttl": 100}})
    assert renewal.step() == 50
    assert not renewal._lookup_due
    token.clock.now += 50
    assert renewal.step() == 50
    assert token.renewals == 1


def _lookup_forbidden(token: _Token) -> dict[str, int]:
    """Make ``token`` lack the lookup-self capability: every lookup draws Vault's 403."""
    calls = {"n": 0}

    def refused() -> dict[str, Any]:
        calls["n"] += 1
        raise _Forbidden(f"permission denied {_REPLY_CANARY}")

    token.lookup_self = refused  # type: ignore[method-assign]
    return calls


def test_a_token_without_lookup_self_is_renewed_with_renew_self_and_reported_once(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Red before round 4: a token with renew-self but not lookup-self was never renewed and drew
    a 403 at every retry. It is now renewed, with one ERROR naming the capability."""
    caplog.set_level(logging.WARNING, logger=crypto_transit.log.name)
    cipher, renewal, token, _ = _cipher(monkeypatch, ttl=100, renewable=True)
    lookups = _lookup_forbidden(token)
    assert renewal.step() == 50  # the 403, then the renewal at once
    for _ in range(4):
        token.clock.now += 50
        assert renewal.step() == 50
    assert lookups["n"] == 1, "a token without lookup-self was looked up again"
    assert token.renewals == 5
    errors = [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR]
    assert len(errors) == 1 and "read on auth/token/lookup-self" in errors[0]
    _assert_no_secret_logged(caplog)
    assert cipher.decrypt(cipher.encrypt("value")) == "value"
    # With no lookup, the renewal refused past the expiry is what reads the token as lapsed.
    monkeypatch.setattr(token, "renew_self", lambda: (_ for _ in ()).throw(_Forbidden("no")))
    token.clock.now += 200
    renewal.step()
    assert renewal.expired and lookups["n"] == 1


def test_a_token_without_lookup_self_or_renew_self_stops_with_one_error(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING, logger=crypto_transit.log.name)
    _, renewal, token, _ = _cipher(monkeypatch, ttl=100, renewable=True)
    lookups = _lookup_forbidden(token)
    monkeypatch.setattr(token, "renew_self", lambda: (_ for _ in ()).throw(_Forbidden("no")))
    assert renewal.step() is None  # the thread ends rather than draw a 403 at every retry
    assert lookups["n"] == 1
    errors = [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR]
    assert len(errors) == 1
    assert "auth/token/lookup-self" in errors[0] and "auth/token/renew-self" in errors[0]
    _assert_no_secret_logged(caplog)


def test_a_lookup_refused_then_an_outage_on_the_renewal_is_tried_again(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, renewal, token, _ = _cipher(monkeypatch, ttl=100, renewable=True)
    _lookup_forbidden(token)
    down = requests.exceptions.ConnectionError()
    monkeypatch.setattr(token, "renew_self", lambda: (_ for _ in ()).throw(down))
    assert renewal.step() == crypto_transit._RENEW_RETRY_S
    assert not renewal._renew_only and not renewal.expired


def test_a_backward_step_of_the_wall_clock_does_not_delay_the_renewal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Red before round 4: the schedule ran on ``time.time``, so a wall clock stepped back by an
    hour put the renewal an hour past Vault's expiry. It now runs on a monotonic clock."""
    vault_clock = _Clock()
    token = _Token(vault_clock, ttl=100, renewable=True)
    transit = _ExpiringTransit(token)
    wall = {"now": 1_000_000.0}
    monkeypatch.setattr(time, "time", lambda: wall["now"])
    renewal = crypto_transit._TokenRenewal(lambda: _Client(transit))
    assert renewal.step() == 50
    wall["now"] -= 3600  # the host's clock is stepped back an hour
    assert renewal._expires_at is not None
    assert renewal._expires_at - renewal._clock() <= 100, "the renewal moved past the expiry"


def test_a_renewal_thread_that_cannot_start_keeps_its_own_text_through_the_store_build(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Red before round 4: ``build_store_cipher`` replaced the refusal with its fixed text for a
    Transit build failure, which sends an operator to the Vault address, token and key."""
    from messagefoundry.store.base import build_store_cipher

    monkeypatch.setattr(crypto_transit, "_RENEW_IN_BACKGROUND", True)

    def refuse(self: object, owner: object) -> None:
        raise RuntimeError("can't create new thread")

    monkeypatch.setattr(crypto_transit._TokenRenewal, "start", refuse)
    _use_fake(monkeypatch)
    with pytest.raises(KeyProviderError) as refusal:
        build_store_cipher(StoreSettings(cipher_provider="vault_transit"))
    assert "could not start the store Vault token renewal thread" in str(refusal.value)
    assert "MEFOR_STORE_VAULT_ADDR" not in str(refusal.value)


def test_a_failed_error_log_does_not_silence_the_next_try(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Red before round 4: the rate limit took its slot before the log call, so an ERROR whose
    log call raised silenced that failure for the whole interval."""
    caplog.set_level(logging.WARNING, logger=crypto_transit.log.name)
    _, renewal, token, _ = _cipher(monkeypatch, ttl=10_000, renewable=True)
    renewal.step()
    real = crypto_transit.log.error
    calls = {"n": 0}

    def flaky(*args: Any, **kwargs: Any) -> None:
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("handler down")
        real(*args, **kwargs)

    monkeypatch.setattr(crypto_transit.log, "error", flaky)
    monkeypatch.setattr(token, "renew_self", lambda: (_ for _ in ()).throw(ConnectionError()))
    token.clock.now += 5_000
    renewal.step()  # its ERROR fails to log
    renewal.step()  # the same failure, within the interval: logged now
    errors = [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR]
    assert len(errors) == 1 and "renewal failed (ConnectionError)" in errors[0]


# --- the privilege check ---------------------------------------------------------------------------


def test_the_renewal_paths_are_in_the_capabilities_the_probe_asks_for(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _use_fake(monkeypatch)
    required = crypto_transit.transit_cipher_required_capabilities()
    assert required["auth/token/lookup-self"] == frozenset({"read"})
    assert required["auth/token/renew-self"] == frozenset({"update"})


def test_the_transit_minimal_grant_names_the_token_renewal() -> None:
    settings = ServiceSettings.model_validate({"store": {"cipher_provider": "vault_transit"}})
    (consumer,) = vault_consumers(settings)
    assert "update on auth/token/renew-self for the cipher's token renewal" in consumer.minimal


def _reading(
    required: dict[str, frozenset[str]],
    capabilities: dict[str, tuple[str, ...]],
    *,
    ttl: int | None,
    renewable: bool | None,
) -> VaultTokenReading:
    return VaultTokenReading(
        looked_up=True,
        policies=("mefor-store",),
        ttl=ttl,
        renewable=renewable,
        required=required,
        capabilities=capabilities,
    )


@pytest.mark.parametrize(
    ("ttl", "renewable", "reported"),
    [
        (3600, True, True),
        (3600, False, False),
        (3600, None, True),  # the cipher renews a token whose lookup leaves the flag out
        (0, False, False),
        (0, True, False),
        (None, None, False),
    ],
)
def test_renew_self_is_reported_lacking_only_on_a_token_the_cipher_renews(
    ttl: int | None, renewable: bool | None, reported: bool
) -> None:
    settings = ServiceSettings.model_validate({"store": {"cipher_provider": "vault_transit"}})
    (consumer,) = vault_consumers(settings)
    required = {"auth/token/renew-self": frozenset({"update"})}
    reading = _reading(required, {"auth/token/renew-self": ("deny",)}, ttl=ttl, renewable=renewable)
    detail = vault_hop(consumer, reading).detail
    assert ("auth/token/renew-self lacks update" in detail) is reported


def test_the_token_own_paths_are_not_a_shared_token_over_grant() -> None:
    """One token serving the Transit cipher and the connector secrets holds renew-self and
    lookup-self for both; the secrets hop does not read them as the cipher's grant leaking to
    it. A Transit path still does."""
    consumer = VaultConsumer(
        "vault.secrets", "kv", "connector secrets", "read on kv", ("mefor/ad",)
    )
    mine = _reading(
        {"kv/data/mefor/ad": frozenset({"read"})},
        {"kv/data/mefor/ad": ("read",)},
        ttl=3600,
        renewable=True,
    )
    transit_required = {
        "auth/token/lookup-self": frozenset({"read"}),
        "auth/token/renew-self": frozenset({"update"}),
        "transit/encrypt/mefor-data": frozenset({"update"}),
    }
    other = _reading(
        transit_required,
        {
            "auth/token/lookup-self": ("read",),
            "auth/token/renew-self": ("update",),
            "transit/encrypt/mefor-data": ("update",),
        },
        ttl=3600,
        renewable=True,
    )
    detail = vault_hop(consumer, mine, shared={"vault.store": other}).detail
    assert "auth/token/renew-self" not in detail
    assert "auth/token/lookup-self" not in detail
    assert "so it also holds update on transit/encrypt/mefor-data" in detail


class _ProbeClient:
    """What ``read_vault_token`` calls: the token's lookup, as the cipher's fake token answers it,
    and a capabilities read that grants nothing on any path."""

    def __init__(self, token: _Token) -> None:
        self.auth = type("A", (), {"token": token})()
        deny = lambda paths: {"data": {p: ["deny"] for p in paths}}  # noqa: E731
        self.sys = type("S", (), {"get_capabilities": staticmethod(deny)})()


@pytest.mark.parametrize("ttl", [3600, 0, None])
@pytest.mark.parametrize("flag", [True, False, "missing", "yes", "refused"])
def test_check_privileges_requires_renew_self_exactly_when_the_cipher_calls_it(
    monkeypatch: pytest.MonkeyPatch, ttl: int | None, flag: object
) -> None:
    """Red at cabfd350070: a lookup that leaves ``renewable`` out read as renewed by the cipher but
    as not renewed by check-privileges, so the check passed a token lacking renew-self whose
    renewal then failed at runtime. The probe's own reader and the cipher's renewal now read the
    same lookup reply, a refused one included, and agree on whether renew-self is called."""
    _, renewal, token, _ = _cipher(monkeypatch, ttl=3600, renewable=True)
    data: dict[str, Any] = {} if ttl is None else {"ttl": ttl}
    if flag == "refused":
        _lookup_forbidden(token)
    else:
        if flag != "missing":
            data["renewable"] = flag
        monkeypatch.setattr(token, "lookup_self", lambda: {"data": dict(data)})
    attempts = {"n": 0}
    real_renew = token.renew_self

    def counted() -> dict[str, Any]:
        attempts["n"] += 1
        return real_renew()

    monkeypatch.setattr(token, "renew_self", counted)
    renewal.step()
    # Renewed now (a refused lookup), or scheduled to be (a renewable token with a TTL).
    cipher_calls = attempts["n"] > 0 or not renewal._lookup_due
    settings = ServiceSettings.model_validate({"store": {"cipher_provider": "vault_transit"}})
    (consumer,) = vault_consumers(settings)
    reading = read_vault_token(
        lambda: "synthetic-token",
        lambda: "https://vault.test:8200",
        lambda addr, tok: _ProbeClient(token),
        lambda: {"auth/token/renew-self": frozenset({"update"})},
    )
    check_requires = "auth/token/renew-self lacks update" in vault_hop(consumer, reading).detail
    assert check_requires is cipher_calls
    assert reading.lookup_forbidden is (flag == "refused")


def test_a_renew_self_failure_that_is_not_a_refusal_is_tried_again(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A token without lookup-self whose one renew-self try met a fault other than Vault refusing
    it, such as a 504, is tried again rather than given up on."""
    from hvac.exceptions import UnexpectedError

    _, renewal, token, _ = _cipher(monkeypatch, ttl=100, renewable=True)
    _lookup_forbidden(token)
    monkeypatch.setattr(token, "renew_self", lambda: (_ for _ in ()).throw(UnexpectedError("504")))
    assert renewal.step() == crypto_transit._RENEW_RETRY_S
    assert not (renewal._gave_up or renewal._watch_only or renewal.expired)
    assert renewal._lookup_due


def test_a_token_that_can_neither_be_looked_up_nor_renewed_is_read_lapsed_at_its_expiry(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Red at cabfd350070: once lookup-self and renew-self were both refused, the thread ended and
    the token was never read as lapsed. It now watches the last read expiry without calling Vault,
    and once it passes every Transit call is refused with StoreVaultTokenExpired."""
    caplog.set_level(logging.WARNING, logger=crypto_transit.log.name)
    cipher, renewal, token, transit = _cipher(monkeypatch, ttl=100, renewable=True)
    assert renewal.step() == 50  # the lookup: expiry at +100
    lookups = _lookup_forbidden(token)
    renewals = {"n": 0}

    def refused() -> dict[str, Any]:
        renewals["n"] += 1
        raise _Forbidden(f"permission denied {_REPLY_CANARY}")

    monkeypatch.setattr(token, "renew_self", refused)
    token.clock.now += 50
    renewal._lookup_due = True  # a lookup is next, and Vault now refuses it
    assert renewal.step() == 51  # just past the expiry, 50 s away
    errors = [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR]
    assert len(errors) == 1 and "in 50 s" in errors[0]
    for _ in range(3):  # the watch calls Vault no more
        token.clock.now += 10
        renewal.step()
    assert (lookups["n"], renewals["n"]) == (1, 1)
    assert not renewal.expired
    assert cipher.decrypt(cipher.encrypt("value")) == "value"
    token.clock.now += 30  # past the last read expiry
    assert renewal.step() is None
    assert renewal.expired
    errors = [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR]
    assert len(errors) == 2 and "has expired" in errors[1] and "renew-self failed" in errors[1]
    assert "lookup-self failed" not in errors[1]
    before = transit.calls
    with pytest.raises(CipherError) as refusal:
        cipher.encrypt("value")
    assert isinstance(refusal.value.__cause__, StoreVaultTokenExpired)
    assert transit.calls == before
    _assert_no_secret_logged(caplog)


def test_a_renew_only_lapse_names_renew_self_and_no_wait_is_negative(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Red at cabfd350070: a renew-only token's lapse was logged as a failed lookup-self, and a
    renewal outage past the expiry logged that the token lapses in a negative number of seconds."""
    caplog.set_level(logging.WARNING, logger=crypto_transit.log.name)
    _, renewal, token, _ = _cipher(monkeypatch, ttl=100, renewable=True)
    _lookup_forbidden(token)
    assert renewal.step() == 50  # renew-only from here, expiry at +100
    down = requests.exceptions.ConnectionError()
    monkeypatch.setattr(token, "renew_self", lambda: (_ for _ in ()).throw(down))
    token.clock.now += 142  # 42 s past the expiry
    renewal.step()
    (outage,) = [r.getMessage() for r in caplog.records if "renewal failed" in r.getMessage()]
    assert "last read expiry has passed" in outage and "-42" not in outage
    monkeypatch.setattr(token, "renew_self", lambda: (_ for _ in ()).throw(_Forbidden("no")))
    renewal.step()
    assert renewal.expired
    (lapsed,) = [r.getMessage() for r in caplog.records if "has expired" in r.getMessage()]
    assert "renew-self failed: _Forbidden" in lapsed and "lookup-self" not in lapsed


def _renewal_threads() -> set[int | None]:
    return {t.ident for t in threading.enumerate() if t.name == "transit-token-renewal"}


def test_reopening_a_store_on_one_token_shares_one_renewal_thread(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Red at cabfd350070: each build started a daemon renewal thread nothing stopped while the
    cipher lived, so reopening a store four times left four. One renewal now serves every cipher
    on one token, and its thread stops once the last of them is collected."""
    monkeypatch.setattr(crypto_transit, "_RENEW_IN_BACKGROUND", True)
    monkeypatch.setattr(crypto_transit, "_RENEWALS", {})
    first, renewal, _, _ = _cipher(monkeypatch, ttl=10_000, renewable=True, clock=time.monotonic)
    before = _renewal_threads()  # a thread an earlier test left may end meanwhile; none may start
    try:
        ciphers = [build_transit_cipher(StoreSettings()) for _ in range(4)]
        assert not _renewal_threads() - before
        assert all(c._token_renewal is renewal for c in ciphers)
        thread = renewal._thread
        assert thread is not None and thread.is_alive()
        del first, ciphers
        gc.collect()
        thread.join(timeout=5)
        assert not thread.is_alive()
        assert crypto_transit._RENEWALS == {}
    finally:
        renewal.stop()


def test_a_renewal_that_no_longer_renews_is_not_shared_by_a_reopened_store(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A renewal that went watch-only is replaced, not shared, when the store opens again, so a
    token whose policy was fixed meanwhile is tried afresh."""
    monkeypatch.setattr(crypto_transit, "_RENEW_IN_BACKGROUND", True)
    monkeypatch.setattr(crypto_transit, "_RENEWALS", {})
    first, renewal, _, _ = _cipher(monkeypatch, ttl=10_000, renewable=True, clock=time.monotonic)
    fresh: Any = None
    try:
        renewal._watch_only = True
        second = build_transit_cipher(StoreSettings())
        fresh = second._token_renewal
        assert fresh is not renewal
        assert list(crypto_transit._RENEWALS.values()) == [fresh]
        assert _hop_token() not in repr(crypto_transit._RENEWALS)
    finally:
        renewal.stop()
        if fresh is not None:
            fresh.stop()


def test_a_watched_token_is_refused_at_its_expiry_before_the_next_step_runs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """In watch mode the refusal starts at the last read expiry itself, read from the clock, not
    at the thread's next step, which may run later."""
    cipher, renewal, token, _ = _cipher(monkeypatch, ttl=100, renewable=True)
    renewal.step()
    _lookup_forbidden(token)
    monkeypatch.setattr(token, "renew_self", lambda: (_ for _ in ()).throw(_Forbidden("no")))
    token.clock.now += 50
    renewal._lookup_due = True
    renewal.step()
    assert renewal._watch_only and not renewal.expired
    token.clock.now += 50  # at the expiry; no step has run since
    with pytest.raises(CipherError) as refusal:
        cipher.encrypt("value")
    assert isinstance(refusal.value.__cause__, StoreVaultTokenExpired)


def test_a_replacement_renewal_starts_from_the_expiry_its_predecessor_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A store reopened on a token whose renewal went watch-only gets a fresh renewal that knows
    the last read expiry, so a token it can neither look up nor renew is still read as lapsed."""
    monkeypatch.setattr(crypto_transit, "_RENEW_IN_BACKGROUND", True)
    first, renewal, _, _ = _cipher(monkeypatch, ttl=10_000, renewable=True, clock=time.monotonic)
    fresh: Any = None
    try:
        deadline = time.monotonic() + 5
        while renewal._expires_at is None and time.monotonic() < deadline:
            time.sleep(0.01)
        assert renewal._expires_at is not None
        renewal._watch_only = True
        second = build_transit_cipher(StoreSettings())
        fresh = second._token_renewal
        assert fresh is not renewal and fresh._expires_at == renewal._expires_at
    finally:
        renewal.stop()
        if fresh is not None:
            fresh.stop()


def test_a_renewal_whose_thread_died_is_not_shared(monkeypatch: pytest.MonkeyPatch) -> None:
    """A BaseException that ends the thread still ends the renewal, so no later cipher on the
    token shares a thread that no longer runs."""
    monkeypatch.setattr(crypto_transit, "_RENEW_IN_BACKGROUND", True)
    first, renewal, _, _ = _cipher(monkeypatch, ttl=10_000, renewable=True, clock=time.monotonic)
    thread = renewal._thread
    assert thread is not None

    def die() -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(renewal, "_loop", die)
    with pytest.raises(KeyboardInterrupt):
        renewal._run()  # as the thread would, here on the test's thread
    assert renewal._ended and crypto_transit._RENEWALS == {}
    thread.join(timeout=5)
    held = build_transit_cipher(StoreSettings())._token_renewal
    try:
        assert held is not None and held is not renewal
    finally:
        if held is not None:
            held.stop()
