# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #7022: the SFTP and FTP inbound's ``min_age_seconds``.

``Sftp()`` and ``Ftp()`` accepted and stored the setting as a partial-write guard, and the remote
poll never read it, so a file younger than the window was read on the first poll its listing settled.
The poll now holds a file until its listing has shown no change for ``min_age_seconds`` of this
engine's own clock, and a negative or non-numeric value is refused at build, as ``File()`` does.
"""

from __future__ import annotations

import time
from typing import Any

import pytest

from messagefoundry.transports.file import SETTLE_MISS_LIMIT
from tests.test_remotefile_leave_replacement import _StampedClient
from tests.test_remotefile_transport import _FakeClient, _FakeLedger, _RecordingHandler, _src

_GOOD = b"MSH|^~\\&|A|B"


def _poller(monkeypatch: pytest.MonkeyPatch, client: _FakeClient, **over: Any) -> Any:
    src = _src(monkeypatch, client, **over)
    src._handler = _RecordingHandler()
    return src


def _age(src: Any, name: str, seconds: float) -> None:
    """Make ``name``'s first unchanged sighting ``seconds`` old."""
    (size, mtime, _), missed = src._age_seen[name]
    src._age_seen[name] = ((size, mtime, time.monotonic() - seconds), missed)


async def test_a_file_younger_than_min_age_is_not_read(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _FakeClient(files={"/in/a.hl7": _GOOD})
    src = _poller(monkeypatch, client, min_age_seconds=60)
    for _ in range(4):
        await src._poll_once()
    assert src._handler.bodies == [], "a file the window has not passed must wait"
    assert ("retrieve", "/in/a.hl7") not in client.ops
    assert "/in/a.hl7" in client.files


async def test_a_file_old_enough_is_read_once_it_settles(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _FakeClient(files={"/in/a.hl7": _GOOD})
    src = _poller(monkeypatch, client, min_age_seconds=60)
    await src._poll_once()
    _age(src, "a.hl7", 61)
    for _ in range(2):  # the settle gate still takes its own two sightings
        await src._poll_once()
    assert src._handler.bodies == [_GOOD]
    assert client.files == {"/in/.processed/a.hl7": _GOOD}


async def test_a_changed_listing_starts_the_window_again(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _FakeClient(files={"/in/a.hl7": _GOOD})
    src = _poller(monkeypatch, client, min_age_seconds=60)
    await src._poll_once()
    _age(src, "a.hl7", 61)
    client.files["/in/a.hl7"] = _GOOD + b"|more"  # still being written
    for _ in range(3):
        await src._poll_once()
    assert src._handler.bodies == []


async def test_a_time_first_listed_later_is_kept_so_its_change_restarts_the_window(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A first sighting from a listing with no time (an ``MLSD`` refusal that fell back to
    ``NLST``) must not leave the window blind to a later change of the time."""
    client = _StampedClient({"/in/a.hl7": _GOOD}, {})
    src = _poller(monkeypatch, client, min_age_seconds=60)
    await src._poll_once()  # first sighting, with no time
    client.mtimes["/in/a.hl7"] = "20261205080000"
    await src._poll_once()
    _age(src, "a.hl7", 61)
    client.mtimes["/in/a.hl7"] = "20261205080500"  # rewritten in place at the same size
    for _ in range(3):
        await src._poll_once()
    assert src._handler.bodies == [], "a changed time starts the window again"


async def test_zero_keeps_todays_behaviour(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _FakeClient(files={"/in/a.hl7": _GOOD})
    src = _poller(monkeypatch, client)
    for _ in range(2):
        await src._poll_once()
    assert src._handler.bodies == [_GOOD]
    assert src._age_seen == {}, "the default costs no memory"


async def test_a_leave_file_ingested_holds_no_age_memory(monkeypatch: pytest.MonkeyPatch) -> None:
    """A left file stays listed for good, so its record would otherwise fill the bounded memory."""
    client = _FakeClient(files={"/in/a.hl7": _GOOD})
    src = _poller(monkeypatch, client, min_age_seconds=60, after_read="leave")
    src.processed_ledger = _FakeLedger()
    await src._poll_once()
    _age(src, "a.hl7", 61)
    for _ in range(4):
        await src._poll_once()
    assert src._handler.bodies == [_GOOD]
    assert src._age_seen == {}


async def test_a_file_no_longer_listed_is_forgotten(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _FakeClient(files={"/in/a.hl7": _GOOD})
    src = _poller(monkeypatch, client, min_age_seconds=60)
    await src._poll_once()
    del client.files["/in/a.hl7"]
    for _ in range(SETTLE_MISS_LIMIT):
        await src._poll_once()
    assert src._age_seen == {}


@pytest.mark.parametrize("bad", [-1, "-0.5", "soon", True, float("nan")])
def test_a_bad_min_age_is_refused_at_build(monkeypatch: pytest.MonkeyPatch, bad: object) -> None:
    with pytest.raises(ValueError, match="min_age_seconds") as caught:
        _src(monkeypatch, _FakeClient(), min_age_seconds=bad)
    assert "soon" not in str(caught.value), "the value is withheld"
