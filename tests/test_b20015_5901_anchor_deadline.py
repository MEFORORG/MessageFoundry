# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""One trust-anchor evaluation has one deadline, and the store's icacls rewrites are bounded
(vault BACKLOG #5901, steps 1 and 2).

Step 1: :func:`evaluate_anchor` read the anchor's bytes and path with no bound and then gave
icacls a fresh 30 s, so a slow read plus a slow icacls held the caller for both. The icacls run
now gets what the reads left of :data:`_EVALUATE_DEADLINE_S`, and none left answers an
undeterminable DACL without running icacls. The deadline reaches
:func:`dacl_is_owner_only` through ``_ACL_DEADLINE``, so its one-argument signature is unchanged. Step 2: the two icacls runs in ``store.py`` carried
no timeout. The clock and ``subprocess.run`` are faked: nothing real is stalled.
"""

from __future__ import annotations

import logging
import os
import subprocess
import types
from pathlib import Path

import pytest

from messagefoundry.auth import trust_anchors as ta
from messagefoundry.store import store as st

_nt_only = pytest.mark.skipif(os.name != "nt", reason="the icacls runs are the nt path")


class _Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def monotonic(self) -> float:
        return self.now


def _evaluate_with_slow_read(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, read_seconds: float
) -> list[float]:
    clock = _Clock()
    monkeypatch.setattr(ta, "time", types.SimpleNamespace(monotonic=clock.monotonic))
    real_read = ta._read_regular_file

    def _slow_read(path: str, *args: int) -> bytes:
        clock.now += read_seconds
        return real_read(path, *args)

    seen: list[float] = []

    def _dacl(path: str) -> bool | None:
        deadline = ta._ACL_DEADLINE.get()
        assert deadline is not None
        seen.append(deadline - clock.now)
        return True

    monkeypatch.setattr(ta, "_read_regular_file", _slow_read)
    monkeypatch.setattr(ta, "dacl_is_owner_only", _dacl)
    anchor = tmp_path / "ca.pem"
    anchor.write_bytes(b"synthetic anchor bytes\n")
    ta.evaluate_anchor(ta.AnchorSpec("t", "[x]", str(anchor), None))
    assert ta._ACL_DEADLINE.get() is None  # the call's deadline does not outlive it
    return seen


def test_the_icacls_run_gets_what_the_reads_left(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # Before the fix no deadline was set, so the DACL read ran on a fresh _ICACLS_TIMEOUT_S
    # whatever the reads had used.
    seen = _evaluate_with_slow_read(monkeypatch, tmp_path, 12.0)
    assert seen == [pytest.approx(ta._EVALUATE_DEADLINE_S - 12.0)]


def test_a_read_that_used_the_deadline_leaves_no_time(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    seen = _evaluate_with_slow_read(monkeypatch, tmp_path, ta._EVALUATE_DEADLINE_S + 1.0)
    assert len(seen) == 1 and seen[0] <= 0


@_nt_only
@pytest.mark.parametrize("left", [0.0, -5.0])
def test_no_time_left_is_undeterminable_and_runs_no_icacls(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, left: float
) -> None:
    clock = _Clock()
    monkeypatch.setattr(ta, "time", types.SimpleNamespace(monotonic=clock.monotonic))
    ran: list[object] = []
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: ran.append(a))
    token = ta._ACL_DEADLINE.set(clock.now + left)
    try:
        with caplog.at_level(logging.WARNING, logger=ta.log.name):
            assert ta.dacl_is_owner_only(r"C:\anchors\ca.pem") is None
    finally:
        ta._ACL_DEADLINE.reset(token)
    assert ran == []
    assert any("no time was left" in r.getMessage() for r in caplog.records)


@_nt_only
def test_the_icacls_run_is_given_the_time_left(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = _Clock()
    monkeypatch.setattr(ta, "time", types.SimpleNamespace(monotonic=clock.monotonic))
    seen: list[object] = []

    def _run(argv: list[str], **kw: object) -> object:
        seen.append(kw.get("timeout"))
        raise subprocess.TimeoutExpired(argv, 0)

    monkeypatch.setattr(subprocess, "run", _run)
    token = ta._ACL_DEADLINE.set(clock.now + 7.5)
    try:
        assert ta.dacl_is_owner_only(r"C:\anchors\ca.pem") is None
    finally:
        ta._ACL_DEADLINE.reset(token)
    assert seen == [7.5]


def _timing_out_run(seen: list[object]) -> object:
    def _run(argv: list[str], **kw: object) -> object:
        seen.append(kw.get("timeout"))
        raise subprocess.TimeoutExpired(argv, st._ICACLS_TIMEOUT_S)

    return _run


@_nt_only
def test_the_store_restrict_rewrite_is_bounded(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, tmp_path: Path
) -> None:
    seen: list[object] = []
    monkeypatch.setattr(subprocess, "run", _timing_out_run(seen))
    with caplog.at_level(logging.WARNING, logger=st.log.name):
        st._icacls_grant_keeping_explicit_entries(tmp_path / "f", "S-1-5-18")
    # Guard the guard: the fake ran with a finite bound, so the warning is the timeout's.
    assert seen == [st._ICACLS_TIMEOUT_S]
    assert any("within" in r.getMessage() for r in caplog.records)


@_nt_only
def test_the_store_grant_read_is_bounded(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, tmp_path: Path
) -> None:
    seen: list[object] = []
    monkeypatch.setattr(subprocess, "run", _timing_out_run(seen))
    with caplog.at_level(logging.WARNING, logger=st.log.name):
        st._grant_read(tmp_path / "f", "*S-1-5-32-545")
    assert seen == [st._ICACLS_TIMEOUT_S]
    assert any("within" in r.getMessage() for r in caplog.records)
