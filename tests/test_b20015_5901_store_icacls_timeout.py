# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The store's two icacls runs are bounded (vault BACKLOG #5901, step 2).

``_icacls_grant_keeping_explicit_entries`` and ``_grant_read`` ran icacls with no timeout, so a
stalled run held the caller forever. Each now passes ``store._ICACLS_TIMEOUT_S``, and running out
is logged with what the run printed and the ACL's state named unknown, since the killed run may
have written part of it. ``subprocess.run`` is faked: no real child is stalled.
"""

from __future__ import annotations

import logging
import os
import subprocess
from collections.abc import Callable
from pathlib import Path

import pytest

from messagefoundry.store import store as st

pytestmark = pytest.mark.skipif(os.name != "nt", reason="the icacls runs are the nt path")


def _timing_out_run(seen: list[object]) -> Callable[..., object]:
    def _run(argv: list[str], **kw: object) -> object:
        seen.append(kw.get("timeout"))
        raise subprocess.TimeoutExpired(argv, st._ICACLS_TIMEOUT_S, output="processed file: f")

    return _run


@pytest.mark.parametrize(
    "call",
    [
        pytest.param(
            lambda p: st._icacls_grant_keeping_explicit_entries(p, "S-1-5-18"), id="restrict"
        ),
        pytest.param(lambda p: st._grant_read(p, "*S-1-5-32-545"), id="grant read"),
    ],
)
def test_a_store_icacls_run_is_bounded(
    call: Callable[[Path], None],
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    tmp_path: Path,
) -> None:
    seen: list[object] = []
    monkeypatch.setattr(subprocess, "run", _timing_out_run(seen))
    target = tmp_path / "f"
    with caplog.at_level(logging.WARNING, logger=st.log.name):
        call(target)  # neither raises on a timeout
    # Guard the guard: the fake ran with a finite bound, so the warning is the timeout's.
    assert seen == [st._ICACLS_TIMEOUT_S]
    assert isinstance(seen[0], float) and 0 < seen[0] < float("inf")
    assert any(
        "unknown" in r.getMessage()
        and str(target) in r.getMessage()
        and r.getMessage().endswith("processed file: f")  # what the killed run printed
        for r in caplog.records
    )
