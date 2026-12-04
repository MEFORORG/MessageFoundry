# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""A DR activation re-applies the running graph under the DR threshold, and reads no config dir.

vault BACKLOG #3067: the runner's DR threshold was set only at construction, and the activation
reloaded through that same runner, so on a box built passive ``POST /dr/activate`` parked nothing.
The engine now hands the runner the threshold before the reload, and clears it on release.

The same item moved the activation off the disk. It used to reload :attr:`Engine.running_config_dir`
(vault BACKLOG #2840), which put live any bytes edited there since the last approved reload, with no
second person, and refused the activation when that dir had gone with the failed site. It now
re-applies the graph the runner holds in memory. A disk that differs is recorded on the
``dr.activate`` row and logged, and only the gated ``POST /config/reload`` applies it.

vault BACKLOG #2839: the seed marker's digest is the running graph's provenance digest, so a file
name that is not UTF-8 cannot fail an activation or a release, and no digest is taken on the loop.
"""

from __future__ import annotations

import asyncio
import json
import logging
import shutil
import socket
import threading
import time
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from typing import Any, NamedTuple

import pytest

from messagefoundry.api.app import _alert_control_action
from messagefoundry.auth.service import STEP_UP_ACTION_CONNECTION_PURGE
from messagefoundry.auth.tokens import hash_token
from messagefoundry.config import fingerprint as fp
from messagefoundry.config.models import Priority
from messagefoundry.config.settings import DrSettings, EgressSettings
from messagefoundry.config.wiring import WiringError
from messagefoundry.pipeline import Engine
from messagefoundry.pipeline.dr import DrActivationError
from messagefoundry.pipeline.wiring_runner import DrParkedError
from tests.test_dr_activation import _seed
from tests.test_dr_outlive_deadline import _admin_client, _rows
from tests.test_runner_doors_not_running import _LeaseCoordinator

# A name that cannot be encoded as UTF-8: a lone surrogate. NTFS stores it as UTF-16, and on a
# POSIX file system Python writes it as the raw byte 0x80. Under environments/ it is fingerprinted
# (environments/*.toml is in the fold) but never loaded, so the graph still builds.
_BAD_NAME = "x\udc80.toml"

ADT = (
    "MSH|^~\\&|S|F|R|RF|20260604||ADT^A01|HOLD1|P|2.5.1\r"
    "EVN|A01|20260604\r"
    "PID|1||100^^^H^MR||DOE^JANE\r"
)

_CRIT = "IB_CRIT_ADT"
_NORM = "IB_NORM_ADT"
_BOTH_OUTBOUNDS = {"OB_CRIT_ADT", "OB_NORM_ADT"}


def _free_ports(count: int) -> list[int]:
    """Distinct free ports: every socket stays bound until all are picked, so no two match."""
    socks = [socket.socket() for _ in range(count)]
    try:
        for s in socks:
            s.bind(("127.0.0.1", 0))
        return [int(s.getsockname()[1]) for s in socks]
    finally:
        for s in socks:
            s.close()


def _write_graph(cfg: Path, tmp_path: Path, inbound: str) -> None:
    inbox = tmp_path / f"in-{inbound}"
    outdir = tmp_path / f"out-{inbound}"
    for d in (cfg, inbox, outdir):
        d.mkdir(parents=True, exist_ok=True)
    (cfg / "cfg.py").write_text(
        "from messagefoundry import inbound, outbound, router, handler, Send, File\n"
        f"inbound({inbound!r}, File(directory={str(inbox)!r}, pattern='*.hl7', "
        "poll_seconds=1.0), router='r')\n"
        f"outbound('FILE-OUT_T_ADT', File(directory={str(outdir)!r}))\n"
        "@router('r')\n"
        "def route(msg):\n"
        "    return ['h']\n"
        "@handler('h')\n"
        "def handle(msg):\n"
        "    return Send('FILE-OUT_T_ADT', msg)\n",
        encoding="utf-8",
    )


# A schedule that is never active: the calendar parks OB_NORM_ADT for good. Two windows cover the
# whole day, so no minute is left open, and invert makes being inside one mean down.
_NEVER = (
    "Schedule(invert=True, windows=["
    "ActiveWindow(days=[0, 1, 2, 3, 4, 5, 6], start=time(0, 0), end=time(23, 59)), "
    "ActiveWindow(days=[0, 1, 2, 3, 4, 5, 6], start=time(23, 59), end=time(0, 0))])"
)


def _write_tiered_graph(
    cfg: Path,
    tmp_path: Path,
    *,
    norm_schedule: str | None = None,
    crit_schedule: str | None = None,
    norm_auto_start: bool = True,
    norm_inbound_auto_start: bool = True,
) -> tuple[int, int]:
    """One critical and one normal MLLP inbound, each with an outbound of the same tier. Returns
    the two ports, critical first. ``norm_auto_start`` is the normal OUTBOUND's flag and
    ``norm_inbound_auto_start`` the normal inbound's. Each ``_schedule`` is that tier's
    OUTBOUND's."""
    cfg.mkdir(parents=True, exist_ok=True)
    out_crit, out_norm = tmp_path / "out-crit", tmp_path / "out-norm"
    out_crit.mkdir(exist_ok=True)
    out_norm.mkdir(exist_ok=True)
    crit_port, norm_port = _free_ports(2)
    (cfg / "cfg.py").write_text(
        "from messagefoundry import inbound, outbound, router, handler, Send, File, MLLP\n"
        "from datetime import time\n"
        "from messagefoundry.config.models import ActiveWindow, Priority, Schedule\n"
        f"inbound({_CRIT!r}, MLLP(port={crit_port}), router='r', priority=Priority.CRITICAL)\n"
        f"inbound({_NORM!r}, MLLP(port={norm_port}), router='r', priority=Priority.NORMAL"
        f"{'' if norm_inbound_auto_start else ', auto_start=False'})\n"
        f"outbound('OB_CRIT_ADT', File(directory={str(out_crit)!r}), "
        f"priority=Priority.CRITICAL{f', schedule={crit_schedule}' if crit_schedule else ''})\n"
        f"outbound('OB_NORM_ADT', File(directory={str(out_norm)!r}), priority=Priority.NORMAL"
        f"{f', schedule={norm_schedule}' if norm_schedule else ''}"
        f"{'' if norm_auto_start else ', auto_start=False'})\n"
        "@router('r')\n"
        "def route(msg):\n"
        "    return ['h']\n"
        "@handler('h')\n"
        "def handle(msg):\n"
        "    return [Send('OB_CRIT_ADT', msg), Send('OB_NORM_ADT', msg)]\n",
        encoding="utf-8",
    )
    return crit_port, norm_port


class _Box(NamedTuple):
    engine: Engine
    live: Path
    staging: Path
    tiered: Path
    scheduled: Path
    gated: Path


@pytest.fixture
async def box(tmp_path: Path) -> AsyncIterator[_Box]:
    """A passive DR box, with ``live`` as its startup dir and ``staging`` and ``tiered`` as two
    more allowed reload roots. The store is encrypted and carries a cold-seed archive of itself,
    so an activation clears its gates."""
    live = tmp_path / "live"
    staging = tmp_path / "staging"
    tiered = tmp_path / "tiered"
    scheduled = tmp_path / "scheduled"
    gated = tmp_path / "gated"
    _write_graph(live, tmp_path, "IB_LIVE_ADT")
    _write_graph(staging, tmp_path, "IB_STAGING_ADT")
    _write_tiered_graph(tiered, tmp_path)
    _write_tiered_graph(scheduled, tmp_path, norm_schedule=_NEVER)
    _write_tiered_graph(gated, tmp_path, norm_auto_start=False)
    store, archive, ss = await _seed(tmp_path)
    engine = Engine(
        store,
        poll_interval=0.05,
        config_dir=live,
        config_reload_roots=[str(staging), str(tiered), str(scheduled), str(gated)],
        store_settings=ss,
        dr_settings=DrSettings(enabled=True, seed_archive=archive),
        egress_settings=EgressSettings(deny_by_default=False),
    )
    # The seed holds a row for a destination none of these graphs declares. A started engine
    # dead-letters it at boot (dead_letter_missing_destinations); these tests never call start(),
    # so do it here, or every release would wait out its whole drain timeout on that one row.
    await store.dead_letter_missing_destinations(set())
    try:
        yield _Box(engine, live, staging, tiered, scheduled, gated)
    finally:
        await engine.stop()


def _inbound_names(engine: Engine) -> set[str]:
    rr = engine.registry_runner
    assert rr is not None
    return set(rr.registry.inbound)


async def _seed_marker(engine: Engine) -> dict[str, object]:
    rows = await engine.store.list_audit(action="dr_seed")
    assert len(rows) == 1
    marker: dict[str, object] = json.loads(rows[0]["detail"])
    return marker


async def _activate_row(engine: Engine) -> dict[str, object]:
    rows = await engine.store.list_audit(action="dr.activate")
    assert len(rows) == 1
    detail: dict[str, object] = json.loads(rows[0]["detail"])
    return detail


def _loaded_digest(engine: Engine) -> str:
    loaded = engine.loaded_config_fingerprint
    assert loaded is not None
    digest = loaded["fingerprint"]
    assert isinstance(digest, str)
    return digest


# --- #3067: the activation parks the below-threshold feeds on a running box -----------------------


async def test_an_activation_parks_the_normal_feed_and_keeps_the_critical_one(box: _Box) -> None:
    """Red before #3067: the runner kept the threshold it was built with (None on a passive box),
    so the activation reload bound both inbounds again."""
    engine = box.engine
    await engine.reload_detail(box.tiered)
    rr = engine.registry_runner
    assert rr is not None
    # A passive box binds no listener, of any tier (vault BACKLOG #3140), and parks every
    # outbound (vault BACKLOG #3262).
    assert not rr.inbound_running(_CRIT) and not rr.inbound_running(_NORM)
    assert set(rr.filtered_inbound()) == {_CRIT, _NORM}
    assert set(rr.filtered_outbound()) == _BOTH_OUTBOUNDS

    coord = engine.dr_coordinator
    assert coord is not None
    await coord.activate(actor="alice")

    assert engine.dr_active is True and rr.dr_threshold is Priority.CRITICAL
    assert rr.inbound_running(_CRIT)
    assert not rr.inbound_running(_NORM)
    assert _NORM in rr.filtered_inbound() and _CRIT not in rr.filtered_inbound()
    assert rr.inbound_failed(_NORM) is None  # parked, not failed
    assert "OB_NORM_ADT" in rr.filtered_outbound()
    assert "OB_CRIT_ADT" not in rr.filtered_outbound()

    # An operator reload while the profile is on keeps the normal feed parked.
    await engine.reload_detail(box.tiered)
    assert rr.inbound_running(_CRIT) and not rr.inbound_running(_NORM)


async def test_a_release_then_a_reload_returns_to_the_passive_bind_set(box: _Box) -> None:
    """Red before #3067 in the other direction: a runner built under the profile kept its threshold
    after a release, so every later reload went on parking the normal outbound. Since vault BACKLOG
    #3140 the released box is passive again, so that reload binds no listener of any tier. Since
    vault BACKLOG #3262 it parks every outbound as well, from the release on."""
    engine = box.engine
    await engine.reload_detail(box.tiered)
    rr = engine.registry_runner
    assert rr is not None
    coord = engine.dr_coordinator
    assert coord is not None
    await coord.activate(actor="alice")
    assert not rr.inbound_running(_NORM)  # control: the profile parked it

    await coord.release(actor="alice")
    assert engine.dr_active is False and rr.dr_threshold is None
    assert rr.dr_standby is Priority.CRITICAL
    assert not rr.inbound_running(_CRIT)  # the release unbound all intake
    # Parked at once, not at the next reload, so the scheduler cannot bind either feed (#3140).
    assert set(rr.filtered_inbound()) == {_CRIT, _NORM}
    assert set(rr.filtered_outbound()) == _BOTH_OUTBOUNDS  # and nothing delivers (#3262)

    await engine.reload_detail(box.tiered)
    assert not rr.inbound_running(_CRIT) and not rr.inbound_running(_NORM)
    assert set(rr.filtered_inbound()) == {_CRIT, _NORM}
    assert set(rr.filtered_outbound()) == _BOTH_OUTBOUNDS


async def _norm_row(engine: Engine, message_id: str) -> dict[str, Any]:
    (row,) = [
        r
        for r in await engine.store.outbox_for(message_id)
        if r["destination_name"] == "OB_NORM_ADT"
    ]
    return dict(row)


async def _until(predicate: Callable[[], Any], timeout: float = 10.0) -> None:
    elapsed = 0.0
    while not await predicate():
        await asyncio.sleep(0.05)
        elapsed += 0.05
        assert elapsed < timeout, "condition not met within timeout"


async def test_a_row_on_a_parked_outbound_is_held_through_the_release(box: _Box) -> None:
    """Red before #3067's hold: the parked lane's worker claimed the row, found no connector and
    charged it a failed attempt every backoff, so a finite max_attempts dead-lettered it. The
    release then waited out its whole drain timeout on it and still recorded drained: true.

    The released box is passive, so the row stays held across the reload that used to deliver it
    (vault BACKLOG #3262)."""
    engine = box.engine
    await engine.reload_detail(box.tiered)
    rr = engine.registry_runner
    assert rr is not None
    coord = engine.dr_coordinator
    assert coord is not None
    await coord.activate(actor="alice")
    assert "OB_NORM_ADT" in rr.filtered_outbound()

    # The critical feed's handler sends to both tiers, as a received message would.
    message_id = await engine.store.enqueue_ingress(
        channel_id=_CRIT,
        raw=ADT,
        control_id="HOLD1",
        message_type="ADT^A01",
        summary="DOE^JANE",
        now=time.time(),
    )

    async def crit_delivered() -> bool:
        rows = await engine.store.outbox_for(message_id)
        return any(r["destination_name"] == "OB_CRIT_ADT" and r["status"] == "done" for r in rows)

    await _until(crit_delivered)  # control: the pipeline ran, and the critical tier delivered
    await asyncio.sleep(0.5)  # ten poll intervals for a worker that would claim the parked row
    held = await _norm_row(engine, message_id)
    assert held["status"] == "pending"
    assert held["attempts"] == 0
    assert rr.outbound_filtered("OB_NORM_ADT") is not None  # it still reads filtered, not stopped
    # An operator start cannot lift a DR park: there is no connector to deliver through.
    with pytest.raises(DrParkedError):
        await rr.start_outbound("OB_NORM_ADT")
    await asyncio.sleep(0.5)
    assert (await _norm_row(engine, message_id))["attempts"] == 0

    started = time.monotonic()
    released = await coord.release(actor="alice")
    assert released.drained is True and released.held_on_parked_outbounds == 1
    assert time.monotonic() - started < 10.0  # the drain did not wait on the held row
    (row,) = await engine.store.list_audit(action="dr.release")
    detail = json.loads(row["detail"])
    assert detail["drained"] is True and detail["held_on_parked_outbounds"] == 1

    await engine.reload_detail(box.tiered)  # the box is passive: the row stays held
    await _assert_still_parked(engine, message_id)
    assert not any((box.tiered.parent / "out-norm").iterdir())  # nothing reached the target


async def _assert_held_as_an_engine_park_after_release(
    engine: Engine, box: _Box, message_id: str
) -> None:
    """After a release and a reload the lane is still parked by the engine, with its row held.
    The released box is passive, so nothing delivers (vault BACKLOG #3262). The engine-park
    marker is what a later reload lifts, so a door that had turned the park into an operator
    pause would show here as a missing marker."""
    rr = engine.registry_runner
    assert rr is not None
    coord = engine.dr_coordinator
    assert coord is not None
    await coord.release(actor="alice")
    await engine.reload_detail(box.tiered)

    await _assert_still_parked(engine, message_id)
    assert "OB_NORM_ADT" in rr._gate_parked


async def _until_only_row_done(engine: Engine, message_id: str) -> None:
    """Wait until the message's one outbound row is delivered."""

    async def delivered() -> bool:
        (row,) = await engine.store.outbox_for(message_id)
        return bool(row["status"] == "done")

    await _until(delivered)


async def _activate_with_a_held_row(engine: Engine) -> str:
    """Activate, then queue one row for the parked normal-tier outbound. Returns its message id."""
    coord = engine.dr_coordinator
    assert coord is not None
    await coord.activate(actor="alice")
    rr = engine.registry_runner
    assert rr is not None
    assert rr.outbound_filtered("OB_NORM_ADT") is not None
    return await engine.store.enqueue_message(
        channel_id=_CRIT, raw=ADT, deliveries=[("OB_NORM_ADT", ADT)], now=time.time()
    )


async def _assert_still_parked(engine: Engine, message_id: str) -> None:
    """The lane is as the profile parked it: filtered, paused and quiesced (never "stopping"), so
    purge is allowed, and its row is held with no attempt charged."""
    rr = engine.registry_runner
    assert rr is not None
    await asyncio.sleep(0.3)  # several poll intervals for a worker that would claim the row
    assert rr.outbound_filtered("OB_NORM_ADT") is not None
    assert rr.outbound_status("OB_NORM_ADT") == "stopped"
    assert rr.outbound_quiesced("OB_NORM_ADT")
    row = await _norm_row(engine, message_id)
    assert row["status"] == "pending" and row["attempts"] == 0


@pytest.mark.parametrize("door", ["start", "stop", "restart"])
async def test_an_operator_door_on_a_dr_parked_outbound_is_refused(box: _Box, door: str) -> None:
    """Start, stop and restart of a DR-parked outbound refuse, and the lane is still the engine's
    park after the release.

    Red at 15d1d9637b for each door in its own way. A start was deferred rather than refused. A
    stop dropped the engine-park marker, so no reload after release lifted the lane and it read
    "stopping" for good. A restart had to skip its stop half to avoid that."""
    engine = box.engine
    await engine.reload_detail(box.tiered)
    rr = engine.registry_runner
    assert rr is not None
    message_id = await _activate_with_a_held_row(engine)

    with pytest.raises(DrParkedError, match="parked by the DR run-profile") as refused:
        await getattr(rr, f"{door}_outbound")("OB_NORM_ADT")
    # The API's `from None` over this error is listed SAFE in test_from_none_is_not_redaction.py
    # because it is raised with no chain. Pin that, since `from None` would not hide one.
    assert refused.value.__cause__ is None and refused.value.__context__ is None
    await _assert_still_parked(engine, message_id)

    await _assert_held_as_an_engine_park_after_release(engine, box, message_id)


async def test_the_api_answers_409_for_each_door_on_a_dr_parked_outbound(box: _Box) -> None:
    """The refusal reaches the operator as a 409 with the reason, not a 200 reading running false."""
    engine = box.engine
    await engine.reload_detail(box.tiered)
    message_id = await _activate_with_a_held_row(engine)
    client, _app = await _admin_client(engine, deadline=30.0)
    async with client:
        for door in ("start", "stop", "restart"):
            r = await client.post(f"/connections/OB_NORM_ADT/{door}")
            assert r.status_code == 409, (door, r.text)
            assert "parked by the DR run-profile" in r.json()["detail"]
    await _assert_still_parked(engine, message_id)


async def test_an_alert_rule_restart_on_a_dr_parked_outbound_is_logged_and_does_nothing(
    box: _Box, caplog: pytest.LogCaptureFixture
) -> None:
    """An alert rule's automatic restart is refused like an operator's, logged once at INFO, and
    raises nothing for the notifier to report as a failure."""
    engine = box.engine
    await engine.reload_detail(box.tiered)
    message_id = await _activate_with_a_held_row(engine)

    with caplog.at_level(logging.INFO, logger="messagefoundry.api.app"):
        await _alert_control_action(engine, "restart_outbound", "OB_NORM_ADT", default_target=False)
    refusals = [r for r in caplog.records if "DR run-profile parks it" in r.getMessage()]
    assert len(refusals) == 1 and refusals[0].levelno == logging.INFO
    await _assert_still_parked(engine, message_id)

    await _assert_held_as_an_engine_park_after_release(engine, box, message_id)


async def test_an_alert_rule_restart_of_a_dr_parked_inbound_does_nothing(box: _Box) -> None:
    """An operator start of a parked inbound overrides the profile; an alert rule's restart is the
    engine, and must leave the inbound parked and unbound."""
    engine = box.engine
    await engine.reload_detail(box.tiered)
    rr = engine.registry_runner
    assert rr is not None
    coord = engine.dr_coordinator
    assert coord is not None
    await coord.activate(actor="alice")
    assert rr.inbound_filtered(_NORM) is not None  # control: the profile parked it

    await _alert_control_action(engine, "restart_inbound", _NORM, default_target=False)
    assert not rr.inbound_running(_NORM)
    assert rr.inbound_filtered(_NORM) is not None


async def test_an_operator_pause_survives_a_release_and_the_next_activation(
    box: _Box,
) -> None:
    """A lane the operator paused is the operator's after a release and after the activation
    that follows it. Red at 15d1d9637b in an older shape: an alert rule's restart marked a
    paused lane as an engine park, so a later reload brought up a lane the operator had paused.

    A passive box refuses a stop (vault BACKLOG #3262), so the pause is made while the box is
    active, on the critical lane the profile leaves running."""
    engine = box.engine
    await engine.reload_detail(box.tiered)
    rr = engine.registry_runner
    assert rr is not None
    with pytest.raises(DrParkedError, match="POST /dr/activate"):
        await rr.stop_outbound("OB_CRIT_ADT")  # passive: the lane is the engine's to hold
    coord = engine.dr_coordinator
    assert coord is not None
    await coord.activate(actor="alice")
    await rr.stop_outbound("OB_CRIT_ADT")  # the operator's pause

    await coord.release(actor="alice")
    # Queued after the release, whose drain would wait out its timeout on a paused lane's row.
    message_id = await engine.store.enqueue_message(
        channel_id=_CRIT, raw=ADT, deliveries=[("OB_CRIT_ADT", ADT)], now=time.time()
    )
    await engine.reload_detail(box.tiered)
    # An alert rule's restart is refused like any door, and must not make the pause the engine's.
    await _alert_control_action(engine, "restart_outbound", "OB_CRIT_ADT", default_target=False)
    assert rr.outbound_filtered("OB_CRIT_ADT") is not None  # passive: parked with the rest
    assert "OB_CRIT_ADT" not in rr._gate_parked  # and still not the engine's to lift

    await engine._dr_activate_profile()
    await asyncio.sleep(0.3)
    assert rr.outbound_filtered("OB_CRIT_ADT") is None  # no longer the DR's
    assert rr.outbound_status("OB_CRIT_ADT") == "stopped"  # still the operator's pause
    (row,) = await engine.store.outbox_for(message_id)
    assert row["status"] == "pending" and row["attempts"] == 0

    await rr.start_outbound("OB_CRIT_ADT")  # control: the operator's own start delivers it
    await _until_only_row_done(engine, message_id)


async def test_a_start_disabled_dr_parked_outbound_is_refused_until_the_profile_admits_it(
    box: _Box,
) -> None:
    """An ``auto_start=False`` lane: the operator's start under DR is refused out loud, rather than
    accepted and then lost to the release reload's auto_start gate as at 15d1d9637b. The released
    box is passive, so the start is still refused there, and names the activation (vault BACKLOG
    #3262)."""
    engine = box.engine
    await engine.reload_detail(box.gated)
    rr = engine.registry_runner
    assert rr is not None
    assert rr.outbound_status("OB_NORM_ADT") == "stopped"  # control: the gate parked it
    message_id = await _activate_with_a_held_row(engine)
    with pytest.raises(DrParkedError):
        await rr.start_outbound("OB_NORM_ADT")

    coord = engine.dr_coordinator
    assert coord is not None
    await coord.release(actor="alice")
    await engine.reload_detail(box.gated)
    await _assert_still_parked(engine, message_id)
    with pytest.raises(DrParkedError, match="POST /dr/activate"):
        await rr.start_outbound("OB_NORM_ADT")
    await _assert_still_parked(engine, message_id)


async def test_a_dr_parked_outbound_can_be_purged(box: _Box) -> None:
    """Purge needs a quiesced lane. A DR-parked lane is one, and a refused stop leaves it so."""
    engine = box.engine
    await engine.reload_detail(box.tiered)
    rr = engine.registry_runner
    assert rr is not None
    message_id = await _activate_with_a_held_row(engine)
    with pytest.raises(DrParkedError):
        await rr.stop_outbound("OB_NORM_ADT")
    client, app = await _admin_client(engine, deadline=30.0)
    # A purge takes a proof bound to it (vault BACKLOG #2625); this test is about the lane.
    token = client.headers["Authorization"].removeprefix("Bearer ")
    app.state.auth._grant_action_step_up(hash_token(token), STEP_UP_ACTION_CONNECTION_PURGE)
    async with client:
        r = await asyncio.wait_for(client.post("/connections/OB_NORM_ADT/purge"), 10)
    assert r.status_code == 200, r.text
    assert r.json()["cancelled"] == 1
    assert (await _norm_row(engine, message_id))["status"] != "pending"


async def test_a_second_stop_of_a_paused_outbound_leaves_it_stopped(box: _Box) -> None:
    """Not DR: the root of the stuck stop. Red before #3067 round 5: the second stop cleared the
    lane's quiescence, and the dispatcher's pause of an already-paused lane never set it again, so
    the lane read "stopping" for good and purge was refused."""
    engine = box.engine
    await engine.reload_detail(box.tiered)
    rr = engine.registry_runner
    assert rr is not None
    await engine._dr_activate_profile()  # a passive box refuses a stop (vault BACKLOG #3262)
    await rr.stop_outbound("OB_CRIT_ADT")

    async def quiesced() -> bool:
        return rr.outbound_quiesced("OB_CRIT_ADT")

    await _until(quiesced)  # control: the first stop quiesces
    await rr.stop_outbound("OB_CRIT_ADT")
    assert rr.outbound_status("OB_CRIT_ADT") == "stopped"
    assert rr.outbound_quiesced("OB_CRIT_ADT")


async def test_a_calendar_parked_outbound_unscheduled_while_dr_parks_it_comes_up_when_dr_lets_go(
    box: _Box, caplog: pytest.LogCaptureFixture
) -> None:
    """A reload removes the schedule of a lane the calendar parked, while DR parks that lane too.
    The scheduler's resume is refused and logged, and the lane stays the calendar's until the
    first reload that no longer parks it. Red at 638136f79a: the unscheduled resume met the DR
    park, left the lane paused with no engine-park marker, and no later reload lifted it.

    The calendar can only park a lane that is running, and on a DR box that is a lane at or
    above the threshold while the box is active (vault BACKLOG #3262). So the DR park here is the
    passive one a release applies, and the activation that follows is what lets go."""
    engine = box.engine
    await engine.reload_detail(box.tiered)
    rr = engine.registry_runner
    assert rr is not None
    coord = engine.dr_coordinator
    assert coord is not None
    await coord.activate(actor="alice")
    _write_tiered_graph(box.scheduled, box.scheduled.parent, crit_schedule=_NEVER)
    await engine.reload_detail(box.scheduled)

    async def calendar_parked() -> bool:
        return "OB_CRIT_ADT" in rr._schedule_parked

    await _until(calendar_parked)  # control: the calendar holds it down
    await coord.release(actor="alice")
    message_id = await engine.store.enqueue_message(
        channel_id=_CRIT, raw=ADT, deliveries=[("OB_CRIT_ADT", ADT)], now=time.time()
    )
    with caplog.at_level(logging.INFO, logger="messagefoundry.pipeline.wiring_runner"):
        await engine.reload_detail(box.tiered)  # the same graph with the schedule gone
    refusals = [r for r in caplog.records if "but DR parks it" in r.getMessage()]
    assert len(refusals) == 1
    await asyncio.sleep(0.3)  # several poll intervals for a worker that would claim the row
    assert rr.outbound_filtered("OB_CRIT_ADT") is not None
    assert "OB_CRIT_ADT" in rr._schedule_parked
    (row,) = await engine.store.outbox_for(message_id)
    assert row["status"] == "pending" and row["attempts"] == 0

    await engine._dr_activate_profile()
    await _until_only_row_done(engine, message_id)
    assert rr.outbound_status("OB_CRIT_ADT") == "running"


async def test_an_activation_leaves_a_lane_its_calendar_has_closed_parked(box: _Box) -> None:
    """A critical outbound whose window is closed holds a row when the box is activated. The
    activation's reload must not deliver it. Red before the repair: the reload lifted the passive
    park and the lane ran until the scheduler's own stop got the reload lock."""
    engine = box.engine
    _write_tiered_graph(box.scheduled, box.scheduled.parent, crit_schedule=_NEVER)
    await engine.reload_detail(box.scheduled)
    rr = engine.registry_runner
    assert rr is not None
    message_id = await engine.store.enqueue_message(
        channel_id=_CRIT, raw=ADT, deliveries=[("OB_CRIT_ADT", ADT)], now=time.time()
    )

    await engine._dr_activate_profile()
    await asyncio.sleep(0.5)  # ten poll intervals for a lane that would claim the row
    (row,) = await engine.store.outbox_for(message_id)
    assert row["status"] == "pending" and row["attempts"] == 0
    assert rr.outbound_filtered("OB_CRIT_ADT") is None  # DR has let go of it
    assert "OB_CRIT_ADT" in rr._schedule_parked  # and the calendar holds it
    assert not rr.outbound_running("OB_CRIT_ADT")

    await engine.reload_detail(box.tiered)  # control: with the schedule gone it delivers
    await _until_only_row_done(engine, message_id)


async def test_a_release_does_not_wait_out_its_drain_on_a_row_its_calendar_holds(
    box: _Box, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #6781: a row on an outbound whose window is closed cannot drain until the window
    opens, as a row on a lane the engine parks cannot. ``engine_parked_outbounds`` left the
    calendar's park out, so the release waited out its whole drain bound on that row and recorded
    it as not drained. Red before the fix: drained false, held 0."""
    engine = box.engine
    await engine.reload_detail(box.tiered)
    rr = engine.registry_runner
    assert rr is not None
    real_drain = engine._drain_pipeline

    async def short_drain() -> tuple[int, int]:
        return await real_drain(timeout=3.0)

    monkeypatch.setattr(engine, "_drain_pipeline", short_drain)
    coord = engine.dr_coordinator
    assert coord is not None
    await coord.activate(actor="alice")
    _write_tiered_graph(box.scheduled, box.scheduled.parent, crit_schedule=_NEVER)
    await engine.reload_detail(box.scheduled)

    async def calendar_parked() -> bool:
        return "OB_CRIT_ADT" in rr._schedule_parked

    await _until(calendar_parked)  # control: the calendar holds it down
    assert "OB_CRIT_ADT" in rr.engine_parked_outbounds()
    message_id = await engine.store.enqueue_message(
        channel_id=_CRIT, raw=ADT, deliveries=[("OB_CRIT_ADT", ADT)], now=time.time()
    )
    released = await coord.release(actor="alice")
    assert released.drained is True and released.held_on_parked_outbounds == 1
    (row,) = await engine.store.outbox_for(message_id)
    assert row["status"] == "pending" and row["attempts"] == 0


async def test_a_release_drain_that_times_out_is_not_recorded_as_drained(
    box: _Box, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``drained`` is true only when the drainable rows drained; a row on a lane that is not
    parked and cannot deliver keeps it false."""
    engine = box.engine
    await engine.reload_detail(box.tiered)
    rr = engine.registry_runner
    assert rr is not None
    real_drain = engine._drain_pipeline

    async def short_drain() -> tuple[int, int]:
        return await real_drain(timeout=0.3)

    monkeypatch.setattr(engine, "_drain_pipeline", short_drain)
    coord = engine.dr_coordinator
    assert coord is not None
    await coord.activate(actor="alice")
    # Paused while active: a passive box refuses a stop (vault BACKLOG #3262).
    await rr.stop_outbound("OB_CRIT_ADT")  # an operator pause: drainable in principle, not now
    await engine.store.enqueue_message(
        channel_id=_CRIT, raw=ADT, deliveries=[("OB_CRIT_ADT", ADT)], now=time.time()
    )
    await coord.release(actor="alice")

    (row,) = await engine.store.list_audit(action="dr.release")
    detail = json.loads(row["detail"])
    assert detail["drained"] is False and detail["held_on_parked_outbounds"] == 0


async def test_a_reload_that_fails_after_the_threshold_is_set_puts_it_back(
    box: _Box, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The one case the rollback exists for: the threshold is on the runner and the re-apply
    fails. Red under a missing rollback, which leaves CRITICAL on a box reported not active."""
    engine = box.engine
    await engine.reload_detail(box.tiered)
    rr = engine.registry_runner
    assert rr is not None
    seen: list[object] = []

    async def failing_reload(registry: object = None, **_kw: Any) -> None:
        seen.append((rr.dr_threshold, rr.dr_standby))
        raise OSError("a listener could not bind")

    monkeypatch.setattr(rr, "reload", failing_reload)
    coord = engine.dr_coordinator
    assert coord is not None
    with pytest.raises(DrActivationError) as caught:
        await coord.activate(actor="alice")

    assert caught.value.kind == "profile"
    assert seen == [(Priority.CRITICAL, None)]  # control: the threshold was on when the reload ran
    assert rr.dr_threshold is None and rr.dr_standby is Priority.CRITICAL
    assert coord.active is False and engine.dr_active is False


async def test_a_refused_activation_puts_the_threshold_back(
    box: _Box, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The latch and the runner's threshold go back together, so a later reload on a box the
    coordinator reports as not active parks nothing."""
    engine = box.engine
    await engine.reload_detail(box.tiered)
    rr = engine.registry_runner
    assert rr is not None

    async def refuse(registry: object) -> None:
        raise WiringError("a trust anchor this graph names is not readable")

    real_preflight = engine.preflight_registry
    monkeypatch.setattr(engine, "preflight_registry", refuse)
    coord = engine.dr_coordinator
    assert coord is not None
    with pytest.raises(DrActivationError) as caught:
        await coord.activate(actor="alice")

    assert caught.value.kind == "profile"
    # The preflight refused it before any bind, so the reason says so (vault BACKLOG #3094).
    assert "stopped at its preflight" in str(caught.value)
    assert "not readable" in str(caught.value)
    assert coord.active is False and engine.dr_active is False
    assert rr.dr_threshold is None and rr.dr_standby is Priority.CRITICAL
    assert not rr.inbound_running(_CRIT) and not rr.inbound_running(_NORM)
    monkeypatch.setattr(engine, "preflight_registry", real_preflight)
    await engine.reload_detail(box.tiered)
    assert not rr.inbound_running(_CRIT) and not rr.inbound_running(_NORM)  # still passive
    assert set(rr.filtered_outbound()) == _BOTH_OUTBOUNDS  # and delivering nothing (#3262)


async def test_an_activation_preflights_the_running_graph_and_does_not_guard_it(
    box: _Box, monkeypatch: pytest.MonkeyPatch
) -> None:
    """vault BACKLOG #2184: the activation runs the registry preflight over the graph the runner
    holds, and not the registry guard, which judged that graph when it loaded. Red if the
    preflight call goes, or if a guard call is added."""
    engine = box.engine
    await engine.reload_detail(box.tiered)
    rr = engine.registry_runner
    assert rr is not None
    running = rr.registry
    guarded: list[object] = []
    preflighted: list[object] = []
    real_preflight = engine.preflight_registry

    async def spy_preflight(registry: Any, env_values: Any = None) -> None:
        preflighted.append(registry)
        await real_preflight(registry, env_values)

    # The guard callable itself, not the guard_registry wrapper, so a direct call to either counts.
    monkeypatch.setattr(engine, "_registry_guard", guarded.append)
    monkeypatch.setattr(engine, "preflight_registry", spy_preflight)
    coord = engine.dr_coordinator
    assert coord is not None
    await coord.activate(actor="alice")

    assert engine.dr_active is True
    assert len(preflighted) == 1 and preflighted[0] is running
    assert guarded == []
    # Control: the guard spy does record a call, so the empty list above is the activation's.
    await engine.reload_detail(box.tiered)
    assert len(guarded) == 1


# --- the activation applies the running graph, not the disk ----------------------------------------


async def test_a_dr_activation_keeps_the_graph_an_operator_reloaded(box: _Box) -> None:
    """Red before #2840: the activation reloaded ``live`` and IB_LIVE_ADT came back."""
    engine = box.engine
    await engine.reload_detail(box.live)
    assert _inbound_names(engine) == {"IB_LIVE_ADT"}  # control: the startup graph went live
    await engine.reload_detail(box.staging)  # the operator's deliberate reload
    assert _inbound_names(engine) == {"IB_STAGING_ADT"}

    coord = engine.dr_coordinator
    assert coord is not None
    await coord.activate(actor="alice")

    assert engine.dr_active is True
    assert _inbound_names(engine) == {"IB_STAGING_ADT"}
    assert engine.last_reload_dir == box.staging.resolve()


async def test_bytes_edited_after_the_reload_are_recorded_and_not_applied(
    box: _Box, caplog: pytest.LogCaptureFixture
) -> None:
    """Red before #3067: the activation reloaded the dir, so an edit nobody approved went live."""
    engine = box.engine
    await engine.reload_detail(box.staging)
    activated = _loaded_digest(engine)
    _write_graph(box.staging, box.staging.parent, "IB_EDITED_ADT")  # nobody approved this
    on_disk = fp.config_fingerprint(box.staging)
    assert on_disk != activated  # control: the disk really moved

    coord = engine.dr_coordinator
    assert coord is not None
    with caplog.at_level(logging.WARNING, logger="messagefoundry.pipeline.engine"):
        await coord.activate(actor="alice")

    assert _inbound_names(engine) == {"IB_STAGING_ADT"}  # the in-memory graph, not the edit
    assert _loaded_digest(engine) == activated
    row = await _activate_row(engine)
    assert row["config_fingerprint"] == activated
    assert row["disk_config"] == "differs"
    assert row["disk_config_fingerprint"] == on_disk
    assert (await _seed_marker(engine))["config_fingerprint"] == activated
    drift = [r.getMessage() for r in caplog.records if "now differs on disk" in r.getMessage()]
    assert len(drift) == 1
    assert activated in drift[0] and on_disk in drift[0] and "IB_EDITED_ADT" not in drift[0]
    # The operator's gated reload is what applies it.
    await engine.reload_detail(box.staging)
    assert _inbound_names(engine) == {"IB_EDITED_ADT"}


async def test_an_unchanged_dir_is_recorded_as_matching(box: _Box) -> None:
    engine = box.engine
    await engine.reload_detail(box.staging)
    coord = engine.dr_coordinator
    assert coord is not None
    await coord.activate(actor="alice")

    row = await _activate_row(engine)
    assert row["config_fingerprint"] == _loaded_digest(engine)
    assert row["disk_config"] == "matches"
    assert "disk_config_fingerprint" not in row


async def test_a_digest_that_left_a_file_out_matches_only_like_for_like(box: _Box) -> None:
    """Vault BACKLOG #3765, item 23: the fold does not hash what a digest left out, so the running
    digest can fold to the disk's value over other files. The check compared the folds alone and
    recorded ``matches`` for files it never saw."""
    engine = box.engine
    await engine.reload_detail(box.staging)
    loaded = engine.loaded_config_fingerprint
    assert loaded is not None
    engine.loaded_config_fingerprint = {**loaded, fp.UNREADABLE_FILES_KEY: ["environments/x.toml"]}
    coord = engine.dr_coordinator
    assert coord is not None
    await coord.activate(actor="alice")

    row = await _activate_row(engine)
    assert row["config_fingerprint"] == loaded["fingerprint"]
    assert row["disk_config"] == "differs"
    assert row["disk_config_fingerprint"] == loaded["fingerprint"], "the folds alone match"
    assert row["disk_config_left_out"] == ["environments/x.toml"]


async def test_a_partial_running_digest_says_so_when_the_dir_cannot_be_read(box: _Box) -> None:
    """The early returns: a verdict of ``unreadable`` still must not read as a whole digest."""
    engine = box.engine
    await engine.reload_detail(box.staging)
    loaded = engine.loaded_config_fingerprint
    assert loaded is not None
    engine.loaded_config_fingerprint = {**loaded, fp.UNREADABLE_FILES_KEY: ["environments/x.toml"]}
    shutil.rmtree(box.staging)
    coord = engine.dr_coordinator
    assert coord is not None
    await coord.activate(actor="alice")

    row = await _activate_row(engine)
    assert row["disk_config"] == "unreadable"
    assert row["disk_config_left_out"] == ["environments/x.toml"]


async def test_a_whole_match_records_nothing_left_out(box: _Box) -> None:
    engine = box.engine
    await engine.reload_detail(box.staging)
    coord = engine.dr_coordinator
    assert coord is not None
    await coord.activate(actor="alice")
    assert "disk_config_left_out" not in await _activate_row(engine)


async def test_an_activation_succeeds_with_the_config_dir_removed(
    box: _Box, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Red at 7a59a4bd24 and at #2840's preflight: a gone dir aborted the activation. The
    activation no longer reads it, so it goes ahead, runs the takeover hook, and records that the
    disk could not be read."""
    engine = box.engine
    await engine.reload_detail(box.staging)
    activated = _loaded_digest(engine)
    shutil.rmtree(box.staging)
    coord = engine.dr_coordinator
    assert coord is not None
    hooks: list[str] = []
    real_hook = coord._run_vip_hook

    async def spy(command: str, *, phase: str, actor: str, now: float) -> bool:
        hooks.append(phase)
        return await real_hook(command, phase=phase, actor=actor, now=now)

    monkeypatch.setattr(coord, "_run_vip_hook", spy)

    result = await coord.activate(actor="alice")

    assert result.active is True and engine.dr_active is True
    assert hooks == ["takeover"]
    assert _inbound_names(engine) == {"IB_STAGING_ADT"}
    assert await engine.store.list_audit(action="dr_activation_aborted") == []
    row = await _activate_row(engine)
    assert row["config_fingerprint"] == activated
    assert row["disk_config"] == "unreadable"
    assert isinstance(row["disk_config_error"], str) and row["disk_config_error"]
    # The marker carries the running graph's digest, not None and not an empty bundle's.
    assert (await _seed_marker(engine))["config_fingerprint"] == activated


async def test_a_dir_that_goes_during_the_takeover_hook_does_not_abort(
    box: _Box, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Red at #2840: the profile step reloaded the dir after the hook, so a dir that went while
    the VIP moved left the VIP on a box not running the profile."""
    engine = box.engine
    await engine.reload_detail(box.staging)
    coord = engine.dr_coordinator
    assert coord is not None

    async def hook_removes_the_dir(command: str, *, phase: str, actor: str, now: float) -> bool:
        shutil.rmtree(box.staging)
        return True

    monkeypatch.setattr(coord, "_run_vip_hook", hook_removes_the_dir)

    result = await coord.activate(actor="alice")

    assert result.active is True and engine.dr_active is True
    assert _inbound_names(engine) == {"IB_STAGING_ADT"}
    assert (await _activate_row(engine))["disk_config"] == "unreadable"


async def test_a_drift_check_that_raises_does_not_undo_the_activation(
    box: _Box, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The check runs after the graph is live. A raise there used to reach the coordinator, which
    recorded an abort and reported the box as not active while it served the profile."""
    engine = box.engine
    await engine.reload_detail(box.tiered)
    rr = engine.registry_runner
    assert rr is not None

    async def broken(path: Path) -> tuple[dict[str, object] | None, str | None]:
        raise RuntimeError("the fingerprint module failed")

    monkeypatch.setattr(engine, "fingerprint_bundle", broken)
    coord = engine.dr_coordinator
    assert coord is not None
    result = await coord.activate(actor="alice")

    assert result.active is True and coord.active is True and engine.dr_active is True
    assert not rr.inbound_running(_NORM)
    assert await engine.store.list_audit(action="dr_activation_aborted") == []
    row = await _activate_row(engine)
    assert row["disk_config"] == "unreadable"
    assert "the fingerprint module failed" in str(row["disk_config_error"])


async def test_a_running_graph_with_no_digest_is_recorded_as_unknown(box: _Box) -> None:
    """With nothing to compare, the verdict is ``unknown``, not ``differs``."""
    engine = box.engine
    await engine.reload_detail(box.staging)
    engine.loaded_config_fingerprint = None  # as when the load could not read its bundle
    coord = engine.dr_coordinator
    assert coord is not None
    await coord.activate(actor="alice")

    row = await _activate_row(engine)
    assert row["config_fingerprint"] is None
    assert row["disk_config"] == "unknown"
    assert row["disk_config_fingerprint"] == fp.config_fingerprint(box.staging)


async def test_convergence_still_reloads_the_startup_dir(box: _Box) -> None:
    """Each node converges on its own startup dir, so a convergence after an operator reload from
    another root still loads ``live``."""
    engine = box.engine
    await engine.reload_detail(box.staging)
    assert _inbound_names(engine) == {"IB_STAGING_ADT"}  # control: the operator's graph runs

    await engine._converge_reload(1)

    assert _inbound_names(engine) == {"IB_LIVE_ADT"}


# --- #2839: the seed marker's digest ---------------------------------------------------------------


async def test_the_seed_marker_carries_the_running_graphs_digest(box: _Box) -> None:
    """Red before #2839: the marker carried the startup dir's digest after a reload elsewhere."""
    engine = box.engine
    await engine.reload_detail(box.staging)
    coord = engine.dr_coordinator
    assert coord is not None
    await coord.activate(actor="alice")

    marker = await _seed_marker(engine)
    assert marker["config_fingerprint"] == fp.config_fingerprint(box.staging)
    assert marker["config_fingerprint"] != fp.config_fingerprint(box.live)  # the two differ


async def test_a_file_name_that_is_not_utf8_does_not_fail_dr(box: _Box) -> None:
    """Red before #2839: reading ``dr_coordinator`` raised UnicodeEncodeError."""
    engine = box.engine
    try:
        (box.live / "environments").mkdir()
        (box.live / "environments" / _BAD_NAME).write_text("", encoding="utf-8")
    except (OSError, UnicodeEncodeError) as exc:
        pytest.skip(f"this file system refuses a name that is not UTF-8: {type(exc).__name__}")
    with pytest.raises(UnicodeEncodeError):
        fp.config_fingerprint(box.live)  # control: the fold really refuses this bundle

    await engine.reload_detail(box.live)  # a reload tolerates it already (#2597)
    coord = engine.dr_coordinator
    assert coord is not None
    result = await coord.activate(actor="alice")
    assert result.active is True
    assert (await _seed_marker(engine))["config_fingerprint"] is None
    assert (await _activate_row(engine))["disk_config"] == "unreadable"

    released = await coord.release(actor="alice")
    assert released.active is False


async def test_the_dr_fingerprint_is_not_taken_on_the_event_loop(
    box: _Box, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Red before #2839: the property called config_fingerprint on the loop's own thread."""
    engine = box.engine
    await engine.reload_detail(box.live)
    loop_thread = threading.get_ident()
    seen: list[tuple[str, int]] = []

    def spy(name: str) -> Callable[[str | Path], Any]:
        real = getattr(fp, name)

        def wrapped(directory: str | Path) -> Any:
            seen.append((name, threading.get_ident()))
            return real(directory)

        return wrapped

    # Both: the old property called the plain one, fingerprint_bundle calls the detail one.
    for name in ("config_fingerprint", "config_fingerprint_detail"):
        monkeypatch.setattr(fp, name, spy(name))

    coord = engine.dr_coordinator
    assert coord is not None
    assert seen == []  # building the coordinator read no file
    await coord.activate(actor="alice")

    # Control: the drift check fingerprinted the dir during the activation, so the calls checked
    # below are not an empty list.
    assert seen, "the activation took no digest of the config dir"
    assert all(thread != loop_thread for _name, thread in seen), seen


# --- vault BACKLOG #3094: activation follow-ups from engine PR 2057 --------------------------------


def _short_engine_takeover(engine: Engine, seconds: float = 0.5) -> Any:
    """Shorten ``[dr].takeover_timeout_seconds`` for the engine's own bounds only, and return the
    coordinator. It is built first, so it keeps the settings it was built with. Its restore-verify
    step then keeps the default bound, which a loaded runner can need more than 0.5s of."""
    coord = engine.dr_coordinator
    assert coord is not None
    engine._dr_settings = engine.dr_settings.model_copy(
        update={"takeover_timeout_seconds": seconds}
    )
    return coord


async def _marker_hashes(engine: Engine) -> list[str]:
    """The row hash of each dr_seed marker, oldest first."""
    rows = await engine.store.list_audit(action="dr_seed")
    return [str(r["row_hash"]) for r in reversed(rows)]


def _spy_hook(coord: Any, monkeypatch: pytest.MonkeyPatch, hooks: list[str]) -> None:
    """Configure a takeover hook, record each hook phase, and answer as a hook that exited 0."""
    coord._settings = coord.settings.model_copy(update={"takeover_hook": "the-hook"})

    async def ran(command: str, *, phase: str, actor: str, now: float) -> bool:
        hooks.append(phase)
        # What the real hook runner records once a takeover hook's process starts.
        if phase == "takeover" and coord._attempt is not None:
            coord._attempt.hook_ran = True
        return True

    monkeypatch.setattr(coord, "_run_vip_hook", ran)


async def test_a_step_4_preflight_that_does_not_answer_aborts_within_the_takeover_bound(
    box: _Box, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Item 3. Red at origin/main 1d55295f66: the trust-anchor preflights in step 4 ran under the
    coordinator lock with no bound. A share that stopped answering held the activation, and every
    later activate or release waiting on that lock, for good."""
    engine = box.engine
    coord = _short_engine_takeover(engine)
    await engine.reload_detail(box.tiered)
    rr = engine.registry_runner
    assert rr is not None

    async def hang(registry: object) -> None:
        await asyncio.Event().wait()

    monkeypatch.setattr(engine, "preflight_registry", hang)
    with pytest.raises(DrActivationError) as caught:
        await asyncio.wait_for(coord.activate(actor="alice"), 60)

    assert caught.value.kind == "profile"
    assert "did not answer within 0.5s" in str(caught.value)
    # Round 3, item 5. Red at aaab583091: the reason said the engine could not bind the priority
    # feeds, though the preflight stopped it before any bind.
    assert "stopped at its preflight" in str(caught.value)
    assert "could not bind" not in str(caught.value)
    assert coord.active is False and engine.dr_active is False
    assert rr.dr_threshold is None and rr.dr_standby is Priority.CRITICAL
    assert not rr.inbound_running(_CRIT) and not rr.inbound_running(_NORM)
    (row,) = await _rows(engine.store, "dr_activation_aborted")
    assert row["kind"] == "profile"


@pytest.mark.parametrize("lost", ["before_the_profile_step", "during_the_preflight"])
async def test_an_activation_on_a_lease_lost_node_names_the_lease_in_its_abort(
    box: _Box, monkeypatch: pytest.MonkeyPatch, lost: str
) -> None:
    """Regression 2 of the hold on engine PR 3136: the runner refuses the profile's reload on such
    a node, and the abort row said the engine could not bind the feeds and handed on the reload
    refusal's own instruction. It now names the lease, says nothing bound, and the box stays
    passive. Reached only by an embedder that skips the settings check refusing [dr] with
    [cluster], so the coordinator is swapped in by hand, and put back before teardown.

    BACKLOG #5906: an activation reads the lease before its store and hook steps and aborts there
    with kind "lease" (tests/test_runner_doors_not_running.py), so those reads are made to pass
    here. A lease lost before the profile step is refused by the engine's own read, before the
    preflight; one lost during the preflight is refused by the runner's, which this case keeps
    covered."""
    engine = box.engine
    coord = engine.dr_coordinator
    assert coord is not None
    await engine.reload_detail(box.tiered)
    rr = engine.registry_runner
    assert rr is not None and rr.running
    not_leading = _LeaseCoordinator()
    not_leading.leader = False
    monkeypatch.setattr(coord, "_not_leading", lambda: False)
    preflight = engine._dr_preflight
    preflights: list[object] = []
    if lost == "before_the_profile_step":
        monkeypatch.setattr(rr, "_coordinator", not_leading)
        assert rr.lease_lost

        async def recorded_preflight(*args: Any, **kwargs: Any) -> Any:
            preflights.append(args)
            return await preflight(*args, **kwargs)

        monkeypatch.setattr(engine, "_dr_preflight", recorded_preflight)
    else:

        async def losing_preflight(*args: Any, **kwargs: Any) -> Any:
            preflights.append(args)
            monkeypatch.setattr(rr, "_coordinator", not_leading)
            return await preflight(*args, **kwargs)

        monkeypatch.setattr(engine, "_dr_preflight", losing_preflight)
    with pytest.raises(DrActivationError) as caught:
        await coord.activate(actor="alice")
    monkeypatch.undo()
    assert caught.value.kind == "profile"
    text = str(caught.value)
    assert "no longer holds the cluster lease" in text and "stays passive" in text
    assert "could not bind" not in text and "reload on the leader" not in text
    assert coord.active is False and engine.dr_active is False
    assert not rr.inbound_running(_CRIT) and not rr.inbound_running(_NORM)
    (row,) = await _rows(engine.store, "dr_activation_aborted")
    assert row["kind"] == "profile" and "cluster lease" in str(row["reason"])
    if lost == "before_the_profile_step":
        # The engine's own read refused it, not the runner's: the preflight never ran.
        assert preflights == []
    else:
        # The positive control: here the preflight ran, and the runner's read refused it.
        assert len(preflights) == 1


@pytest.mark.parametrize("leads", [False, True], ids=["demoted", "still_leading"])
async def test_a_graph_stopped_during_the_preflight_is_refused(
    box: _Box, monkeypatch: pytest.MonkeyPatch, leads: bool
) -> None:
    """BACKLOG #5906: a demotion whose Engine._stop_graph finishes during the profile step's
    preflight left the runner stopped. Its reload then applied the graph to a stopped runner,
    bound nothing, and the activation was recorded active. Red before the runner's
    require_running read: no DrActivationError was raised. A graph stopped on a node that still
    leads is refused too, with a reason that names the stopped graph rather than the lease, and
    no longer says the engine could not bind the priority feeds, since nothing tried to bind."""
    engine = box.engine
    coord = engine.dr_coordinator
    assert coord is not None
    await engine.reload_detail(box.tiered)
    rr = engine.registry_runner
    assert rr is not None and rr.running
    follower = _LeaseCoordinator()
    follower.leader = False
    # The coordinator's earlier reads pass: the demotion lands only during the preflight.
    monkeypatch.setattr(coord, "_not_leading", lambda: False)
    preflight = engine._dr_preflight

    async def demoting_preflight(*args: Any, **kwargs: Any) -> Any:
        out = await preflight(*args, **kwargs)
        # The coordinator now reads this node as a follower, and _stop_graph stops the runner.
        if not leads:
            monkeypatch.setattr(engine, "_coordinator", follower)
            monkeypatch.setattr(rr, "_coordinator", follower)
        await rr.stop()
        return out

    monkeypatch.setattr(engine, "_dr_preflight", demoting_preflight)
    if not leads:
        park = rr.park_intake

        async def regaining_park(*args: Any, **kwargs: Any) -> Any:
            # The lease comes back while the rollback awaits: the abort still names the lease,
            # the refusal's cause when it was raised.
            follower.leader = True
            return await park(*args, **kwargs)

        monkeypatch.setattr(rr, "park_intake", regaining_park)
    with pytest.raises(DrActivationError) as caught:
        await coord.activate(actor="alice")
    monkeypatch.undo()
    assert caught.value.kind == "profile"
    text = str(caught.value)
    if leads:
        assert "cluster lease" not in text and "not running" in text
        # Nothing tried to bind, so the reason must not say a bind failed (BACKLOG #5906).
        assert "bound no listener" in text and "could not bind" not in text
        # This node still leads, so the reason must not suggest a demotion.
        assert "graph is not running, so the profile step bound no listener" in text
        assert "demoted" not in text
    else:
        assert "no longer holds the cluster lease" in text and "bound no listener" in text
    assert coord.active is False and engine.dr_active is False
    assert not rr.running
    (row,) = await _rows(engine.store, "dr_activation_aborted")
    assert row["kind"] == "profile" and ("cluster lease" in str(row["reason"])) is not leads


async def test_an_unexpected_error_before_the_hook_is_an_audited_abort(
    box: _Box, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Item 6. Red at origin/main 1d55295f66: an error outside the abort paths, here from the
    marker's digest provider, escaped the coordinator raw. The route then answered a bare 500, and
    no dr_activation_aborted row said the activation had stopped. Kind "error" answers 503, and the
    traceback is logged. Round 3, item 5: such an error can be deterministic, so the message sends
    the operator to the log rather than straight to a retry. Red at aaab583091."""
    engine = box.engine
    await engine.reload_detail(box.tiered)
    coord = engine.dr_coordinator
    assert coord is not None
    hooks: list[str] = []
    _spy_hook(coord, monkeypatch, hooks)

    async def broken() -> str | None:
        raise RuntimeError("the digest provider failed")

    monkeypatch.setattr(coord, "_config_fingerprint_provider", broken)
    with (
        caplog.at_level(logging.ERROR, logger="messagefoundry.pipeline.dr"),
        pytest.raises(DrActivationError) as caught,
    ):
        await coord.activate(actor="alice")

    assert caught.value.kind == "error"
    assert "store step" in str(caught.value)
    assert "the digest provider failed" in str(caught.value)
    assert "check the engine log" in str(caught.value)
    assert hooks == []  # the VIP never moved for it
    assert coord.active is False and engine.dr_active is False
    (row,) = await _rows(engine.store, "dr_activation_aborted")
    assert row["kind"] == "error" and row["vip_hook_ran"] is False
    (logged,) = [r for r in caplog.records if "unexpected error" in r.getMessage()]
    assert logged.exc_info is not None

    client, _app = await _admin_client(engine, deadline=30.0)
    async with client:
        r = await client.post("/dr/activate", json={})
    assert r.status_code == 503, r.text  # a fault, not a refused request
    assert "store step" in r.json()["detail"]


async def test_a_takeover_hook_that_fails_names_the_seed_marker_it_followed(
    box: _Box,
) -> None:
    """Item 11, at step 3. The hook abort comes after the marker, so its row names that marker
    too. Red at origin/main 1d55295f66: the row carried only its kind and reason."""
    engine = box.engine
    await engine.reload_detail(box.tiered)
    coord = engine.dr_coordinator
    assert coord is not None
    coord._settings = coord.settings.model_copy(update={"takeover_hook": "exit 1"})
    with pytest.raises(DrActivationError) as caught:
        await coord.activate(actor="alice")

    assert caught.value.kind == "vip"
    (row,) = await _rows(engine.store, "dr_activation_aborted")
    assert [row["seed_segment"]] == await _marker_hashes(engine)
    # It ran, and failed. A hook that fails or is killed may still have moved the address.
    assert row["vip_hook_ran"] is True
    # Round 3, item 2. Red at aaab583091: the reason still said the VIP was not acquired, with no
    # load-balancer note, though the row said the hook ran.
    for text in (str(row["reason"]), str(caught.value)):
        assert "VIP not acquired" not in text
        assert "VIP may have moved" in text


async def test_a_takeover_hook_that_never_started_reads_as_not_run(
    box: _Box, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Round 3, item 1. Red at aaab583091: ``vip_hook_ran`` was set from the setting before the
    hook's process was created, so a hook the engine could not start read as run, and the reason
    gave no hint that it never started."""
    engine = box.engine
    await engine.reload_detail(box.tiered)
    coord = engine.dr_coordinator
    assert coord is not None
    coord._settings = coord.settings.model_copy(update={"takeover_hook": "exit 0"})

    async def cannot_start(*_args: Any, **_kwargs: Any) -> Any:
        raise OSError("the shell could not start")

    monkeypatch.setattr(asyncio, "create_subprocess_shell", cannot_start)
    with pytest.raises(DrActivationError) as caught:
        await coord.activate(actor="alice")

    assert caught.value.kind == "vip"
    assert "the shell could not start" in str(caught.value)  # control: the start failed
    (row,) = await _rows(engine.store, "dr_activation_aborted")
    assert row["vip_hook_ran"] is False
    assert "VIP not acquired" in str(row["reason"])
    assert "VIP may have moved" not in str(row["reason"])


async def test_a_preflight_cancelled_with_no_hook_makes_no_claim_about_the_vip(
    box: _Box, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Round 3, item 3. With no hook configured, a cancellation inside the trust-anchor preflight
    comes before the reload, so nothing bound a listener and nothing moved the VIP. Red at
    aaab583091: the row said the reload may have bound a listener."""
    engine = box.engine
    await engine.reload_detail(box.tiered)
    coord = engine.dr_coordinator
    assert coord is not None
    entered = asyncio.Event()

    async def hang(registry: object) -> None:
        entered.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(engine, "preflight_registry", hang)
    task = asyncio.create_task(coord.activate(actor="alice"))
    await asyncio.wait_for(entered.wait(), 10)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    assert coord.active is False and engine.dr_active is False
    (row,) = await _rows(engine.store, "dr_activation_aborted")
    assert row["kind"] == "interrupted" and row["vip_hook_ran"] is False
    assert "profile step" in str(row["reason"])  # control: it was cut off in step 4
    assert "VIP" not in str(row["reason"])
    assert "reload" not in str(row["reason"])


async def test_a_reload_cancelled_with_no_hook_still_says_a_listener_may_have_bound(
    box: _Box, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The control for the test above. Once the reload has started it may have bound a listener
    before it rolled back, so the row still says the VIP may have moved."""
    engine = box.engine
    await engine.reload_detail(box.tiered)
    rr = engine.registry_runner
    assert rr is not None
    coord = engine.dr_coordinator
    assert coord is not None
    entered = asyncio.Event()

    async def hung_reload(registry: object = None, **_kw: Any) -> None:
        entered.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(rr, "reload", hung_reload)
    task = asyncio.create_task(coord.activate(actor="alice"))
    await asyncio.wait_for(entered.wait(), 10)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    (row,) = await _rows(engine.store, "dr_activation_aborted")
    assert row["kind"] == "interrupted" and row["vip_hook_ran"] is False
    assert "reload may have bound a listener" in str(row["reason"])
    assert "VIP may have moved" in str(row["reason"])


async def test_a_step_4_abort_after_the_hook_names_the_hook_and_its_seed_marker(
    box: _Box, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Item 11. Red at origin/main 1d55295f66: the abort row said only that the profile failed.
    The takeover hook had run and a dr_seed marker was written, and a retry writes a second one,
    with nothing tying the first to the abort."""
    engine = box.engine
    await engine.reload_detail(box.tiered)
    rr = engine.registry_runner
    assert rr is not None
    coord = engine.dr_coordinator
    assert coord is not None
    hooks: list[str] = []
    _spy_hook(coord, monkeypatch, hooks)
    real_reload = rr.reload

    async def failing_reload(registry: object = None, **_kw: Any) -> None:
        raise OSError("a listener could not bind")

    monkeypatch.setattr(rr, "reload", failing_reload)
    with pytest.raises(DrActivationError) as caught:
        await coord.activate(actor="alice")
    assert caught.value.kind == "profile"
    assert hooks == ["takeover"]  # control: the hook ran before step 4 refused
    (row,) = await _rows(engine.store, "dr_activation_aborted")
    assert row["vip_hook_ran"] is True
    first_segment = row["seed_segment"]
    assert [first_segment] == await _marker_hashes(engine)
    assert "VIP may have moved" in str(row["reason"])
    assert "VIP may have moved" in str(caught.value)

    monkeypatch.setattr(rr, "reload", real_reload)
    result = await coord.activate(actor="alice")  # the retry opens its own segment
    assert result.active is True and result.seed_segment != first_segment
    assert len(await engine.store.list_audit(action="dr_seed")) == 2


async def test_a_step_4_abort_with_no_hook_does_not_say_the_vip_moved(
    box: _Box, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The control for the test above. With no takeover hook configured nothing moved the VIP, so
    the row says the hook did not run and makes no claim about the address."""
    engine = box.engine
    await engine.reload_detail(box.tiered)
    rr = engine.registry_runner
    assert rr is not None

    async def failing_reload(registry: object = None, **_kw: Any) -> None:
        raise OSError("a listener could not bind")

    monkeypatch.setattr(rr, "reload", failing_reload)
    coord = engine.dr_coordinator
    assert coord is not None
    with pytest.raises(DrActivationError):
        await coord.activate(actor="alice")
    (row,) = await _rows(engine.store, "dr_activation_aborted")
    assert row["vip_hook_ran"] is False
    assert "VIP" not in str(row["reason"])


async def test_an_empty_config_dir_does_not_stop_the_activation(box: _Box) -> None:
    """Item 7, a pin. At engine PR 2057 an empty dir passed the listing preflight, and step 4 then
    refused it after the hook. Engine PR 2070 removed both the preflight and the step 4 disk read,
    so an empty dir, such as an unmounted mount point, is now only recorded as drift."""
    engine = box.engine
    await engine.reload_detail(box.staging)
    for child in box.staging.iterdir():
        if child.is_dir():
            shutil.rmtree(child)
        else:
            child.unlink()
    assert not any(box.staging.iterdir())  # control: the dir is there, and empty
    coord = engine.dr_coordinator
    assert coord is not None

    result = await coord.activate(actor="alice")

    assert result.active is True
    assert _inbound_names(engine) == {"IB_STAGING_ADT"}
    assert await _rows(engine.store, "dr_activation_aborted") == []
    assert (await _activate_row(engine))["disk_config"] == "differs"


async def test_a_config_dir_that_does_not_answer_is_bounded_and_recorded(
    box: _Box, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Items 3 and 8, a pin. The one read of the config dir an activation still makes is the drift
    digest after step 4. Engine PR 2070 bounded it by [dr].takeover_timeout_seconds, and no test
    pinned the bound. Red with that bound removed: the activation never answers."""
    engine = box.engine
    coord = _short_engine_takeover(engine)
    await engine.reload_detail(box.staging)

    async def hang(path: Path) -> tuple[dict[str, object] | None, str | None]:
        await asyncio.Event().wait()
        raise AssertionError("unreachable")

    monkeypatch.setattr(engine, "fingerprint_bundle", hang)
    result = await asyncio.wait_for(coord.activate(actor="alice"), 60)

    assert result.active is True and engine.dr_active is True
    row = await _activate_row(engine)
    assert row["disk_config"] == "unreadable"
    assert row["disk_config_error"] == "no answer within 0.5s"


async def test_an_engine_with_no_running_graph_activates(box: _Box) -> None:
    """Item 9, a pin of the no-runner guard. With no graph loaded the activation has nothing to
    preflight or reload, and it still latches the profile. Red with the guard removed: the
    preflight reads the registry of a runner that does not exist."""
    engine = box.engine
    assert engine.registry_runner is None  # control: nothing was loaded
    coord = engine.dr_coordinator
    assert coord is not None

    result = await coord.activate(actor="alice")

    assert result.active is True and engine.dr_active is True
    assert await _rows(engine.store, "dr_activation_aborted") == []


async def test_a_digest_that_is_not_a_string_is_not_recorded(box: _Box) -> None:
    """Item 9, a pin. The seed marker records the running graph's digest only when it is a string.
    Red with that check removed: the marker and the dr.activate row record the value as it is."""
    engine = box.engine
    await engine.reload_detail(box.staging)
    engine.loaded_config_fingerprint = {"fingerprint": 123}
    coord = engine.dr_coordinator
    assert coord is not None
    await coord.activate(actor="alice")

    assert (await _seed_marker(engine))["config_fingerprint"] is None
    assert (await _activate_row(engine))["config_fingerprint"] is None
