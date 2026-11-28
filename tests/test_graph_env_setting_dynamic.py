# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""An ``Http`` inbound's ``reply_from`` written as an ``env()`` names an outbound the static graph
cannot read, since the value is the environment's. The graph draws no edge for it, so it marks the
inbound dynamic, as it marks a Router or Handler whose target is computed, rather than show an
edge list that looks complete (BACKLOG #5966). An outbound's ``reingress_to`` cannot be an
``env()``: the loader refuses it, which these tests pin, so the graph never meets one."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from messagefoundry.api import create_app
from messagefoundry.config.graph import build_wiring_graph
from messagefoundry.config.settings import EgressSettings
from messagefoundry.config.wiring import WiringError, load_config
from messagefoundry.pipeline import Engine

LOGIC = """\
from messagefoundry import Send, handler, router


@router("route_req")
def route_req(msg):
    return "to_partner"


@router("route_loop")
def route_loop(msg):
    return "to_result"


@handler("to_partner")
def to_partner(msg):
    return Send("OB_PARTNER", msg)


@handler("to_result")
def to_result(msg):
    return Send("OB_RESULT", msg)
"""

REINGRESS_PY = """\
from messagefoundry import MLLP, File, Loopback, env, inbound, outbound

inbound("IB_REQ", File(directory="in_req"), router="route_req")
inbound("IB_LOOP", Loopback(), router="route_loop")
outbound("OB_PARTNER", MLLP(host="127.0.0.1", port=2575, reingress_to={value}))
outbound("OB_RESULT", File(directory="out_result"))
"""

REPLY_FROM_PY = """\
from messagefoundry import File, Http, Rest, env, inbound, outbound

inbound("IB_REQ", Http(port=18765, reply_from={value}), router="route_req")
inbound("IB_LOOP", File(directory="in_loop"), router="route_loop")
outbound("OB_PARTNER", Rest(url="https://partner.example/ingest", capture_response=True))
outbound("OB_RESULT", File(directory="out_result"))
"""

# connections.toml has no loopback transport, so the Loopback inbound stays in a .py module.
TOML_LOOPBACK = """\
from messagefoundry import Loopback, inbound

inbound("IB_LOOP", Loopback(), router="route_loop")
"""

REINGRESS_TOML = """\
[[inbound]]
name = "IB_REQ"
transport = "file"
router = "route_req"
[inbound.settings]
directory = "in_req"

[[outbound]]
name = "OB_PARTNER"
transport = "mllp"
[outbound.settings]
host = "127.0.0.1"
port = 2575
reingress_to = { env = "LOOP_TARGET" }

[[outbound]]
name = "OB_RESULT"
transport = "file"
[outbound.settings]
directory = "out_result"
"""

REPLY_FROM_TOML = """\
[[inbound]]
name = "IB_REQ"
transport = "http"
router = "route_req"
[inbound.settings]
port = 18765
reply_from = { env = "REPLY_OB" }

[[inbound]]
name = "IB_LOOP"
transport = "file"
router = "route_loop"
[inbound.settings]
directory = "in_loop"

[[outbound]]
name = "OB_RESULT"
transport = "file"
[outbound.settings]
directory = "out_result"
"""

REST_OUTBOUND = """\
from messagefoundry import Rest, outbound

outbound("OB_PARTNER", Rest(url="https://partner.example/ingest", capture_response=True))
"""


def _config(tmp_path: Path, filename: str, connections: str) -> Path:
    d = tmp_path / "config"
    d.mkdir()
    (d / filename).write_text(connections, encoding="utf-8")
    (d / "logic.py").write_text(LOGIC, encoding="utf-8")
    return d


@pytest.mark.parametrize(
    "value",
    [
        'env("REPLY_OB")',  # no default: the static graph cannot name the outbound at all
        'env("REPLY_OB", default="OB_PARTNER")',  # the environment's value may name another
    ],
)
def test_env_reply_from_marks_the_inbound_dynamic(tmp_path: Path, value: str) -> None:
    graph = build_wiring_graph(
        load_config(_config(tmp_path, "connections.py", REPLY_FROM_PY.format(value=value)))
    )
    assert graph.is_dynamic("inbound", "IB_REQ")
    assert [e.relation for e in graph.targets("inbound", "IB_REQ")] == ["router"]
    assert not graph.dangling
    # Only the connection whose setting is an env() is marked.
    assert graph.dynamic == frozenset({("inbound", "IB_REQ")})


async def test_the_graph_route_reports_the_env_reply_from_inbound_dynamic(tmp_path: Path) -> None:
    # GET /graph/edges carries the marker, which the web console's flow graph lists under the
    # drawing, so the missing reply_from reference is surfaced rather than silently absent.
    config_dir = _config(tmp_path, "connections.py", REPLY_FROM_PY.format(value='env("REPLY_OB")'))
    eng = await Engine.create(
        tmp_path / "g.db",
        poll_interval=0.02,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    try:
        eng.add_registry(load_config(config_dir))
        app = create_app(eng, allow_no_auth=True)
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
            body = (await c.get("/graph/edges")).json()
    finally:
        await eng.stop()
    assert body["dynamic"] == ["inbound:IB_REQ"]


def test_toml_env_reply_from_marks_the_inbound_dynamic(tmp_path: Path) -> None:
    config_dir = _config(tmp_path, "connections.toml", REPLY_FROM_TOML)
    (config_dir / "rest.py").write_text(REST_OUTBOUND, encoding="utf-8")
    graph = build_wiring_graph(load_config(config_dir))
    assert graph.is_dynamic("inbound", "IB_REQ")
    assert [e.relation for e in graph.targets("inbound", "IB_REQ")] == ["router"]


def test_literal_reply_from_marks_nothing_dynamic(tmp_path: Path) -> None:
    graph = build_wiring_graph(
        load_config(_config(tmp_path, "connections.py", REPLY_FROM_PY.format(value='"OB_PARTNER"')))
    )
    assert not graph.dynamic
    assert [e.relation for e in graph.targets("inbound", "IB_REQ")] == ["router", "reply_from"]


@pytest.mark.parametrize("value", ['env("LOOP_TARGET")', 'env("LOOP_TARGET", default="IB_LOOP")'])
def test_env_reingress_to_is_refused_at_load(tmp_path: Path, value: str) -> None:
    with pytest.raises(WiringError, match="reingress_to must be a non-empty inbound name"):
        load_config(_config(tmp_path, "connections.py", REINGRESS_PY.format(value=value)))


def test_toml_env_reingress_to_is_refused_at_load(tmp_path: Path) -> None:
    config_dir = _config(tmp_path, "connections.toml", REINGRESS_TOML)
    (config_dir / "loopback.py").write_text(TOML_LOOPBACK, encoding="utf-8")
    with pytest.raises(WiringError, match="reingress_to must be a non-empty inbound name"):
        load_config(config_dir)
