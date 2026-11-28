# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""An outbound's ``reingress_to`` cannot be an ``env()``: ``build_outbound_connection`` in
``config/wiring.py``, which both the ``.py`` and the ``connections.toml`` paths reach, refuses a set
value that is not a non-blank string (BACKLOG #5966). These tests pin that refusal, from a ``.py``
module and from ``connections.toml``, with and without a default, each with a literal control. The
settings dict stays mutable after ``outbound()`` returns, so a ``.py`` module can still set an
``env()`` there; the static wiring graph then marks the outbound dynamic rather than drop the edge
silently, and a test pins that too."""

from __future__ import annotations

from pathlib import Path

import pytest

from messagefoundry.config.graph import build_wiring_graph
from messagefoundry.config.wiring import WiringError, load_config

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
reingress_to = {value}

[[outbound]]
name = "OB_RESULT"
transport = "file"
[outbound.settings]
directory = "out_result"
"""


def _config(tmp_path: Path, filename: str, connections: str) -> Path:
    d = tmp_path / "config"
    d.mkdir()
    (d / filename).write_text(connections, encoding="utf-8")
    (d / "logic.py").write_text(LOGIC, encoding="utf-8")
    return d


@pytest.mark.parametrize("value", ['env("LOOP_TARGET")', 'env("LOOP_TARGET", default="IB_LOOP")'])
def test_env_reingress_to_is_refused_at_load(tmp_path: Path, value: str) -> None:
    with pytest.raises(WiringError, match="reingress_to must be a non-empty inbound name"):
        load_config(_config(tmp_path, "connections.py", REINGRESS_PY.format(value=value)))


@pytest.mark.parametrize(
    "value", ['{ env = "LOOP_TARGET" }', '{ env = "LOOP_TARGET", default = "IB_LOOP" }']
)
def test_toml_env_reingress_to_is_refused_at_load(tmp_path: Path, value: str) -> None:
    config_dir = _config(tmp_path, "connections.toml", REINGRESS_TOML.format(value=value))
    (config_dir / "loopback.py").write_text(TOML_LOOPBACK, encoding="utf-8")
    with pytest.raises(WiringError, match="reingress_to must be a non-empty inbound name"):
        load_config(config_dir)


def test_literal_reingress_to_loads(tmp_path: Path) -> None:
    # The control: the same file with a name loads, and the name reaches the outbound.
    reg = load_config(_config(tmp_path, "connections.py", REINGRESS_PY.format(value='"IB_LOOP"')))
    assert reg.outbound["OB_PARTNER"].spec.settings["reingress_to"] == "IB_LOOP"


def test_toml_literal_reingress_to_loads(tmp_path: Path) -> None:
    # The control for the connections.toml surface.
    config_dir = _config(tmp_path, "connections.toml", REINGRESS_TOML.format(value='"IB_LOOP"'))
    (config_dir / "loopback.py").write_text(TOML_LOOPBACK, encoding="utf-8")
    reg = load_config(config_dir)
    assert reg.outbound["OB_PARTNER"].spec.settings["reingress_to"] == "IB_LOOP"


def test_env_reingress_to_set_after_outbound_marks_the_graph_dynamic(tmp_path: Path) -> None:
    body = """from messagefoundry import MLLP, File, Loopback, env, inbound, outbound

inbound("IB_REQ", File(directory="in_req"), router="route_req")
inbound("IB_LOOP", Loopback(), router="route_loop")
spec = MLLP(host="127.0.0.1", port=2575, reingress_to="IB_LOOP")
outbound("OB_PARTNER", spec)
spec.settings["reingress_to"] = env("LOOP_TARGET", default="IB_LOOP")
outbound("OB_RESULT", File(directory="out_result"))
"""
    graph = build_wiring_graph(load_config(_config(tmp_path, "connections.py", body)))
    assert graph.is_dynamic("outbound", "OB_PARTNER")
    assert not graph.is_dynamic("outbound", "OB_RESULT")
    assert graph.referrers("inbound", "IB_LOOP") == []
    assert not graph.dangling


def test_env_reingress_to_on_an_inbound_still_loads(tmp_path: Path) -> None:
    # The MLLP factory carries reingress_to in both directions; on an inbound it is inert and was
    # never refused, so the outbound-only refusal leaves it alone.
    body = REINGRESS_PY.replace(
        'inbound("IB_REQ", File(directory="in_req"), router="route_req")',
        'inbound("IB_REQ", MLLP(port=2576, reingress_to=env("X", default="IB_LOOP")), '
        'router="route_req")',
    ).format(value='"IB_LOOP"')
    assert "port=2576" in body
    load_config(_config(tmp_path, "connections.py", body))


def test_literal_reingress_to_is_not_dynamic(tmp_path: Path) -> None:
    graph = build_wiring_graph(
        load_config(_config(tmp_path, "connections.py", REINGRESS_PY.format(value='"IB_LOOP"')))
    )
    assert not graph.is_dynamic("outbound", "OB_PARTNER")
    assert [e.relation for e in graph.referrers("inbound", "IB_LOOP")] == ["reingress_to"]
