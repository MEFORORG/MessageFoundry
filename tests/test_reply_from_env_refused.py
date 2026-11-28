# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""An ``Http`` inbound's ``reply_from`` cannot be an ``env()``: ``build_inbound_connection`` in
``config/wiring.py``, which both the ``.py`` and the ``connections.toml`` paths reach, refuses a set
value that is not a string, as ``build_outbound_connection`` refuses one for ``reingress_to``
(BACKLOG #5966). Before this, an ``env()`` ``reply_from`` loaded and then failed build-check on a
deployed inbound, whose refusal said "unknown outbound" and quoted the reference's repr, its
default included. These tests pin the refusal from a ``.py`` module and from ``connections.toml``,
with and without a default; that ``Registry.graph_problems`` refuses one a module sets after the
declaration, ``deployed=False`` included; that the message echoes neither the key nor the default;
and a literal control for each surface. Only settings changed after the load reach the static
wiring graph, which then marks the connection dynamic, and the build, which refuses them. A blank
string is off, as on origin/main, and is not refused."""

from __future__ import annotations

from pathlib import Path

import pytest

from messagefoundry.config.graph import build_wiring_graph
from messagefoundry.config.settings import EgressSettings
from messagefoundry.config.wiring import EnvRef, Registry, WiringError, load_config
from messagefoundry.pipeline.wiring_runner import build_check_registry

LOGIC = """\
from messagefoundry import Send, handler, router


@router("route_req")
def route_req(msg):
    return "to_partner"


@handler("to_partner")
def to_partner(msg):
    return Send("OB_PARTNER", msg)
"""

REPLY_PY = """\
from messagefoundry import Http, Rest, env, inbound, outbound

inbound("IB_REQ", Http(port=18765, reply_from={value}), router="route_req", deployed={deployed})
outbound("OB_PARTNER", Rest(url="https://partner.example/ingest", capture_response=True))
"""

REPLY_TOML = """\
[[inbound]]
name = "IB_REQ"
transport = "http"
router = "route_req"
[inbound.settings]
port = 18765
reply_from = {value}

[[outbound]]
name = "OB_PARTNER"
transport = "rest"
[outbound.settings]
url = "https://partner.example/ingest"
capture_response = true
"""

# A key and a default no message may echo.
SECRET_KEY = "REPLY_KEY_SENTINEL"
SECRET_DEFAULT = "OB_DEFAULT_SENTINEL"


def _config(tmp_path: Path, filename: str, connections: str) -> Path:
    d = tmp_path / "config"
    d.mkdir()
    (d / filename).write_text(connections, encoding="utf-8")
    (d / "logic.py").write_text(LOGIC, encoding="utf-8")
    return d


def test_the_withheld_check_would_see_an_echo() -> None:
    # The negative control for _assert_withheld: a message quoting the reference fails it.
    ref = EnvRef(SECRET_KEY.lower(), default=SECRET_DEFAULT)
    with pytest.raises(AssertionError):
        _assert_withheld(f"reply_from names unknown outbound {ref!r}")


def _assert_withheld(message: str) -> None:
    # env() lower-cases its key, so an echo would carry the key lower-cased.
    assert SECRET_KEY.lower() not in message.lower()
    assert SECRET_DEFAULT.lower() not in message.lower()
    assert "EnvRef" not in message


def _assert_refused(config_dir: Path) -> None:
    with pytest.raises(WiringError, match="reply_from must be a non-empty outbound name") as caught:
        load_config(config_dir)
    _assert_withheld(str(caught.value))


def _build_check(registry: Registry) -> None:
    build_check_registry(
        registry,
        inbound_bind_host="127.0.0.1",
        env_values={},
        egress=EgressSettings(deny_by_default=False),
    )


@pytest.mark.parametrize("deployed", [True, False])
@pytest.mark.parametrize(
    "value", [f'env("{SECRET_KEY}")', f'env("{SECRET_KEY}", default="{SECRET_DEFAULT}")']
)
def test_env_reply_from_is_refused_at_load(tmp_path: Path, value: str, deployed: bool) -> None:
    _assert_refused(
        _config(tmp_path, "connections.py", REPLY_PY.format(value=value, deployed=deployed))
    )


@pytest.mark.parametrize(
    "value",
    [f'{{ env = "{SECRET_KEY}" }}', f'{{ env = "{SECRET_KEY}", default = "{SECRET_DEFAULT}" }}'],
)
def test_toml_env_reply_from_is_refused_at_load(tmp_path: Path, value: str) -> None:
    _assert_refused(_config(tmp_path, "connections.toml", REPLY_TOML.format(value=value)))


def test_env_reply_from_set_after_the_factory_is_refused(tmp_path: Path) -> None:
    # The settings dict is mutable after Http() returns, so the refusal sits in the inbound build
    # that both surfaces reach, not only in the factory.
    body = f"""\
from messagefoundry import Http, Rest, env, inbound, outbound

spec = Http(port=18765, reply_from="OB_PARTNER")
spec.settings["reply_from"] = env("{SECRET_KEY}", default="{SECRET_DEFAULT}")
inbound("IB_REQ", spec, router="route_req")
outbound("OB_PARTNER", Rest(url="https://partner.example/ingest", capture_response=True))
"""
    _assert_refused(_config(tmp_path, "connections.py", body))


def test_literal_reply_from_loads(tmp_path: Path) -> None:
    # The control: the same file with a name loads, and the name reaches the inbound.
    body = REPLY_PY.format(value='"OB_PARTNER"', deployed=True)
    reg = load_config(_config(tmp_path, "connections.py", body))
    assert reg.inbound["IB_REQ"].spec.settings["reply_from"] == "OB_PARTNER"


def test_toml_literal_reply_from_loads(tmp_path: Path) -> None:
    # The control for the connections.toml surface.
    reg = load_config(
        _config(tmp_path, "connections.toml", REPLY_TOML.format(value='"OB_PARTNER"'))
    )
    assert reg.inbound["IB_REQ"].spec.settings["reply_from"] == "OB_PARTNER"


SET_AFTER_PY = """from messagefoundry import MLLP, File, Http, Loopback, Rest, env, inbound, outbound

inbound("IB_FILE", File(directory="in_req"), router="route_req")
inbound("IB_LOOP", Loopback(), router="route_req")
spec = Http(port=18765, reply_from="OB_PARTNER")
inbound("IB_REQ", spec, router="route_req", deployed={deployed})
out = MLLP(host="127.0.0.1", port=2575, reingress_to="IB_LOOP")
outbound("OB_MLLP", out, deployed={deployed})
outbound("OB_PARTNER", Rest(url="https://partner.example/ingest", capture_response=True))
{mutation}
"""


@pytest.mark.parametrize("deployed", [True, False])
@pytest.mark.parametrize(
    ("mutation", "refusal"),
    [
        (
            f'spec.settings["reply_from"] = env("{SECRET_KEY}", default="{SECRET_DEFAULT}")',
            "'IB_REQ': reply_from must be a non-empty outbound name",
        ),
        (
            f'out.settings["reingress_to"] = env("{SECRET_KEY}", default="{SECRET_DEFAULT}")',
            "'OB_MLLP': reingress_to must be a non-empty inbound name",
        ),
    ],
)
def test_env_set_after_the_declaration_is_refused_at_load(
    tmp_path: Path, deployed: bool, mutation: str, refusal: str
) -> None:
    # The declaration saw a literal; Registry.graph_problems sees the env() on the loaded graph,
    # deployed=False included, which build-check skips.
    body = SET_AFTER_PY.format(deployed=deployed, mutation=mutation)
    with pytest.raises(WiringError, match=refusal) as caught:
        load_config(_config(tmp_path, "connections.py", body))
    _assert_withheld(str(caught.value))


def _loaded(tmp_path: Path) -> Registry:
    """The literal config, loaded; a test then changes a setting after the load, the one way
    left to reach a non-string name setting."""
    body = SET_AFTER_PY.format(deployed=True, mutation="")
    return load_config(_config(tmp_path, "connections.py", body))


def test_env_reply_from_set_after_load_marks_the_graph_dynamic(tmp_path: Path) -> None:
    registry = _loaded(tmp_path)
    registry.inbound["IB_REQ"].spec.settings["reply_from"] = EnvRef(
        "reply_ob", default="OB_PARTNER"
    )
    graph = build_wiring_graph(registry)
    assert graph.is_dynamic("inbound", "IB_REQ")
    relations = [e.relation for e in graph.referrers("outbound", "OB_PARTNER")]
    assert "reply_from" not in relations
    assert not graph.dangling
    # Its data-flow edges are complete, so the data-flow view does not list it.
    assert ("inbound", "IB_REQ") not in graph.data_flow_dynamic


def test_env_reingress_to_set_after_load_is_data_flow_dynamic(tmp_path: Path) -> None:
    registry = _loaded(tmp_path)
    registry.outbound["OB_MLLP"].spec.settings["reingress_to"] = EnvRef("loop", default="IB_LOOP")
    graph = build_wiring_graph(registry)
    assert ("outbound", "OB_MLLP") in graph.data_flow_dynamic


def test_a_blank_reply_from_set_after_load_is_skipped(tmp_path: Path) -> None:
    # "" is off to every runtime reader, as on origin/main: no edge, no dangling, no marker.
    registry = _loaded(tmp_path)
    registry.inbound["IB_REQ"].spec.settings["reply_from"] = ""
    graph = build_wiring_graph(registry)
    assert not graph.dangling
    assert not graph.is_dynamic("inbound", "IB_REQ")


def test_a_blank_reply_from_set_after_load_is_off_at_load_and_build(tmp_path: Path) -> None:
    # "" is off at load and at build, as on origin/main: only a non-string is refused.
    registry = _loaded(tmp_path)
    registry.inbound["IB_REQ"].spec.settings["reply_from"] = ""
    registry.validate()
    _build_check(registry)


def test_literal_reply_from_is_not_dynamic(tmp_path: Path) -> None:
    graph = build_wiring_graph(_loaded(tmp_path))
    assert not graph.dynamic
    assert "reply_from" in [e.relation for e in graph.referrers("outbound", "OB_PARTNER")]


@pytest.mark.parametrize(
    ("direction", "name", "setting", "refusal"),
    [
        ("inbound", "IB_REQ", "reply_from", "reply_from must be a non-empty outbound name"),
        ("outbound", "OB_MLLP", "reingress_to", "reingress_to must be a non-empty inbound name"),
    ],
)
def test_env_set_after_load_is_refused_at_build_check(
    tmp_path: Path, direction: str, name: str, setting: str, refusal: str
) -> None:
    # Build-check refuses it before any lookup whose refusal would quote the reference's repr.
    registry = _loaded(tmp_path)
    table = registry.inbound if direction == "inbound" else registry.outbound
    table[name].spec.settings[setting] = EnvRef(SECRET_KEY.lower(), default=SECRET_DEFAULT)
    with pytest.raises(WiringError, match=refusal) as caught:
        _build_check(registry)
    _assert_withheld(str(caught.value))


def test_literal_config_passes_build_check(tmp_path: Path) -> None:
    # The control: the refusal is not what fails a literal config.
    _build_check(_loaded(tmp_path))
