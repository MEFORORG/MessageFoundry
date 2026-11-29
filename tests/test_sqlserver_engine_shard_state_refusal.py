# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5984 / #5751, the live SQL Server arm: an engine shard over a real SQL Server store is
refused, and one engine over the same store is not (decision d20261129T034300086-774279).

SQL Server has no ``state_version``, so its ``converge_state_cache`` is a no-op and an engine shard
would serve the state it loaded at its own start for as long as it ran. The offline arm, over SQLite
and the supervisor, is tests/test_backlog5984_engine_shard_refusal.py. This one proves the refusal
reads the flag the real store carries.

**Gated** on ``MEFOR_TEST_SQLSERVER`` (plus the ``MEFOR_STORE_*`` connection env), so it runs on the
hosted ``sqlserver-store`` legs, in the step that runs the engine-shard suites.
"""

from __future__ import annotations

import os
import textwrap
from pathlib import Path

import pytest

from messagefoundry.config.settings import EgressSettings, load_settings
from messagefoundry.config.wiring import WiringError, load_config
from messagefoundry.pipeline.engine import Engine
from messagefoundry.pipeline.sharding import filter_registry_for_shard

pytestmark = pytest.mark.skipif(
    not os.getenv("MEFOR_TEST_SQLSERVER"),
    reason="set MEFOR_TEST_SQLSERVER=1 (+ MEFOR_STORE_* connection env) to run SQL Server tests",
)


def _graph(tmp_path: Path) -> Path:
    """Two File inbounds on engine shards ``a`` and ``b``, one router, one handler."""
    cfgdir = tmp_path / "cfg"
    cfgdir.mkdir()
    lines = ["from messagefoundry import inbound, outbound, router, handler, Send, File"]
    for i, shard in enumerate(("a", "b")):
        inbox = tmp_path / f"in-{i}"
        inbox.mkdir()
        lines.append(
            f"inbound('in{i}', File(directory={str(inbox)!r}, pattern='*.hl7', poll_seconds=0.05),"
            f" router='r', shard={shard!r})"
        )
    lines.append(f"outbound('out', File(directory={str(tmp_path / 'out')!r}, filename='x.hl7'))")
    body = textwrap.dedent(
        """
        @router('r')
        def route(msg):
            return ['h']

        @handler('h')
        def handle(msg):
            return Send('out', msg)
        """
    )
    (cfgdir / "c.py").write_text("\n".join(lines) + "\n" + body, encoding="utf-8")
    return cfgdir


async def test_an_engine_shard_over_sql_server_is_refused_and_one_engine_is_not(
    tmp_path: Path,
) -> None:
    from messagefoundry.store.sqlserver import SqlServerStore

    store = await SqlServerStore.open(load_settings(environ=os.environ).store)
    try:
        assert store.converges_transform_state is False
        registry = load_config(_graph(tmp_path))
        sharded = Engine(
            store, poll_interval=0.05, egress_settings=EgressSettings(deny_by_default=False)
        )
        with pytest.raises(WiringError, match="cannot share transform state") as caught:
            sharded.add_registry(filter_registry_for_shard(registry, "a"))
        assert "'sqlserver' store" in str(caught.value)
        assert sharded.registry_runner is None
        # The control: the same graph as one engine over the same store is accepted. Neither
        # engine started, so nothing but the store needs closing.
        whole = Engine(
            store, poll_interval=0.05, egress_settings=EgressSettings(deny_by_default=False)
        )
        assert whole.add_registry(registry) is whole.registry_runner
    finally:
        await store.close()
