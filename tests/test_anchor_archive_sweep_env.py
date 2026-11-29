# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5775: a switched-off connection's directory ``env()`` counts toward the ADR 0050 AC-3
check only where a ``.processed`` archive sweep could resolve it.

The sweep resolves every connection's directory settings, deployed or not, only on a pass with a
window above 0 and a bound inbound that archives. Where neither holds, nothing reads them, so a
switched-off connection's directory ``env()`` no longer fails a start, a reload or ``validate``
under an explicit root with no value file. Each case that a sweep does read keeps counting.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from messagefoundry.__main__ import main
from messagefoundry.config.anchor import graph_references_env, referenced_env_keys_in_graph
from messagefoundry.config.wiring import load_config


def _graph(cfg: Path, tmp_path: Path, *, after_read: str) -> Path:
    """A deployed File inbound with ``after_read`` (a Python expression) and a switched-off File
    outbound whose directory is ``env('off_dir')``, the only ``env()`` in the graph."""
    cfg.mkdir(parents=True, exist_ok=True)
    inbox, out = tmp_path / "in", tmp_path / "out"
    inbox.mkdir(exist_ok=True)
    out.mkdir(exist_ok=True)
    (cfg / "cfg.py").write_text(
        "from messagefoundry import inbound, outbound, router, handler, Send, File, env\n"
        f"inbound('IB_T', File(directory={str(inbox)!r}, pattern='*.hl7', poll_seconds=1.0, "
        f"after_read={after_read}), router='r')\n"
        f"outbound('OB_T', File(directory={str(out)!r}))\n"
        "outbound('OB_OFF', File(directory=env('off_dir')), deployed=False)\n"
        "@router('r')\n"
        "def route(msg):\n"
        "    return ['h']\n"
        "@handler('h')\n"
        "def handle(msg):\n"
        "    return Send('OB_T', msg)\n",
        encoding="utf-8",
    )
    return cfg


@pytest.mark.parametrize(
    ("after_read", "window", "counts"),
    [
        ("'move'", None, True),  # a caller that cannot say counts: fail closed
        ("'move'", 30, True),  # a sweep runs and resolves the switched-off directory
        ("'move'", 0, False),  # no window, no sweep
        ("'leave'", 30, False),  # no inbound archives, so the sweep never resolves guard dirs
        ("'delete'", 30, False),
        ("'leave'", None, True),
    ],
)
def test_switched_off_directory_env_counts_only_where_a_sweep_reads_it(
    tmp_path: Path, after_read: str, window: int | None, counts: bool
) -> None:
    reg = load_config(_graph(tmp_path / "cfg", tmp_path, after_read=after_read))
    assert reg.outbound["OB_OFF"].deployed is False, "control: the env() is on a switched-off hop"
    assert graph_references_env(reg, archive_window_days=window) is counts
    assert referenced_env_keys_in_graph(reg, archive_window_days=window) == (
        ["off_dir"] if counts else []
    )


def test_a_deployed_connections_env_counts_whatever_the_window(tmp_path: Path) -> None:
    """The window only narrows the switched-off connections' directory settings: a deployed
    connection's env() is built, so it always counts."""
    reg = load_config(_graph(tmp_path / "cfg", tmp_path, after_read="env('mode', default='leave')"))
    assert graph_references_env(reg, archive_window_days=0) is True
    assert referenced_env_keys_in_graph(reg, archive_window_days=0) == ["mode"]
    # The deployed inbound's after_read is env(), so it may archive: the switched-off directory
    # counts too once a window is set.
    assert referenced_env_keys_in_graph(reg, archive_window_days=30) == ["mode", "off_dir"]


def test_may_archive_answers_true_where_it_cannot_tell() -> None:
    from messagefoundry.config.models import ConnectorType
    from messagefoundry.config.wiring import EnvRef
    from messagefoundry.transports.base import may_archive

    assert may_archive(ConnectorType.FILE, {}) is True, "after_read defaults to move"
    assert may_archive(ConnectorType.FILE, {"after_read": "move"}) is True
    assert may_archive(ConnectorType.FILE, {"after_read": EnvRef("mode")}) is True
    assert may_archive(ConnectorType.FILE, {"after_read": "leave"}) is False
    assert may_archive(ConnectorType.FILE, {"after_read": "delete"}) is False
    assert may_archive(ConnectorType.MLLP, {}) is False, "MLLP keeps no archive"
    assert may_archive("unregistered-kind", {}) is True  # type: ignore[arg-type]


def _service_config(tmp_path: Path) -> str:
    """An explicit settings file with the window unset, so it auto-bounds as serve's would. Only
    an explicit --service-config gives an offline command a window at all."""
    toml = tmp_path / "service.toml"
    toml.write_text("", encoding="utf-8")
    return str(toml)


def _validate(tmp_path: Path, cfg: Path) -> int:
    args = ["--project-root", str(tmp_path), "--config", str(cfg), "--env", "prod"]
    return main(["validate", *args, "--service-config", _service_config(tmp_path)])


def test_validate_skips_a_switched_off_directory_env_no_sweep_reads(tmp_path: Path) -> None:
    # Before BACKLOG #5775's remainder this exited 2: the switched-off OB_OFF's directory env()
    # counted though no inbound archives, so no sweep resolves it.
    assert _validate(tmp_path, _graph(tmp_path / "cfg", tmp_path, after_read="'leave'")) == 0


def test_validate_still_refuses_where_the_sweep_reads_it(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # The unset window is auto-bounded to 30 days, as serve's retention gate leaves it.
    assert _validate(tmp_path, _graph(tmp_path / "cfg", tmp_path, after_read="'move'")) == 2
    assert "references env()" in capsys.readouterr().err


def test_validate_reads_an_explicit_zero_window(tmp_path: Path) -> None:
    """An explicit --service-config is the file serve given the same flag reads."""
    toml = tmp_path / "messagefoundry.toml"
    toml.write_text("[retention]\nprocessed_archive_days = 0\n", encoding="utf-8")
    cfg = _graph(tmp_path / "cfg", tmp_path, after_read="'move'")
    args = ["--project-root", str(tmp_path), "--config", str(cfg), "--env", "prod"]
    assert main(["validate", *args, "--service-config", str(toml)]) == 0


@pytest.mark.parametrize("command", ["validate", "graph", "check"])
def test_a_root_settings_file_serve_does_not_read_gives_no_window(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    command: str,
) -> None:
    """With no --service-config the offline commands read the root's messagefoundry.toml, while
    serve reads its working directory's. A root file whose window would skip the switched-off
    directory env() is not the window serve judges by, so the offline check still counts it."""
    root, elsewhere = tmp_path / "root", tmp_path / "elsewhere"
    root.mkdir()
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)  # serve's default file here is absent: its window auto-bounds
    (root / "messagefoundry.toml").write_text(
        "[retention]\nprocessed_archive_days = 0\n", encoding="utf-8"
    )
    cfg = _graph(root / "cfg", root, after_read="'move'")
    rc = main([command, "--project-root", str(root), "--config", str(cfg), "--env", "prod"])
    assert rc == 2
    assert "references env()" in capsys.readouterr().err


@pytest.mark.parametrize("window", [0, 30])
@pytest.mark.parametrize("after_read", ["'move'", "'leave'", "'delete'"])
async def test_the_predicate_matches_when_the_retention_runner_resolves_guard_dirs(
    tmp_path: Path, window: int, after_read: str
) -> None:
    """_sweep_may_resolve_guard_dirs must say yes wherever the retention runner reads the guard
    source, which is what resolves a switched-off connection's directories. Drift in the runner's
    run condition fails here."""
    from messagefoundry.config.anchor import _sweep_may_resolve_guard_dirs
    from messagefoundry.config.models import Source
    from messagefoundry.config.settings import RetentionSettings
    from messagefoundry.pipeline.retention import RetentionRunner
    from messagefoundry.store import MessageStore
    from messagefoundry.transports.file import FileSource

    reg = load_config(_graph(tmp_path / "cfg", tmp_path, after_read=after_read))
    spec = reg.inbound["IB_T"].spec
    bound = FileSource(Source(type=spec.type, name="IB_T", settings=dict(spec.settings)))
    calls: list[int] = []

    def guard() -> tuple[Path, ...]:
        calls.append(1)
        return ()

    store = await MessageStore.open(tmp_path / "tie.db")
    try:
        runner = RetentionRunner(
            store,
            RetentionSettings.model_validate(
                {
                    "min_free_disk_mb": 0,
                    "wal_checkpoint_seconds": 0,
                    "audit_log_warn_rows": 0,
                    "processed_archive_days": window,
                }
            ),
            archive_source=lambda: (bound,),
            guard_source=guard,
        )
        await runner.run_once()
    finally:
        await store.close()
    predicted = _sweep_may_resolve_guard_dirs(reg, window)
    assert bool(calls) is predicted, (window, after_read)


def _managed_app(tmp_path: Path, cfg: Path, retention: Any) -> Any:
    from messagefoundry.__main__ import _environment_values_reader
    from messagefoundry.api import create_managed_app
    from messagefoundry.config.settings import (
        EgressSettings,
        EnvironmentsSettings,
        ServiceSettings,
    )

    return create_managed_app(
        db_path=tmp_path / "arch.db",
        config_dir=cfg,
        poll_interval=0.05,
        allow_no_auth=True,
        egress_settings=EgressSettings(deny_by_default=False),
        env_values_provider=_environment_values_reader(
            base_dir=tmp_path, dir_name="environments", environment="dev"
        ),
        static_credential_settings=ServiceSettings(
            environments=EnvironmentsSettings(base_dir=str(tmp_path))
        ),
        retention_settings=retention,
    )


async def test_managed_start_with_no_retention_runner_skips_the_switched_off_directory(
    tmp_path: Path,
) -> None:
    """With no retention settings the engine builds no retention runner, so no sweep runs and the
    switched-off directory env() does not fail the start. Before the fix it was refused."""
    cfg = _graph(tmp_path / "cfg", tmp_path, after_read="'move'")
    app = _managed_app(tmp_path, cfg, None)
    async with app.router.lifespan_context(app):
        assert app.state.engine.registry_runner is not None


async def test_managed_start_with_a_sweep_still_refuses_the_switched_off_directory(
    tmp_path: Path,
) -> None:
    from messagefoundry.config.settings import RetentionSettings
    from messagefoundry.config.wiring import WiringError

    cfg = _graph(tmp_path / "cfg", tmp_path, after_read="'move'")
    app = _managed_app(tmp_path, cfg, RetentionSettings(processed_archive_days=30))
    with pytest.raises(WiringError, match=r"references env\(\)"):
        async with app.router.lifespan_context(app):
            pass


@pytest.mark.parametrize(
    ("retention", "expected"),
    [
        ({}, 30),  # unset: auto-bounded
        ({"processed_archive_days": 0}, 0),  # explicit 0 respected
        ({"processed_archive_days": 7}, 7),
        ({"allow_unbounded_phi": True}, 0),  # the acknowledgement leaves an unset window at 0
    ],
)
def test_effective_window_days_matches_the_retention_gate(
    retention: dict[str, Any], expected: int
) -> None:
    from messagefoundry.config.retention_classification import (
        effective_window_days,
        evaluate_retention_gate,
    )
    from messagefoundry.config.settings import RetentionSettings, ServiceSettings

    settings = ServiceSettings(retention=RetentionSettings(**retention))
    assert effective_window_days(settings, "processed_archive_days") == expected
    evaluate_retention_gate(settings, enforcing=False, production=False, env_name="dev")
    assert settings.retention.processed_archive_days == expected
    assert effective_window_days(settings, "processed_archive_days") == expected


def test_effective_window_days_is_none_for_a_window_that_is_not_auto_bounded() -> None:
    from messagefoundry.config.retention_classification import effective_window_days
    from messagefoundry.config.settings import ServiceSettings

    assert effective_window_days(ServiceSettings(), "state_max_age_days") is None


@pytest.mark.parametrize(("window", "rc"), [(0, None), (30, 2)])
def test_serve_anchor_diagnostics_take_the_window(
    tmp_path: Path, window: int, rc: int | None
) -> None:
    """serve's AC-3 start check reads the window its retention gate left."""
    from messagefoundry.__main__ import _emit_anchor_diagnostics

    cfg = _graph(tmp_path / "cfg", tmp_path, after_read="'move'")
    got, _ = _emit_anchor_diagnostics(
        root=tmp_path,
        cwd=tmp_path,
        config_dir=str(cfg),
        env_file=tmp_path / "environments" / "prod.toml",
        service_config=None,
        store_path=str(tmp_path / "mf.db"),
        env_values_empty=True,
        archive_window_days=window,
    )
    assert got == rc


def test_may_archive_answers_true_for_a_factory_builder(monkeypatch: pytest.MonkeyPatch) -> None:
    """A builder that is not a class may build an archiving source nobody can see beforehand."""
    from messagefoundry.config.models import ConnectorType
    from messagefoundry.transports import base
    from messagefoundry.transports.file import FileSource

    def factory(config: Any) -> Any:
        return FileSource(config)

    monkeypatch.setitem(base._SOURCES, ConnectorType.FILE, factory)
    assert base.may_archive(ConnectorType.FILE, {"after_read": "leave"}) is True


@pytest.mark.parametrize("after_read", [None, "move", "leave", "delete"])
def test_file_archives_agrees_with_the_built_source(tmp_path: Path, after_read: str | None) -> None:
    from messagefoundry.config.models import ConnectorType, Source
    from messagefoundry.transports.file import FileSource

    settings: dict[str, Any] = {"directory": str(tmp_path)}
    if after_read is not None:
        settings["after_read"] = after_read
    built = FileSource(Source(type=ConnectorType.FILE, name="IB_T", settings=settings))
    assert FileSource.archives(settings) is built.archiving


@pytest.mark.parametrize(("after_read", "rc"), [("'leave'", 0), ("'move'", 2)])
def test_graph_pre_check_takes_the_window_from_the_settings(
    tmp_path: Path, after_read: str, rc: int
) -> None:
    """graph's AC-3 pre-check reads the window from an explicit --service-config."""
    cfg = _graph(tmp_path / "cfg", tmp_path, after_read=after_read)
    args = ["--project-root", str(tmp_path), "--config", str(cfg), "--env", "prod"]
    assert main(["graph", *args, "--service-config", _service_config(tmp_path)]) == rc


async def test_reload_that_makes_an_inbound_archive_is_refused(tmp_path: Path) -> None:
    """A start with no archiving inbound skips the switched-off directory env(); a reload that
    turns the inbound to after_read='move', so the sweep would resolve it, meets the check again."""
    from messagefoundry.config.settings import RetentionSettings
    from messagefoundry.config.wiring import WiringError

    cfg = _graph(tmp_path / "cfg", tmp_path, after_read="'leave'")
    app = _managed_app(tmp_path, cfg, RetentionSettings(processed_archive_days=30))
    async with app.router.lifespan_context(app):
        engine = app.state.engine
        assert engine.registry_runner is not None, "control: the start skipped OB_OFF's env()"
        _graph(cfg, tmp_path, after_read="'move'")
        with pytest.raises(WiringError, match=r"references env\(\)"):
            await engine.reload_detail(cfg)


async def test_window_is_read_at_each_check(tmp_path: Path) -> None:
    """The guard reads the runner's window when it runs, not when the app is built."""
    from messagefoundry.config.settings import RetentionSettings
    from messagefoundry.config.wiring import WiringError

    retention = RetentionSettings(processed_archive_days=0)
    cfg = _graph(tmp_path / "cfg", tmp_path, after_read="'move'")
    app = _managed_app(tmp_path, cfg, retention)
    retention.processed_archive_days = 30
    with pytest.raises(WiringError, match=r"references env\(\)"):
        async with app.router.lifespan_context(app):
            pass


@pytest.mark.parametrize("command", ["validate", "graph", "check"])
def test_a_stray_working_directory_settings_file_gives_no_window(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    command: str,
) -> None:
    """A messagefoundry.toml in the directory the command runs from is not the file a service
    reads, so with no --service-config its window 0 must not let the check pass."""
    root, here = tmp_path / "root", tmp_path / "here"
    root.mkdir()
    here.mkdir()
    (here / "messagefoundry.toml").write_text(
        "[retention]\nprocessed_archive_days = 0\n", encoding="utf-8"
    )
    monkeypatch.chdir(here)
    cfg = _graph(root / "cfg", root, after_read="'move'")
    rc = main([command, "--project-root", str(root), "--config", str(cfg), "--env", "prod"])
    assert rc == 2
    assert "references env()" in capsys.readouterr().err


def test_a_shell_retention_variable_is_not_the_window(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """This shell's MEFOR_RETENTION_* variables are not serve's environment, so they neither
    widen nor narrow the window read from an explicit --service-config."""
    toml = tmp_path / "messagefoundry.toml"
    toml.write_text("[retention]\nprocessed_archive_days = 30\n", encoding="utf-8")
    monkeypatch.setenv("MEFOR_RETENTION_PROCESSED_ARCHIVE_DAYS", "0")
    cfg = _graph(tmp_path / "cfg", tmp_path, after_read="'move'")
    args = ["--project-root", str(tmp_path), "--config", str(cfg), "--env", "prod"]
    assert main(["validate", *args, "--service-config", str(toml)]) == 2


def test_a_raising_archives_hook_counts_and_is_logged(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    from messagefoundry.config.models import ConnectorType
    from messagefoundry.transports import base

    class _Broken:
        @staticmethod
        def archives(settings: Any) -> bool:
            raise KeyError("after_read")

    monkeypatch.setitem(base._SOURCES, ConnectorType.FILE, _Broken)
    with caplog.at_level("WARNING", logger="messagefoundry.transports.base"):
        assert base.may_archive(ConnectorType.FILE, {}) is True
    assert "archives() hook raised KeyError" in caplog.text
