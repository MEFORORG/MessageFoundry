# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #6808: the engine-shard config preflight fails closed on any ``BaseException``.

``_config_preflight.main`` caught only ``Exception``. A ``SystemExit`` that left ``load_config``
then left ``main`` too, and ``SystemExit(0)`` ended the child with exit 0 and no summary: the
supervisor read a config that never finished loading as one that loaded. A config module's own
``sys.exit()`` at import is refused by the loader (vault BACKLOG #3134), but not every read of
author code is under that guard: graph validation reads an ``accepts=`` partial's ``func``, which a
``functools.partial`` subclass can override, and what that raises leaves ``load_config`` as raised.

Each test here fails on the tree before the change, except the two the docstrings call controls:
the import-failure one and the ``KeyboardInterrupt`` one.
"""

from __future__ import annotations

import subprocess
import sys
import textwrap
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest

from messagefoundry.childenv import engine_environment, python_child_argv
from messagefoundry.config import wiring
from messagefoundry.pipeline import _config_preflight

#: A value that must never reach the summary line: a ``SystemExit``'s argument is author text.
_PLANTED = "DOE^JANE-6808"


@pytest.fixture(autouse=True)
def _keep_process_hooks() -> Iterator[None]:
    """``main`` installs the last-resort hooks process-wide; put back what was there, so a later
    test in this worker keeps pytest's own."""
    saved = (sys.excepthook, threading.excepthook, sys.unraisablehook)
    try:
        yield
    finally:
        sys.excepthook, threading.excepthook, sys.unraisablehook = saved


def _config_whose_validation_exits(tmp_path: Path, code: int) -> Path:
    """A config whose module body runs cleanly, and whose graph validation then runs author code
    that calls ``sys.exit(code)``. It is armed after the declaration, so the module itself, which
    the loader guards, raises nothing."""
    config = tmp_path / "config"
    config.mkdir()
    (config / "graph.py").write_text(
        textwrap.dedent(
            f"""
            import functools
            import sys

            from messagefoundry import MLLP, Send, handler, inbound, outbound, router

            inbound("IB_T", MLLP(port=19411), router="r")
            outbound("OB_T", MLLP(host="127.0.0.1", port=19412))

            @router("r")
            def r(msg):
                return ["h"]

            _armed = []

            def _yes(msg):
                return True

            class _Partial(functools.partial):
                @property
                def func(self):
                    if _armed:
                        sys.exit({code})
                    return _yes

            @handler("h", accepts=_Partial(_yes))
            def h(msg):
                return Send("OB_T", str(msg))

            _armed.append(1)
            """
        ),
        encoding="utf-8",
    )
    return config


def _run_child(config: Path) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [*python_child_argv("messagefoundry.pipeline._config_preflight"), str(config)],
        capture_output=True,
        env=engine_environment(),
        timeout=120,
        check=False,
    )


def test_a_sys_exit_zero_during_the_load_fails_the_real_child(tmp_path: Path) -> None:
    """End to end, with the child's real command line: exit 0 would read as a config that loaded."""
    done = _run_child(_config_whose_validation_exits(tmp_path, 0))
    assert done.returncode == _config_preflight.EXIT_OTHER, done
    lines = done.stderr.decode("utf-8", "replace").splitlines()
    summaries = [ln for ln in lines if ln.startswith(_config_preflight.SUMMARY_PREFIX)]
    assert summaries == [f"{_config_preflight.SUMMARY_PREFIX}SystemExit"], lines


async def test_the_supervisor_refuses_a_config_that_exits_zero_while_loading(
    tmp_path: Path,
) -> None:
    from messagefoundry.pipeline.supervisor import preflight_shard_config

    refusal = await preflight_shard_config(str(_config_whose_validation_exits(tmp_path, 0)))
    assert refusal is not None
    assert "SystemExit" in refusal and "no engine shard was started" in refusal, refusal


@pytest.mark.parametrize("code", [0, 1, None, _PLANTED])
def test_a_system_exit_leaving_the_load_is_a_failed_preflight(
    code: int | str | None,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def exits(directory: str) -> None:
        raise SystemExit(code)

    monkeypatch.setattr(wiring, "load_config", exits)
    assert _config_preflight.main(["preflight", "unused"]) == _config_preflight.EXIT_OTHER
    err = capsys.readouterr().err
    # The type alone: the argument is the author's, and can be any text.
    assert err == f"{_config_preflight.SUMMARY_PREFIX}SystemExit\n"


def test_another_base_exception_leaving_the_load_is_a_failed_preflight(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    class AuthorStop(BaseException):
        pass

    def stops(directory: str) -> None:
        raise AuthorStop(_PLANTED)

    monkeypatch.setattr(wiring, "load_config", stops)
    assert _config_preflight.main(["preflight", "unused"]) == _config_preflight.EXIT_OTHER
    err = capsys.readouterr().err
    assert err == f"{_config_preflight.SUMMARY_PREFIX}AuthorStop\n"


def test_an_exception_whose_message_exits_is_still_a_failed_preflight(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Reading the message of an ``Exception`` that left the load runs its ``__str__``, author code
    that can call ``sys.exit(0)``. The summary is then the type alone, and the preflight fails."""

    class Exits(Exception):
        def __str__(self) -> str:
            raise SystemExit(0)

    def fails(directory: str) -> None:
        raise Exits

    monkeypatch.setattr(wiring, "load_config", fails)
    assert _config_preflight.main(["preflight", "unused"]) == _config_preflight.EXIT_OTHER
    assert capsys.readouterr().err == f"{_config_preflight.SUMMARY_PREFIX}Exits\n"


def test_an_exception_named_by_a_str_subclass_that_exits_is_still_a_failed_preflight(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """An author can set a class's ``__name__`` to a ``str`` subclass, whose own ``__str__`` and
    ``__format__`` would run when the name is used."""

    class Exits(str):
        def __str__(self) -> str:
            raise SystemExit(0)

        def __format__(self, spec: str) -> str:
            raise SystemExit(0)

    class Named(Exception):
        pass

    Named.__name__ = Exits("Named")

    def fails(directory: str) -> None:
        raise Named("refused")

    monkeypatch.setattr(wiring, "load_config", fails)
    assert _config_preflight.main(["preflight", "unused"]) == _config_preflight.EXIT_OTHER
    assert capsys.readouterr().err == f"{_config_preflight.SUMMARY_PREFIX}Named: refused\n"


def test_an_import_error_whose_message_exits_keeps_its_import_advice(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    class Exits(ModuleNotFoundError):
        def __str__(self) -> str:
            raise SystemExit(0)

    def fails(directory: str) -> None:
        raise Exits

    monkeypatch.setattr(wiring, "load_config", fails)
    assert _config_preflight.main(["preflight", "unused"]) == _config_preflight.EXIT_IMPORT
    assert capsys.readouterr().err == f"{_config_preflight.SUMMARY_PREFIX}Exits\n"


def test_an_import_error_still_reports_as_an_import_failure(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A control: the ``Exception`` path and its helper advice are unchanged."""

    def fails(directory: str) -> None:
        raise ModuleNotFoundError("No module named 'helper_6808'", name="helper_6808")

    monkeypatch.setattr(wiring, "load_config", fails)
    assert _config_preflight.main(["preflight", "unused"]) == _config_preflight.EXIT_IMPORT
    assert "helper_6808" in capsys.readouterr().err


def test_a_keyboard_interrupt_still_stops_the_child(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Ctrl-C is an operator stopping the child, not a config verdict, so it leaves as raised. The
    child then ends by the interrupt, which is a non-zero exit, so the preflight still fails."""

    def interrupted(directory: str) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(wiring, "load_config", interrupted)
    with pytest.raises(KeyboardInterrupt):
        _config_preflight.main(["preflight", "unused"])
    assert _config_preflight.SUMMARY_PREFIX not in capsys.readouterr().err
