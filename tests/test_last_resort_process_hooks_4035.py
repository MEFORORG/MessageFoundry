# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #4035: the last-resort hooks reach every shipped process, and ``sys.unraisablehook`` too.

``run_cli`` installed ``sys.excepthook`` and ``threading.excepthook`` for every command line, but
three shipped processes never call it: the sandbox worker child, the supervisor's config-preflight
child and the tray. And no hook routed ``sys.unraisablehook`` through ``safe_exc``, so an exception
Python could not raise, such as one from a refused ``accepts=`` verdict's ``finally``, reached the
stdlib default, which writes its text and traceback to stderr.

Each test here fails on the tree before the change: the names it imports did not exist, or the
process left the stdlib hooks in place, or a child's stderr carried the planted value.
"""

from __future__ import annotations

import subprocess
import sys
import textwrap
import threading
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest

from messagefoundry import last_resort, remotedebug
from messagefoundry.childenv import engine_environment, python_child_argv
from messagefoundry.last_resort import (
    _excepthook,
    _thread_excepthook,
    _unraisablehook,
    install_process_hooks,
    install_unraisablehook,
)

# A PHI-bearing HL7 fragment, as in tests/test_last_resort.py; it must never reach a log line.
PHI = "PID|1||100^^^H^MR||DOE^JANE"
_REPO = Path(__file__).resolve().parents[1]


@pytest.fixture
def stock_hooks() -> Iterator[None]:
    """Put the three stdlib defaults in, and the hooks that were there back afterwards.

    These are process-wide. pytest keeps a hook of its own on ``sys.unraisablehook``, which
    :func:`install_unraisablehook` leaves alone by design, so the default goes in first or the
    install has nothing to replace."""
    saved = (sys.excepthook, threading.excepthook, sys.unraisablehook)
    sys.excepthook = sys.__excepthook__
    threading.excepthook = threading.__excepthook__
    sys.unraisablehook = sys.__unraisablehook__
    try:
        yield
    finally:
        sys.excepthook, threading.excepthook, sys.unraisablehook = saved


def _assert_all_three_installed() -> None:
    assert sys.excepthook is _excepthook
    assert threading.excepthook is _thread_excepthook
    assert sys.unraisablehook is _unraisablehook


def _unraisable(exc: BaseException, obj: object = None) -> sys.UnraisableHookArgs:
    try:
        raise exc
    except BaseException as caught:  # the shape the interpreter hands an unraisable hook
        return cast(
            "sys.UnraisableHookArgs",
            SimpleNamespace(
                exc_type=type(caught),
                exc_value=caught,
                exc_traceback=caught.__traceback__,
                err_msg=f"Exception ignored in: {obj!r}",
                object=obj,
            ),
        )


# --- the hook itself ---------------------------------------------------------------------------


class _ReprQuotesPhi:
    def __repr__(self) -> str:
        return PHI


def test_the_unraisable_hook_writes_one_redacted_line_naming_the_frame(
    capsys: pytest.CaptureFixture[str],
) -> None:
    _unraisablehook(_unraisable(ValueError(PHI), _ReprQuotesPhi()))
    err = capsys.readouterr().err
    assert err.count("\n") == 1, err
    assert "last-resort" in err and "ValueError" in err
    # The frame names the place, as code: this module's `_unraisable` raised it.
    assert "_unraisable (test_last_resort_process_hooks_4035.py:" in err
    assert "DOE" not in err and "JANE" not in err


def test_the_place_names_the_owning_frame_and_the_raising_one() -> None:
    def library_call() -> None:
        raise OSError("closed")

    def owner() -> None:
        library_call()

    try:
        owner()
    except OSError as caught:
        tb = caught.__traceback__
    args = cast(
        "sys.UnraisableHookArgs",
        SimpleNamespace(
            exc_type=OSError, exc_value=None, exc_traceback=tb, err_msg=None, object=None
        ),
    )
    where = last_resort._where(args)
    # A traceback starts at the frame that caught it, here this test, as a finalizer's starts at
    # the finalizer. The outermost and the innermost frames are both named.
    outer, inner = where.split(" -> ")
    assert outer.startswith("test_the_place_names_the_owning_frame_and_the_raising_one (")
    assert inner.endswith(
        ".library_call (test_last_resort_process_hooks_4035.py:"
        f"{library_call.__code__.co_firstlineno + 1})"
    )


def test_without_a_traceback_the_hook_names_only_the_objects_type(
    capsys: pytest.CaptureFixture[str],
) -> None:
    args = cast(
        "sys.UnraisableHookArgs",
        SimpleNamespace(
            exc_type=ValueError,
            exc_value=ValueError(PHI),
            exc_traceback=None,
            err_msg=f"Exception ignored in: {PHI}",
            object=_ReprQuotesPhi(),
        ),
    )
    _unraisablehook(args)
    err = capsys.readouterr().err
    assert "an object of type _ReprQuotesPhi" in err
    assert "DOE" not in err and "JANE" not in err


def test_a_multi_line_message_stays_one_line(capsys: pytest.CaptureFixture[str]) -> None:
    _unraisablehook(_unraisable(ValueError("first\nWiringError: forged")))
    err = capsys.readouterr().err
    assert err.count("\n") == 1, err


class _ExitsInStr(Exception):
    def __str__(self) -> str:
        raise SystemExit(PHI)


@pytest.mark.parametrize("raised", [ValueError(PHI), SystemExit(PHI), KeyboardInterrupt()])
def test_the_hook_never_raises_when_the_exception_cannot_be_rendered(
    raised: BaseException, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A raise from the hook would reach the stdlib default, which prints it raw: a BaseException
    from author code included."""

    def refuses(exc: BaseException) -> str:
        raise raised

    monkeypatch.setattr(last_resort, "safe_exc", refuses)
    _unraisablehook(_unraisable(_ExitsInStr()))
    err = capsys.readouterr().err
    assert "could not be rendered" in err
    assert "DOE" not in err


def test_the_hook_scrubs_credentials_from_the_line(capsys: pytest.CaptureFixture[str]) -> None:
    """``safe_exc`` keeps an exception's message, and the line never reaches a log handler's
    credential pass, so the hook applies that pass itself."""
    _unraisablehook(
        _unraisable(
            ConnectionError("connect failed: postgresql://svc:S3cretPw9@db:5432/x password=hunter2")
        )
    )
    err = capsys.readouterr().err
    assert "ConnectionError" in err
    assert "S3cretPw9" not in err and "hunter2" not in err, err


def test_a_callers_narrow_dsn_reading_does_not_reach_the_hook(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The hook runs on whatever thread and context a collection lands in, the audit tee's
    narrowing switch included, so it scrubs in a fresh context."""
    from messagefoundry.secretscrub import dsn_readings_as_before_batch_20010

    dsn = "postgres://ops@srv:@Kv5Sec7@h/db"
    with dsn_readings_as_before_batch_20010():
        _unraisablehook(_unraisable(ConnectionError(dsn)))
    err = capsys.readouterr().err
    assert "ConnectionError" in err
    assert "Kv5Sec7" not in err, err


def test_a_utf8_stderr_keeps_the_characters(capsys: pytest.CaptureFixture[str]) -> None:
    """The ASCII form is a fallback for a stream that refuses a character, not the rule."""
    _unraisablehook(_unraisable(ValueError("café failed")))
    assert "café failed" in capsys.readouterr().err


class _Cp1252Strict:
    """A stderr whose encoding refuses what cp1252 cannot hold, as a strict console stream does."""

    def __init__(self) -> None:
        self.written: list[str] = []

    def write(self, text: str) -> int:
        text.encode("cp1252", "strict")
        self.written.append(text)
        return len(text)

    def flush(self) -> None:
        pass


def test_a_strict_narrow_stderr_still_gets_the_line(monkeypatch: pytest.MonkeyPatch) -> None:
    stream = _Cp1252Strict()
    monkeypatch.setattr(sys, "stderr", stream)
    _unraisablehook(_unraisable(ValueError("中文 \U0001f600 failed")))
    assert len(stream.written) == 1
    line = stream.written[0]
    assert line.startswith("last-resort: unraisable exception") and line.endswith("\n")
    assert line.isascii()


def test_the_hook_writes_nothing_where_stderr_is_none(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "stderr", None)  # pythonw
    _unraisablehook(_unraisable(ValueError(PHI)))


def test_the_unraisable_hook_tolerates_a_missing_exc_value(
    capsys: pytest.CaptureFixture[str],
) -> None:
    args = cast(
        "sys.UnraisableHookArgs",
        SimpleNamespace(
            exc_type=RuntimeError, exc_value=None, exc_traceback=None, err_msg=None, object=None
        ),
    )
    _unraisablehook(args)
    assert "RuntimeError" in capsys.readouterr().err


# --- install_unraisablehook --------------------------------------------------------------------


def test_install_replaces_the_stdlib_default_and_a_repeat_changes_nothing(
    stock_hooks: None,
) -> None:
    install_unraisablehook()
    assert sys.unraisablehook is _unraisablehook
    install_unraisablehook()
    assert sys.unraisablehook is _unraisablehook


def test_install_replaces_a_none_hook(stock_hooks: None) -> None:
    """None makes Python use the raw default writer, so it is replaced like the default."""
    sys.unraisablehook = None  # type: ignore[assignment]
    install_unraisablehook()
    assert sys.unraisablehook is _unraisablehook


def test_install_leaves_a_hook_someone_else_put_in(stock_hooks: None) -> None:
    def theirs(unraisable: sys.UnraisableHookArgs) -> None:
        pass

    sys.unraisablehook = theirs
    install_unraisablehook()
    assert sys.unraisablehook is theirs


@pytest.mark.parametrize("depth", [1, 2])
def test_install_goes_beneath_the_remote_debug_guards_quiet_wrapper(
    stock_hooks: None, depth: int, capsys: pytest.CaptureFixture[str]
) -> None:
    """The guard's wrapper goes on at import of ``messagefoundry.__main__``, before ``run_cli``. The
    install must keep it in front, still dropping the guard's own refusal, and put the redacting
    hook where the default stood beneath it. Two wrappers stand when a cut-off probe made a later
    install call wrap again."""
    hook: Any = sys.__unraisablehook__
    for _ in range(depth):
        hook = remotedebug.QuietUnraisableHook(hook)
    outer = hook
    sys.unraisablehook = outer
    install_unraisablehook()
    assert sys.unraisablehook is outer
    innermost: Any = outer
    while isinstance(innermost.__wrapped__, remotedebug.QuietUnraisableHook):
        innermost = innermost.__wrapped__
    assert innermost.__wrapped__ is _unraisablehook

    capsys.readouterr()
    sys.unraisablehook(_unraisable(remotedebug.RemoteScriptRefused("refused")))
    assert capsys.readouterr().err == ""  # the wrapper still drops its own refusal
    sys.unraisablehook(_unraisable(ValueError(PHI)))
    err = capsys.readouterr().err
    assert "ValueError" in err and "DOE" not in err


def test_install_goes_beneath_a_quiet_wrapper_over_none(stock_hooks: None) -> None:
    """None beneath the wrapper is replaced like the default: the wrapper would call it, raise
    TypeError, and Python would report only that error, losing the original report."""
    wrapper = remotedebug.QuietUnraisableHook(None)  # type: ignore[arg-type]
    sys.unraisablehook = wrapper
    install_unraisablehook()
    assert sys.unraisablehook is wrapper and wrapper.__wrapped__ is _unraisablehook


def test_install_leaves_a_quiet_wrapper_over_someone_elses_hook(stock_hooks: None) -> None:
    def theirs(unraisable: sys.UnraisableHookArgs) -> None:
        pass

    wrapper = remotedebug.QuietUnraisableHook(theirs)
    sys.unraisablehook = wrapper
    install_unraisablehook()
    assert sys.unraisablehook is wrapper and wrapper.__wrapped__ is theirs
    assert remotedebug.put_beneath_quiet_wrapper(_unraisablehook) is False


# --- run_cli and the three processes that never call it ----------------------------------------


def test_run_cli_installs_the_unraisable_hook(
    stock_hooks: None,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from messagefoundry.__main__ import main

    monkeypatch.chdir(tmp_path)  # no stray ./messagefoundry.toml decides the exit
    assert main(["ai-policy", "--json"]) == 0
    capsys.readouterr()
    _assert_all_three_installed()


def test_the_config_preflight_child_installs_the_hooks(
    stock_hooks: None, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from messagefoundry.pipeline import _config_preflight

    config = tmp_path / "config"
    config.mkdir()
    (config / "graph.py").write_text('raise ValueError("refused on purpose")\n', encoding="utf-8")
    assert _config_preflight.main(["preflight", str(config)]) == _config_preflight.EXIT_OTHER
    capsys.readouterr()
    _assert_all_three_installed()


def test_the_config_preflight_child_reports_an_unraisable_exception_redacted(
    tmp_path: Path,
) -> None:
    """End to end, in the child the supervisor starts, with its real command line and environment:
    the stdlib default would print the planted value to the stderr the supervisor reads."""
    config = tmp_path / "config"
    config.mkdir()
    (config / "graph.py").write_text(
        textwrap.dedent(
            f"""
            class _Dies:
                def __del__(self):
                    raise ValueError({PHI!r})

            _Dies()
            """
        ),
        encoding="utf-8",
    )
    done = subprocess.run(
        [*python_child_argv("messagefoundry.pipeline._config_preflight"), str(config)],
        capture_output=True,
        env=engine_environment(),
        timeout=120,
        check=False,
    )
    err = done.stderr.decode("utf-8", "replace")
    assert "last-resort" in err and "ValueError" in err, err
    assert "_Dies.__del__" in err, err  # the place, read from the traceback
    assert "DOE" not in err and "JANE" not in err, err


def _late_unraisable_config(tmp_path: Path) -> Path:
    """A config that fails an import, and whose ``atexit`` callback makes the unraisable hook
    write after the child has printed its summary."""
    config = tmp_path / "config"
    config.mkdir()
    (config / "graph.py").write_text(
        textwrap.dedent(
            """
            import atexit

            class _Dies:
                def __del__(self):
                    raise ValueError("late on purpose")

            atexit.register(lambda: _Dies())
            import no_such_helper_4035
            """
        ),
        encoding="utf-8",
    )
    return config


def test_the_late_unraisable_line_follows_the_preflight_summary(tmp_path: Path) -> None:
    """The case reproduces in the real child: the hook's line is its last, below the summary."""
    from messagefoundry.pipeline import _config_preflight

    config = _late_unraisable_config(tmp_path)
    done = subprocess.run(
        [*python_child_argv("messagefoundry.pipeline._config_preflight"), str(config)],
        capture_output=True,
        env=engine_environment(),
        timeout=120,
        check=False,
    )
    assert done.returncode == _config_preflight.EXIT_IMPORT
    lines = [ln for ln in done.stderr.decode("utf-8", "replace").splitlines() if ln.strip()]
    assert lines[-1].startswith("last-resort: unraisable exception"), lines
    assert any(ln.startswith(_config_preflight.SUMMARY_PREFIX) for ln in lines[:-1]), lines


async def test_the_supervisor_reads_the_summary_past_a_late_unraisable_line(
    tmp_path: Path,
) -> None:
    """With that late line below the summary, the supervisor must still report the summary."""
    from messagefoundry.pipeline import _config_preflight
    from messagefoundry.pipeline.supervisor import preflight_shard_config

    refusal = await preflight_shard_config(str(_late_unraisable_config(tmp_path)))
    assert refusal is not None
    assert "no_such_helper_4035" in refusal, refusal
    assert "last-resort" not in refusal and _config_preflight.SUMMARY_PREFIX not in refusal


async def test_the_supervisor_falls_back_to_the_last_line_without_a_summary(
    tmp_path: Path,
) -> None:
    """A child that dies before its summary, here by ``os._exit``, writes no prefixed line; the
    supervisor reports its last line instead."""
    from messagefoundry.pipeline.supervisor import preflight_shard_config

    config = tmp_path / "config"
    config.mkdir()
    (config / "graph.py").write_text(
        textwrap.dedent(
            """
            import os, sys
            sys.stderr.write("exits-before-summary-4035\\n")
            sys.stderr.flush()
            os._exit(5)
            """
        ),
        encoding="utf-8",
    )
    refusal = await preflight_shard_config(str(config))
    assert refusal is not None
    assert "(exits-before-summary-4035)" in refusal, refusal


def test_the_preflight_summary_is_one_write(
    stock_hooks: None, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``print`` writes the text and the newline apart, and another thread's hook line could land
    between them; the summary goes out in one write."""
    from messagefoundry.pipeline import _config_preflight

    writes: list[str] = []

    class _Recorder:
        def write(self, text: str) -> int:
            writes.append(text)
            return len(text)

        def flush(self) -> None:
            pass

    config = tmp_path / "config"
    config.mkdir()
    (config / "graph.py").write_text('raise ValueError("refused on purpose")\n', "utf-8")
    monkeypatch.setattr(sys, "stderr", _Recorder())
    assert _config_preflight.main(["preflight", str(config)]) == _config_preflight.EXIT_OTHER
    summaries = [w for w in writes if w.startswith(_config_preflight.SUMMARY_PREFIX)]
    assert len(summaries) == 1 and summaries[0].endswith("\n"), writes


def test_the_sandbox_worker_child_installs_the_hooks_and_reports_redacted() -> None:
    """The worker manipulates fd 0 and fd 1, so its ``main`` runs in a child. Its stdin is the null
    device, so ``main`` reads EOF and returns; an object whose ``__del__`` raises is then collected
    in the same process."""
    script = textwrap.dedent(
        f"""
        import sys, threading
        from messagefoundry import last_resort
        from messagefoundry.pipeline import _sandbox_worker

        _sandbox_worker.main()
        installed = (
            sys.excepthook is last_resort._excepthook
            and threading.excepthook is last_resort._thread_excepthook
            and sys.unraisablehook is last_resort._unraisablehook
        )
        sys.stderr.write("HOOKS-INSTALLED=%s\\n" % installed)

        class _Dies:
            def __del__(self):
                raise ValueError({PHI!r})

        _Dies()
        sys.stderr.flush()
        """
    )
    done = subprocess.run(
        [sys.executable, "-c", script],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        cwd=_REPO,
        timeout=120,
        check=False,
    )
    err = done.stderr.decode("utf-8", "replace")
    assert "HOOKS-INSTALLED=True" in err, err
    assert "last-resort" in err and "ValueError" in err, err
    assert "_Dies.__del__" in err, err  # the place, read from the traceback
    assert "DOE" not in err and "JANE" not in err, err


def test_the_tray_installs_the_hooks(
    stock_hooks: None, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The first branch of the tray's ``main`` returns on any platform but Windows, so pretending to
    be another platform reaches it without starting a shell. The hooks go in before it."""
    from messagefoundry.tray import __main__ as tray_main

    monkeypatch.setattr(sys, "platform", "linux")
    assert tray_main.main() == 1
    capsys.readouterr()
    _assert_all_three_installed()


def test_install_process_hooks_reaches_a_patched_install_excepthook(
    stock_hooks: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``tests/test_config_anchoring.py`` and others patch ``last_resort.install_excepthook``; the
    shared installer must look it up at call time, or those patches silently stop applying."""
    called: list[str] = []
    monkeypatch.setattr(last_resort, "install_excepthook", lambda: called.append("sys"))
    install_process_hooks()
    assert called == ["sys"]
    assert sys.excepthook is sys.__excepthook__
