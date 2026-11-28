# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""A config module's own exception text is withheld from the loader's diagnostic (vault BACKLOG #3249).

``_exec_module`` used to wrap whatever a config module raised as ``error loading config module
<file>: <exception text>``, and pass a ``WiringError`` the module raised itself through untouched. That
text is author code's, and can carry any value the module held, and it reaches at least
``messagefoundry validate`` and ``check`` output (so CI logs), the reload WARNING and the
``POST /connections/{name}/flag`` 409. The loader now names the exception TYPE and the line in the
config module instead. A ``WiringError`` raised inside ``messagefoundry`` is the engine's own wording
and keeps its text, less the whole text of any foreign exception it wraps (vault BACKLOG #3765).

Every planted string is assembled at run time, so no committed literal looks like a secret."""

from __future__ import annotations

import asyncio
import inspect
import logging
import signal
import subprocess
import sys
import textwrap
import traceback
from collections.abc import AsyncIterator, Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import ModuleType

import httpx
import pytest
import uvicorn

import messagefoundry
from messagefoundry.__main__ import main
from messagefoundry.api import create_managed_app
from messagefoundry.config import wiring
from messagefoundry.config.settings import (
    INSECURE_CONFIG_SOURCE_ESCAPE_ENV,
    SECURITY_ENFORCEMENT_ENV,
    EgressSettings,
)
from messagefoundry.config.wiring import WiringError, load_config, validate_config
from messagefoundry.exception_origin import (
    ExceptionChainTooLong,
    exception_chain,
    raised_by_the_engine,
    raised_only_by_the_engine,
    worded_by_the_engine,
)
from messagefoundry.pipeline import Engine
from messagefoundry.privilege_probes import excused_failure

#: Assembled at run time: the text a config module raises, which must never be echoed.
NEEDLE = "-".join(["planted", "module", "text", "7f3a"])


def _write(d: Path, name: str, body: str) -> Path:
    path = d / name
    path.write_text(textwrap.dedent(body), encoding="utf-8")
    return path


def _messages(d: Path) -> list[str]:
    return [x.message for x in validate_config(d, allow_empty=True)]


@pytest.mark.parametrize("exc_type", ["RuntimeError", "KeyError", "ValueError"])
def test_a_module_exception_names_its_type_and_line_not_its_text(
    tmp_path: Path, exc_type: str
) -> None:
    _write(tmp_path, "feed.py", f"x = 1\n\nraise {exc_type}({NEEDLE!r})\n")
    (msg,) = _messages(tmp_path)
    assert NEEDLE not in msg
    assert msg.startswith("error loading config module feed.py: ")
    assert exc_type in msg and "line 3" in msg and "withheld" in msg


def test_a_syntax_error_names_its_line(tmp_path: Path) -> None:
    _write(tmp_path, "feed.py", f"a = 1\nb = (\nc = {NEEDLE!r}\n")
    (msg,) = _messages(tmp_path)
    assert NEEDLE not in msg
    assert "SyntaxError at line 2" in msg  # the unclosed "(" opens on line 2


def test_a_wiring_error_the_module_raises_itself_is_withheld(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "feed.py",
        f"""
        from messagefoundry.config.wiring import WiringError

        raise WiringError({NEEDLE!r})
        """,
    )
    (msg,) = _messages(tmp_path)
    assert NEEDLE not in msg
    assert "WiringError" in msg and "line 4" in msg


def test_an_exception_from_a_helper_module_is_withheld_and_names_the_helper(
    tmp_path: Path,
) -> None:
    # The deepest frame in the config directory is the helper's, so the helper is the file named.
    _write(tmp_path, "_helper.py", f"def boom():\n    raise RuntimeError({NEEDLE!r})\n")
    _write(tmp_path, "feed.py", "from _helper import boom\n\nboom()\n")
    (msg,) = _messages(tmp_path)
    assert NEEDLE not in msg
    assert "feed.py: RuntimeError in _helper.py at line 2" in msg


def test_a_relative_config_dir_still_names_the_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The import machinery records an absolute filename; the loader compares resolved paths.
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    _write(cfg, "feed.py", f"x = 1\nraise RuntimeError({NEEDLE!r})\n")
    monkeypatch.chdir(tmp_path)
    (msg,) = _messages(Path("cfg"))
    assert "RuntimeError at line 2" in msg


@pytest.mark.parametrize(
    ("body", "names"),
    [
        ("import mefor_no_such_module_3249\n", "'mefor_no_such_module_3249'"),
        ("from json import mefor_no_such_name_3249\n", "'json', 'mefor_no_such_name_3249'"),
        ("x = mefor_undefined_3249\n", "'mefor_undefined_3249'"),
        ("from _hh import mefor_missing_3249\n", "'_hh', 'mefor_missing_3249'"),
    ],
    ids=["module", "from-import", "name", "helper-from-import"],
)
def test_an_import_or_name_error_keeps_the_identifier(
    tmp_path: Path, body: str, names: str
) -> None:
    # An identifier from the SOURCE is not a value, and it is the actionable half.
    _write(tmp_path, "_hh.py", "X = 1\n")
    _write(tmp_path, "feed.py", body)
    (msg,) = _messages(tmp_path)
    assert f"naming {names}" in msg and "line 1" in msg


def test_the_withheld_text_is_not_chained_either(tmp_path: Path) -> None:
    # A rendered traceback (a log.exception on a reload) would print a chained cause in full.
    _write(tmp_path, "feed.py", f"raise RuntimeError({NEEDLE!r})\n")
    with pytest.raises(WiringError) as ei:
        load_config(tmp_path)
    assert ei.value.__cause__ is None and ei.value.__context__ is None


def test_an_engine_wiring_error_passes_through_unchanged(tmp_path: Path) -> None:
    # Raised inside messagefoundry, so the wording is the engine's: it names the connection, which is
    # the diagnostic an author needs, and nothing the module computed.
    _write(
        tmp_path,
        "feed.py",
        """
        from messagefoundry import MLLP, outbound

        outbound("OB_DUP", MLLP(host="127.0.0.1", port=2575))
        outbound("OB_DUP", MLLP(host="127.0.0.1", port=2575))
        """,
    )
    (msg,) = _messages(tmp_path)
    assert "OB_DUP" in msg and "withheld" not in msg


def test_load_config_withholds_the_text_too(tmp_path: Path) -> None:
    # The route the reload WARNING goes through.
    _write(tmp_path, "feed.py", f"raise RuntimeError({NEEDLE!r})\n")
    with pytest.raises(WiringError) as ei:
        load_config(tmp_path)
    assert NEEDLE not in str(ei.value)
    assert "RuntimeError" in str(ei.value) and "line 1" in str(ei.value)


# --- the connection-flag route, which no longer loads a module (BACKLOG #2623) ----------------------

_LOGIC_PY = """
import pathlib

from messagefoundry import Send, handler, router

# Trips only once the test drops the marker, so the engine loads clean and any later load fails.
if (pathlib.Path(__file__).parent / "_trip").exists():
    raise RuntimeError({needle!r})

@router("r")
def route(msg):
    return ["h"]

@handler("h")
def handle(msg):
    return Send("OB_TOML", msg)
"""

_CONNECTIONS_TOML = """
[[inbound]]
name = "IB_TOML"
transport = "mllp"
router = "r"
[inbound.settings]
port = 2611

[[outbound]]
name = "OB_TOML"
transport = "mllp"
[outbound.settings]
host = "127.0.0.1"
port = 2711
"""


@pytest.fixture
async def toml_engine(tmp_path: Path) -> AsyncIterator[Engine]:
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    _write(cfg, "logic.py", _LOGIC_PY.format(needle=NEEDLE))
    _write(cfg, "connections.toml", _CONNECTIONS_TOML)
    eng = await Engine.create(
        tmp_path / "flag.db",
        poll_interval=0.02,
        config_dir=cfg,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    eng.add_registry(load_config(cfg))
    try:
        yield eng
    finally:
        await eng.stop()


async def test_the_flag_route_never_reaches_a_module_that_would_raise(
    toml_engine: Engine, tmp_path: Path
) -> None:
    """A toggle ran every config module, so this route could carry a module's text in a 409. It
    runs none now (BACKLOG #2623): the tripped module raises on any load, and the toggle lands."""
    from messagefoundry.api import create_app
    from tests.test_connection_audit_writes import _deployer, _login

    service = await _deployer(toml_engine)
    (tmp_path / "cfg" / "_trip").write_text("", encoding="utf-8")
    transport = httpx.ASGITransport(app=create_app(toml_engine, auth=service))
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _login(c)
        r = await c.post(
            "/connections/OB_TOML/flag", json={"direction": "outbound", "flagged": True}, headers=h
        )
    assert r.status_code == 200, r.text
    assert NEEDLE not in r.text


def test_a_name_computed_at_run_time_is_withheld(tmp_path: Path) -> None:
    # getattr/import_module put a RUNTIME value in .name, which the source line does not spell.
    _write(tmp_path, "feed.py", f"import os\nv = {NEEDLE.replace('-', '_')!r}\ngetattr(os, v)\n")
    (msg,) = _messages(tmp_path)
    assert "AttributeError at line 3" in msg
    assert NEEDLE.replace("-", "_") not in msg and "naming" not in msg


def test_an_odd_syntax_error_does_not_escape(tmp_path: Path) -> None:
    # A module can raise SyntaxError itself, with a non-str filename and a non-int line.
    _write(tmp_path, "feed.py", f"raise SyntaxError('x', (123, {NEEDLE!r}, 1, 't'))\n")
    (msg,) = _messages(tmp_path)
    assert NEEDLE not in msg and "SyntaxError at line 1" in msg


# --- the Lander's send-back of PR 2370 (01:19Z): each path that still leaked or lost a name ---------

#: Assembled at run time, and an identifier, so it can sit in ``.name`` and in source.
IDENT = "_".join(["mefor", "planted", "ident", "3249"])


def _runtime_spelling(ident: str) -> str:
    """A Python expression that builds ``ident`` at run time, spelling it in no single token."""
    head, tail = ident[:6], ident[6:]
    return f"{head!r} + {tail!r}"


def test_a_stale_cached_source_line_does_not_vouch_for_a_run_time_name(tmp_path: Path) -> None:
    # The first load spells the identifier on line 3, so it is named, and its line is cached. After
    # an edit the same line computes it; a stale line must not vouch for the run-time value.
    _write(tmp_path, "feed.py", f"import os\nv = 1\nos.{IDENT}\n")
    (first,) = _messages(tmp_path)
    assert f"naming {IDENT!r}" in first
    _write(tmp_path, "feed.py", f"import os\nv = {_runtime_spelling(IDENT)}\ngetattr(os, v)\n")
    (second,) = _messages(tmp_path)
    assert "AttributeError at line 3" in second
    assert IDENT not in second


def test_the_textless_cause_carries_no_name_either(tmp_path: Path) -> None:
    # import_module puts a RUN-TIME value in .name; the message withholds it, so must the cause.
    _write(
        tmp_path,
        "feed.py",
        f"import importlib\nimportlib.import_module({_runtime_spelling(IDENT)})\n",
    )
    with pytest.raises(WiringError) as ei:
        load_config(tmp_path)
    assert IDENT not in str(ei.value)
    cause = ei.value.__cause__
    assert isinstance(cause, ModuleNotFoundError)
    assert cause.name is None and IDENT not in repr(cause) and not cause.args


@pytest.mark.parametrize(
    "line",
    [
        f"{IDENT}x = getattr(os, v)",  # inside a longer identifier
        f"x = getattr(os, v) if {IDENT!r} else 0",  # inside a string literal
        f"x = getattr(os, v)  # {IDENT}",  # inside a comment
    ],
    ids=["identifier", "string", "comment"],
)
def test_a_run_time_name_inside_another_token_is_withheld(tmp_path: Path, line: str) -> None:
    _write(tmp_path, "feed.py", f"import os\nv = {_runtime_spelling(IDENT)}\n{line}\n")
    (msg,) = _messages(tmp_path)
    assert "AttributeError at line 3" in msg
    assert "naming" not in msg


def test_a_dotted_attribute_spelled_on_the_line_is_still_named(tmp_path: Path) -> None:
    _write(tmp_path, "feed.py", f"import os\nx = os.{IDENT}\n")
    (msg,) = _messages(tmp_path)
    assert f"naming {IDENT!r}" in msg


def test_a_helper_preload_reraise_names_the_helper_and_its_missing_module(tmp_path: Path) -> None:
    # feed_a guards the optional helper, so its failure is recorded; feed_b imports it unguarded,
    # and the preload re-raises the recorded failure. Main named the missing module here.
    _write(tmp_path, "_opt.py", f"import {IDENT}\n")
    _write(
        tmp_path,
        "feed_a.py",
        """
        def f():
            try:
                import _opt
            except ImportError:
                return None
        """,
    )
    _write(tmp_path, "feed_b.py", "def g():\n    import _opt\n")
    msgs = _messages(tmp_path)
    (msg,) = [m for m in msgs if "feed_b" in m or "_opt" in m]
    assert "_opt.py" in msg and "feed_b.py" in msg
    assert f"naming {IDENT!r}" in msg and "line 1" in msg
    with pytest.raises(WiringError) as ei:
        load_config(tmp_path)
    # The engine-shard preflight reads the cause's type for its helper advice.
    assert isinstance(ei.value.__cause__, ImportError)
    assert ei.value.__cause__.name is None


@pytest.mark.parametrize("pseudo", ["<string>", "<frozen mefor_3249>"])
def test_a_pseudo_filename_frame_is_never_resolved_against_the_cwd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, pseudo: str
) -> None:
    # Run from the config dir, `<string>` resolved to a file in it and was named as the failing file.
    _write(
        tmp_path,
        "feed.py",
        f"x = 1\nexec(compile('raise RuntimeError(1)', {pseudo!r}, 'exec'))\n",
    )
    monkeypatch.chdir(tmp_path)
    (msg,) = _messages(Path("."))
    assert pseudo not in msg
    assert "RuntimeError at line 2" in msg


def test_a_name_on_a_later_line_of_a_parenthesized_import_is_named(tmp_path: Path) -> None:
    # ruff format wraps a long import, and the traceback reports the statement's first line.
    _write(tmp_path, "feed.py", f"from json import (\n    dumps,\n    {IDENT},\n)\n")
    (msg,) = _messages(tmp_path)
    assert f"naming 'json', {IDENT!r}" in msg


def _honour_the_source_escape(monkeypatch: pytest.MonkeyPatch) -> None:
    """These tests are about the diagnostic, not the trust check. A linked module has every folder
    above its target vetted (vault BACKLOG #2596 step 4), and a POSIX ``tmp_path`` sits under
    ``/tmp``, which others can write, so the check would refuse before any module ran."""
    monkeypatch.setenv(INSECURE_CONFIG_SOURCE_ESCAPE_ENV, "1")
    monkeypatch.setenv(SECURITY_ENFORCEMENT_ENV, "warn")


def test_a_symlinked_helper_keeps_its_line_and_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The Kubernetes ConfigMap layout: every config file is a symlink into a dated folder.
    _honour_the_source_escape(monkeypatch)
    real = tmp_path / "data"
    real.mkdir()
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    _write(real, "_opt.py", f"import {IDENT}\n")
    _write(
        real,
        "feed_a.py",
        "def f():\n    try:\n        import _opt\n    except ImportError:\n        pass\n",
    )
    _write(real, "feed_b.py", "def g():\n    import _opt\n")
    try:
        for name in ("_opt.py", "feed_a.py", "feed_b.py"):
            (cfg / name).symlink_to(real / name)
    except OSError:
        pytest.skip("this account cannot create symlinks")
    msgs = _messages(cfg)
    assert any(f"at line 1 naming {IDENT!r}" in m and "_opt.py" in m for m in msgs), msgs


def test_a_helper_symlinked_from_another_folder_is_named(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A real config module beside one shared helper linked in from elsewhere.
    _honour_the_source_escape(monkeypatch)
    shared = tmp_path / "shared"
    shared.mkdir()
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    _write(shared, "_common.py", "x = 1\nraise RuntimeError(1)\n")
    _write(cfg, "feed.py", "import _common\n")
    try:
        (cfg / "_common.py").symlink_to(shared / "_common.py")
    except OSError:
        pytest.skip("this account cannot create symlinks")
    (msg,) = _messages(cfg)
    assert "RuntimeError in _common.py at line 2" in msg


# --- what is left of the withholding (vault BACKLOG #3765) ------------------------------------------


def _load_error(d: Path) -> WiringError:
    with pytest.raises(WiringError) as ei:
        load_config(d)
    return ei.value


# Item 2: a factory typo names the bad keyword, and only a keyword the source spells.


@pytest.mark.parametrize(
    ("call", "line"),
    [
        ("MLLP(prot=2575)", 3),
        ("MLLP(\n    host='h',\n    prot=2575,\n)", 3),
    ],
    ids=["one-line", "wrapped"],
)
def test_a_factory_keyword_typo_names_the_keyword(tmp_path: Path, call: str, line: int) -> None:
    _write(tmp_path, "feed.py", f"from messagefoundry import MLLP\n\n{call}\n")
    (msg,) = _messages(tmp_path)
    assert f"TypeError at line {line} naming 'prot'" in msg


def test_a_keyword_given_twice_is_named(tmp_path: Path) -> None:
    _write(tmp_path, "feed.py", "def f(a):\n    pass\n\nf(1, a=2)\n")
    (msg,) = _messages(tmp_path)
    assert "TypeError at line 4 naming 'a'" in msg


def test_a_run_time_keyword_is_withheld(tmp_path: Path) -> None:
    # The call's text is the real one, and its keyword is a value the source never spells.
    _write(
        tmp_path,
        "feed.py",
        f"from messagefoundry import MLLP\n\nk = {_runtime_spelling(IDENT)}\nMLLP(**{{k: 1}})\n",
    )
    (msg,) = _messages(tmp_path)
    assert "TypeError at line 4" in msg
    assert IDENT not in msg and "naming" not in msg


@pytest.mark.parametrize(
    "line",
    [
        f"raise TypeError(\"f() got an unexpected keyword argument '{IDENT}'\")",
        f"class T(TypeError):\n    pass\n\n{IDENT} = 1\nraise T(\"argument '{IDENT}'\", {IDENT})",
    ],
    ids=["in-a-string", "subclass"],
)
def test_a_type_error_the_module_words_itself_names_nothing(tmp_path: Path, line: str) -> None:
    _write(tmp_path, "feed.py", f"{line}\n")
    (msg,) = _messages(tmp_path)
    assert IDENT not in msg and "naming" not in msg


# Item 1: a refusal keeps only what a `raise` in the engine wrote.

_ENGINE_SOURCE = """
from messagefoundry.config.wiring import WiringError

def wraps_a_builtin(value):
    try:
        int(value)
    except ValueError as exc:
        raise WiringError(f"inbound 'IB_3765': {exc}") from exc

def wraps_its_repr(value):
    try:
        int(value)
    except ValueError as exc:
        raise ValueError(f"knob: {exc!r}") from exc

def calls_a_builtin(value):
    return int(value)

def hides_a_builtin(value):
    try:
        int(value)
    except ValueError:
        raise WiringError("knob is not a number (value withheld)") from None

def wraps_author_code(fn):
    try:
        fn()
    except Exception as exc:
        raise WiringError(f"callback failed: {exc}") from exc

def wraps_a_failed_import():
    raise WiringError("an extra is missing") from ModuleNotFoundError("planted")

def wraps_a_held_error(value):
    try:
        int(value)
    except ValueError as exc:
        held = exc
    carrier = RuntimeError("dial failed")
    carrier.reason = held
    raise WiringError(f"wrapped: {held}") from carrier

def words_its_own():
    raise ValueError("engine wording 3765")

def wraps_its_own():
    try:
        words_its_own()
    except ValueError as exc:
        raise WiringError(f"wrapped: {exc}") from exc

def refuses():
    raise WiringError("engine refusal 3765")

def wraps_a_group_member(value):
    try:
        int(value)
    except ValueError as exc:
        member = exc
    raise WiringError(f"wrapped: {member}") from ExceptionGroup("several", [member])

def wraps_a_noted_one(note):
    try:
        try:
            refuses()
        except WiringError as inner:
            inner.add_note(note)
            raise
    except WiringError as exc:
        raise WiringError(f"wrapped: {exc}") from exc

def raises_this_type(kind):
    raise kind()
"""

#: Where the frame rule looks. The probe has no file on disk: only its code's file name is read.
_ENGINE_DIR = Path(messagefoundry.__file__).parent


def _exec_as(source: str, file: Path, namespace: dict[str, object]) -> None:
    """Run ``source`` compiled under ``file``, which may name no file, in ``namespace``.

    ``__file__`` is free to set: :func:`messagefoundry.exception_origin._in_the_engine` does not
    read it. Coverage prefers ``__file__`` to the compiled name when the two share a base name, and
    never records a ``<...>`` name, so a ``<...>`` ``__file__`` keeps a name with no file out of its
    data. Recorded, such a name stopped ``coverage xml`` with "No source for code", and the
    diff-coverage job wrote no report. A real file is its own ``__file__``, as on an import.

    The fix stays in this test. A file written into the package would be gone before the report,
    ``purge_files`` keeps the file's entry, and an omit rule would change the coverage config."""
    namespace["__file__"] = str(file) if file.exists() else f"<not on disk>/{file.name}"
    exec(compile(source, str(file), "exec"), namespace)


@pytest.fixture
def engine_probe(monkeypatch: pytest.MonkeyPatch) -> str:
    """A module whose frames count as the engine's, to call with a planted value. The rule reads
    its compiled file name and its module name, so it needs no file under ``messagefoundry``."""
    name = "messagefoundry._probe_3765"
    file = _ENGINE_DIR / "_probe_3765.py"
    module = ModuleType(name)
    _exec_as(_ENGINE_SOURCE, file, module.__dict__)
    monkeypatch.setitem(sys.modules, name, module)
    return name


#: How a refusal the loader rebuilds opens: it has no frame of the module on its traceback.
_NAMED = "error loading config module feed.py: "


def _calling(name: str, call: str) -> str:
    return f"import {name} as probe\n\nprobe.{call}\n"


@pytest.mark.parametrize(
    ("call", "kept"),
    [
        (f"wraps_a_builtin({NEEDLE!r})", f"{_NAMED}inbound 'IB_3765': [ValueError text withheld]"),
        (
            f"wraps_its_repr({NEEDLE!r})",
            f"{_NAMED}knob: [ValueError text withheld]",
        ),
    ],
    ids=["wiring-error", "plain-error"],
)
def test_a_refusal_wrapping_a_builtin_loses_the_builtins_text(
    tmp_path: Path, engine_probe: str, call: str, kept: str
) -> None:
    _write(tmp_path, "feed.py", _calling(engine_probe, call))
    err = _load_error(tmp_path)
    assert str(err) == kept
    assert err.__cause__ is None and err.__context__ is None


def test_a_builtin_failing_in_engine_code_is_withheld(tmp_path: Path, engine_probe: str) -> None:
    # int() ends in the engine's frame, and its text is the runtime's, quoting the value.
    _write(tmp_path, "feed.py", _calling(engine_probe, f"calls_a_builtin({NEEDLE!r})"))
    err = _load_error(tmp_path)
    assert NEEDLE not in str(err)
    assert "ValueError at line 3" in str(err) and "withheld" in str(err)
    assert err.__cause__ is None and err.__context__ is None


def test_a_refusal_hiding_a_builtin_with_from_none_drops_it_from_the_chain(
    tmp_path: Path, engine_probe: str
) -> None:
    # `from None` hides the context from the printer. A reader of __context__ still gets the value.
    _write(tmp_path, "feed.py", _calling(engine_probe, f"hides_a_builtin({NEEDLE!r})"))
    err = _load_error(tmp_path)
    assert str(err) == f"{_NAMED}knob is not a number (value withheld)"
    assert err.__cause__ is None and err.__context__ is None


def test_a_refusal_wrapping_author_code_loses_the_authors_text(
    tmp_path: Path, engine_probe: str
) -> None:
    body = f"def boom():\n    raise KeyError({NEEDLE!r})\n\nprobe.wraps_author_code(boom)\n"
    _write(tmp_path, "feed.py", f"import {engine_probe} as probe\n\n{body}")
    assert str(_load_error(tmp_path)) == f"{_NAMED}callback failed: [KeyError text withheld]"


def test_an_author_str_that_raises_withholds_the_whole_refusal(
    tmp_path: Path, engine_probe: str
) -> None:
    # The wrap itself runs __str__, so the failing str is what the loader finds, with a value on it.
    body = (
        "class Bad(Exception):\n"
        "    def __str__(self):\n"
        f"        raise RuntimeError({NEEDLE!r})\n\n"
        "def boom():\n"
        "    raise Bad()\n\n"
        "probe.wraps_author_code(boom)\n"
    )
    _write(tmp_path, "feed.py", f"import {engine_probe} as probe\n\n{body}")
    assert NEEDLE not in str(_load_error(tmp_path))


@pytest.mark.parametrize(
    "member",
    [
        f"def __str__(self):\n        raise BaseException({NEEDLE!r})",
        f"@property\n    def reason(self):\n        raise RuntimeError({NEEDLE!r})",
        f"def __getattr__(self, name):\n        raise LookupError({NEEDLE!r})",
    ],
    ids=["str-base-exception", "reason-property", "getattr"],
)
def test_a_foreign_context_that_faults_when_read_withholds_the_refusal(
    tmp_path: Path, engine_probe: str, member: str
) -> None:
    # Reading the chain runs the author's code, on an exception the module was merely handling.
    body = (
        f"class Bad(Exception):\n    {member}\n\n"
        "try:\n    raise Bad()\nexcept Bad:\n    probe.words_its_own()\n"
    )
    _write(tmp_path, "feed.py", f"import {engine_probe} as probe\n\n{body}")
    err = _load_error(tmp_path)
    assert NEEDLE not in str(err)
    assert err.__cause__ is None and err.__context__ is None


def test_a_rebuilt_refusal_keeps_a_textless_import_cause(tmp_path: Path, engine_probe: str) -> None:
    # The engine-shard preflight reads the cause's type for its helper advice.
    _write(tmp_path, "feed.py", _calling(engine_probe, "wraps_a_failed_import()"))
    err = _load_error(tmp_path)
    assert str(err) == f"{_NAMED}an extra is missing"
    assert isinstance(err.__cause__, ModuleNotFoundError)
    assert not err.__cause__.args


@pytest.mark.parametrize(
    ("call", "text"),
    [
        ("words_its_own()", "error loading config module feed.py: engine wording 3765"),
        ("wraps_its_own()", "wrapped: engine wording 3765"),
    ],
    ids=["own-text", "own-wrap"],
)
def test_engine_wording_is_kept_with_its_chain(
    tmp_path: Path, engine_probe: str, call: str, text: str
) -> None:
    _write(tmp_path, "feed.py", _calling(engine_probe, call))
    err = _load_error(tmp_path)
    assert str(err) == text
    assert isinstance(err.__cause__, ValueError)


#: Connection factories, read whole below: a parameter added later is read too.
_FACTORIES = [
    "DatabasePoll",
    "MLLP",
    "Tcp",
    "X12",
    "Http",
    "File",
    "Timer",
    "Loopback",
    "PassThrough",
    "Rest",
    "Direct",
    "Email",
    "SMTP",
    "FHIR",
    "DICOM",
    "DICOMweb",
    "Database",
    "Soap",
    "Sftp",
    "Ftp",
    "FileRef",
    "DatabaseRef",
    "FhirToken",
]

#: A dict KEY the refusal names. ``body_secrets`` keys are template tokens, and the refusal is about
#: the value under one, which it does not quote.
_QUOTES_A_NAME: frozenset[tuple[str, str, type]] = frozenset({("Soap", "body_secrets", dict)})


def _required_arguments(factory: Callable[..., object]) -> dict[str, object]:
    samples: dict[str, object] = {
        "port": 2575,
        "host": "127.0.0.1",
        "statement": "select 1",
        "poll_statement": "select a from t",
    }
    return {
        p.name: samples.get(p.name, "x")
        for p in inspect.signature(factory).parameters.values()
        if p.default is inspect.Parameter.empty and p.kind not in (p.VAR_KEYWORD, p.VAR_POSITIONAL)
    }


@pytest.mark.parametrize("factory_name", _FACTORIES)
def test_no_factory_refusal_quotes_a_planted_value(factory_name: str) -> None:
    # A refusal that sits behind another one is not reached here, so the first refusal is the floor
    # of what this reads, and the control call shows the required arguments raise no refusal of it.
    factory = getattr(messagefoundry, factory_name)
    required = _required_arguments(factory)
    factory(**required)
    for parameter in inspect.signature(factory).parameters.values():
        if parameter.kind in (parameter.VAR_KEYWORD, parameter.VAR_POSITIONAL):
            continue
        for value in (NEEDLE, NEEDLE.encode(), [NEEDLE], {NEEDLE: [NEEDLE]}):
            if (factory_name, parameter.name, type(value)) in _QUOTES_A_NAME:
                continue
            try:
                factory(**{**required, parameter.name: value})
            except (ValueError, TypeError) as exc:
                assert NEEDLE not in str(exc), (parameter.name, type(value))


@pytest.mark.parametrize(
    ("call", "wording"),
    [
        (f"Http(port=1, intake_auth={NEEDLE!r})", "Http intake_auth must be one of"),
        (f"Http(port=1, intake_auth_health={NEEDLE!r})", "must be 'require' or 'allow'"),
        (f"Rest(url='https://x.example/', tls_ca_pin={NEEDLE!r})", "must be a SHA-256 hex digest"),
        (
            f"Rest(url='https://x.example/', tls_ca_pin='md5{NEEDLE}:ab')",
            "names a digest this release does not support",
        ),
        (
            f"Http(port=1, intake_client_subjects={{{NEEDLE!r}: ['x']}})",
            "is not an RFC 4514 distinguished name",
        ),
        (
            f"inbound('IB', MLLP(port=1), router='r', source_ip_allowlist=[{NEEDLE!r}])",
            "source_ip_allowlist entry 0 is not a valid",
        ),
        (
            f"inbound('IB', MLLP(port=1), router='r', content_type={NEEDLE!r})",
            "invalid content_type, value withheld",
        ),
        (
            f"outbound('OB', Soap(url='https://x.example/', ws_password_type={NEEDLE!r}))",
            "ws_password_type must be 'text'",
        ),
        (
            f"Http(port=1, reply_from='OB', reply_on_timeout={NEEDLE!r})",
            "reply_on_timeout must be '504' or '202'",
        ),
        (
            f"Http(port=1, reply_from='OB', reply_on_empty={NEEDLE!r})",
            "reply_on_empty must be '204' or '200'",
        ),
        (
            f"Http(port=1, reply_from='OB', reply_content_type={NEEDLE!r})",
            "reply_content_type must be 'passthrough' or a MIME type",
        ),
        (
            "Http(port=1, tls=True, tls_ca_file='ca', intake_auth='mtls_subject', "
            f"intake_client_subjects={{'CN=Acme CA': [{NEEDLE!r}]}})",
            "entries must be qualified",
        ),
    ],
    ids=[
        "intake-auth",
        "intake-auth-health",
        "pin-shape",
        "pin-digest",
        "issuer",
        "allowlist",
        "content-type",
        "ws-password-type",
        "reply-on-timeout",
        "reply-on-empty",
        "reply-content-type",
        "unqualified-subject",
    ],
)
def test_a_measured_refusal_fires_without_its_value(
    tmp_path: Path, call: str, wording: str
) -> None:
    _write(
        tmp_path,
        "feed.py",
        f"from messagefoundry import Http, MLLP, Rest, Soap, inbound, outbound\n\n{call}\n",
    )
    (msg,) = _messages(tmp_path)
    assert wording in msg and NEEDLE not in msg


@pytest.mark.parametrize(
    ("call", "wording"),
    [
        (f"_check_source_ip_allowlist('IB', True, [{NEEDLE!r}])", "entry 0 is not a valid"),
        (f"_coerce_content_type('IB', {NEEDLE!r})", "invalid content_type"),
    ],
    ids=["allowlist", "content-type"],
)
def test_a_refusal_shared_with_toml_keeps_the_value_off_its_chain(call: str, wording: str) -> None:
    # connections.toml reaches these without `_exec_module`, so nothing strips the chain for it.
    with pytest.raises(WiringError, match=wording) as ei:
        eval(call, vars(wiring))
    assert ei.value.__cause__ is None and ei.value.__context__ is None


def test_a_missing_code_set_is_named_and_nothing_is_on_the_chain(tmp_path: Path) -> None:
    # The refusal names the set on purpose, so no lookup's KeyError may sit under it to be replaced.
    _write(tmp_path, "feed.py", "from messagefoundry import code_set\n\ncode_set('nope')\n")
    err = _load_error(tmp_path)
    assert "no such code set 'nope'" in str(err) and "withheld" not in str(err)


def test_an_inner_error_a_library_holds_as_an_attribute_is_foreign_too(
    tmp_path: Path, engine_probe: str
) -> None:
    # urllib3 keeps one in `reason`, where neither __cause__ nor __context__ points at it.
    _write(tmp_path, "feed.py", _calling(engine_probe, f"wraps_a_held_error({NEEDLE!r})"))
    assert str(_load_error(tmp_path)) == f"{_NAMED}wrapped: [ValueError text withheld]"


def test_a_refusal_quoting_an_exception_group_member_loses_its_text(
    tmp_path: Path, engine_probe: str
) -> None:
    _write(tmp_path, "feed.py", _calling(engine_probe, f"wraps_a_group_member({NEEDLE!r})"))
    err = _load_error(tmp_path)
    assert str(err) == f"{_NAMED}wrapped: [ValueError text withheld]"
    assert err.__cause__ is None and err.__context__ is None


def test_a_note_a_module_adds_to_a_refusal_does_not_ride_out(
    tmp_path: Path, engine_probe: str
) -> None:
    # A printed traceback shows a note and str() does not, so a check of the text alone would pass.
    body = (
        "try:\n    probe.refuses()\n"
        f"except Exception as e:\n    e.add_note({NEEDLE!r})\n    raise\n"
    )
    _write(tmp_path, "feed.py", f"import {engine_probe} as probe\n\n{body}")
    err = _load_error(tmp_path)
    assert str(err) == f"{_NAMED}engine refusal 3765"
    assert not hasattr(err, "__notes__")
    assert err.__cause__ is None and err.__context__ is None


def test_a_note_on_a_link_of_a_kept_chain_does_not_ride_out(
    tmp_path: Path, engine_probe: str
) -> None:
    _write(tmp_path, "feed.py", _calling(engine_probe, f"wraps_a_noted_one({NEEDLE!r})"))
    err = _load_error(tmp_path)
    assert str(err) == f"{_NAMED}wrapped: engine refusal 3765"
    assert err.__cause__ is None and err.__context__ is None


#: Classes whose instance faults when the loader reads it. isinstance() falls back to ``__class__``.
_FAULTS_WHEN_READ = {
    "getattribute": "class Bad(Exception):\n    def __getattribute__(self, name):\n"
    f"        raise RuntimeError({NEEDLE!r})\n",
    "class-property": "class Bad(Exception):\n    @property\n    def __class__(self):\n"
    f"        raise RuntimeError({NEEDLE!r})\n",
    "import-error": "class Bad(ImportError):\n    def __getattribute__(self, name):\n"
    f"        raise RuntimeError({NEEDLE!r})\n",
}

#: Classes that fault, or hold text, only where ``type(exc).__name__`` or its result is used.
_FAULTS_IN_THE_NAME = {
    "metaclass": "class Meta(type):\n    def __getattribute__(cls, name):\n"
    f"        raise RuntimeError({NEEDLE!r})\n\n"
    "class Bad(Exception, metaclass=Meta):\n    pass\n",
    "metaclass-name": "class Meta(type):\n    @property\n    def __name__(cls):\n"
    f"        return {NEEDLE!r}\n\n"
    "class Bad(Exception, metaclass=Meta):\n    pass\n",
    "str-subclass-name": "class Name(str):\n"
    f"    def __format__(self, spec):\n        raise RuntimeError({NEEDLE!r})\n"
    f"    def __add__(self, other):\n        raise RuntimeError({NEEDLE!r})\n\n"
    "Bad = type(Name('Bad'), (Exception,), {})\n",
}


def _assert_no_needle_on(err: WiringError) -> None:
    assert NEEDLE not in str(err)
    assert err.__context__ is None
    assert err.__cause__ is None or not err.__cause__.args


@pytest.mark.parametrize(
    "bad_class",
    [*_FAULTS_WHEN_READ.values(), *_FAULTS_IN_THE_NAME.values()],
    ids=[*_FAULTS_WHEN_READ, *_FAULTS_IN_THE_NAME],
)
def test_a_module_class_that_faults_when_read_cannot_escape_the_loader(
    tmp_path: Path, bad_class: str
) -> None:
    _write(tmp_path, "feed.py", f"{bad_class}\nraise Bad()\n")
    err = _load_error(tmp_path)
    _assert_no_needle_on(err)
    assert "feed.py: Bad" in str(err) and "withheld" in str(err)


@pytest.mark.parametrize("bad_class", _FAULTS_WHEN_READ.values(), ids=_FAULTS_WHEN_READ.keys())
def test_an_engine_raised_class_that_faults_when_read_cannot_escape_the_loader(
    tmp_path: Path, engine_probe: str, bad_class: str
) -> None:
    body = f"import {engine_probe} as probe\n\n{bad_class}\nprobe.raises_this_type(Bad)\n"
    _write(tmp_path, "feed.py", body)
    err = _load_error(tmp_path)
    _assert_no_needle_on(err)
    assert "feed.py: Bad" in str(err) and "withheld" in str(err)


@pytest.mark.parametrize("bad_class", _FAULTS_IN_THE_NAME.values(), ids=_FAULTS_IN_THE_NAME.keys())
def test_an_engine_raised_class_keeps_its_wording_when_only_its_name_faults(
    tmp_path: Path, engine_probe: str, bad_class: str
) -> None:
    # An engine `raise` of a class with no text: the loader keeps that, and never reads the name.
    body = f"import {engine_probe} as probe\n\n{bad_class}\nprobe.raises_this_type(Bad)\n"
    _write(tmp_path, "feed.py", body)
    assert str(_load_error(tmp_path)) == "error loading config module feed.py: "


def test_a_class_answering_as_a_wiring_error_is_not_one(tmp_path: Path, engine_probe: str) -> None:
    bad_class = (
        "from messagefoundry.config.wiring import WiringError\n\n"
        "class Bad(Exception):\n    __class__ = WiringError\n"
    )
    body = f"import {engine_probe} as probe\n\n{bad_class}\nprobe.raises_this_type(Bad)\n"
    _write(tmp_path, "feed.py", body)
    assert type(_load_error(tmp_path)) is WiringError


#: A refusal a module caught, given the module's class. The frame stays the engine's raise, so this
#: needs no probe, and what prints is that class's text.
_RECLASSED = (
    "from messagefoundry import Http\n"
    "from messagefoundry.config.wiring import WiringError\n\n"
    "class Bad(WiringError):\n    def __str__(self):\n        {str_body}\n\n"
    "try:\n"
    "    Http(port=8080, reply_from='OB_X', reply_on_timeout='500')\n"
    "except WiringError as exc:\n"
    "    exc.__class__ = Bad\n"
    "    raise\n"
)


@pytest.mark.parametrize(
    "str_body",
    [f"return {NEEDLE!r}", f"raise OSError({NEEDLE!r})", f"raise BaseException({NEEDLE!r})"],
    ids=["returns-the-value", "faults", "faults-as-base-exception"],
)
def test_a_caught_refusal_given_a_class_with_its_own_str_is_withheld(
    tmp_path: Path, str_body: str
) -> None:
    # The class's __str__ writes what prints, whoever raised the instance, so it cannot stand.
    _write(tmp_path, "feed.py", _RECLASSED.format(str_body=str_body))
    (msg,) = _messages(tmp_path)
    assert NEEDLE not in msg
    assert "feed.py: Bad at line" in msg and "withheld" in msg
    err = _load_error(tmp_path)
    assert type(err) is WiringError
    assert err.__cause__ is None and err.__context__ is None


@pytest.mark.parametrize("base", ["WiringError", "ValueError", "MemoryError"], ids=str.lower)
def test_an_engine_raised_class_with_its_own_str_is_withheld(
    tmp_path: Path, engine_probe: str, base: str
) -> None:
    # MemoryError because a runtime limit is kept by its frame, no reason to read a class's text.
    bad_class = (
        "from messagefoundry.config.wiring import WiringError\n\n"
        f"class Bad({base}):\n    def __str__(self):\n        return {NEEDLE!r}\n"
    )
    body = f"import {engine_probe} as probe\n\n{bad_class}\nprobe.raises_this_type(Bad)\n"
    _write(tmp_path, "feed.py", body)
    err = _load_error(tmp_path)
    _assert_no_needle_on(err)
    assert "feed.py: Bad" in str(err) and "withheld" in str(err)


def test_a_str_descriptor_cannot_answer_as_the_builtin(tmp_path: Path, engine_probe: str) -> None:
    # Read through the class, this answers BaseException's method. An instance prints the value.
    bad_class = (
        "class Str:\n    def __get__(self, obj, kind=None):\n"
        "        if obj is None:\n            return BaseException.__str__\n"
        f"        return lambda: {NEEDLE!r}\n\n"
        "class Bad(Exception):\n    __str__ = Str()\n"
    )
    body = f"import {engine_probe} as probe\n\n{bad_class}\nprobe.raises_this_type(Bad)\n"
    _write(tmp_path, "feed.py", body)
    assert NEEDLE not in str(_load_error(tmp_path))


def test_a_context_with_its_own_str_is_foreign_even_from_an_engine_frame(
    tmp_path: Path, engine_probe: str
) -> None:
    # Left on the chain, a printed traceback would run that __str__.
    bad_class = f"class Bad(Exception):\n    def __str__(self):\n        return {NEEDLE!r}\n"
    body = (
        f"import {engine_probe} as probe\n\n{bad_class}\n"
        "try:\n    probe.raises_this_type(Bad)\nexcept Bad:\n    probe.words_its_own()\n"
    )
    _write(tmp_path, "feed.py", body)
    err = _load_error(tmp_path)
    assert str(err) == "error loading config module feed.py: engine wording 3765"
    assert err.__cause__ is None and err.__context__ is None


def test_a_class_with_its_own_format_cannot_write_the_diagnostic(
    tmp_path: Path, engine_probe: str
) -> None:
    bad_class = (
        f"class Bad(Exception):\n    def __format__(self, spec):\n        return {NEEDLE!r}\n"
    )
    body = f"import {engine_probe} as probe\n\n{bad_class}\nprobe.raises_this_type(Bad)\n"
    _write(tmp_path, "feed.py", body)
    assert NEEDLE not in str(_load_error(tmp_path))


@pytest.mark.parametrize(
    ("member", "kept"), [("__format__", "reply_on_timeout"), ("__repr__", "Bad at line")]
)
def test_a_caught_refusal_given_a_subclass_comes_back_plain(
    tmp_path: Path, member: str, kept: str
) -> None:
    # Only the exact class stands. What prints a subclass is more than __str__, and `check` formats
    # a refusal with an f-string, so judging method by method would leave one out.
    args = "self, spec" if member == "__format__" else "self"
    body = (
        "from messagefoundry import Http\n"
        "from messagefoundry.config.wiring import WiringError\n\n"
        f"class Bad(WiringError):\n    def {member}({args}):\n        return {NEEDLE!r}\n\n"
        "try:\n"
        "    Http(port=8080, reply_from='OB_X', reply_on_timeout='500')\n"
        "except WiringError as exc:\n"
        "    exc.__class__ = Bad\n"
        "    raise\n"
    )
    _write(tmp_path, "feed.py", body)
    err = _load_error(tmp_path)
    assert type(err) is WiringError
    assert kept in str(err) and NEEDLE not in f"{err} {err!r}"
    assert err.__cause__ is None and err.__context__ is None


def test_an_engine_subclass_of_wiring_error_keeps_its_text_as_a_plain_one(tmp_path: Path) -> None:
    body = (
        "from messagefoundry import Http\n"
        "from messagefoundry.config.wiring import PortConflictError, WiringError\n\n"
        "try:\n"
        "    Http(port=8080, reply_from='OB_X', reply_on_timeout='500')\n"
        "except WiringError as exc:\n"
        "    exc.__class__ = PortConflictError\n"
        "    raise\n"
    )
    _write(tmp_path, "feed.py", body)
    err = _load_error(tmp_path)
    assert type(err) is WiringError
    assert "reply_on_timeout must be" in str(err)


def test_a_context_with_its_own_repr_is_foreign(tmp_path: Path, engine_probe: str) -> None:
    bad_class = f"class Bad(Exception):\n    def __repr__(self):\n        return {NEEDLE!r}\n"
    body = (
        f"import {engine_probe} as probe\n\n{bad_class}\n"
        "try:\n    probe.raises_this_type(Bad)\nexcept Bad:\n    probe.words_its_own()\n"
    )
    _write(tmp_path, "feed.py", body)
    err = _load_error(tmp_path)
    assert err.__cause__ is None and err.__context__ is None


def _frames_holding(left: BaseException, held: type[BaseException]) -> list[str]:
    """The frames on ``left``'s traceback with a local of type ``held`` other than ``left``."""
    frames = [frame for frame, _line in traceback.walk_tb(left.__traceback__)]
    # A floor: an empty walk would read as a clean one.
    assert "_exec_module" in [frame.f_code.co_name for frame in frames]
    return [
        frame.f_code.co_name
        for frame in frames
        if any(type(v) is held and v is not left for v in frame.f_locals.values())
    ]


def test_no_loader_frame_on_a_refusal_holds_the_withheld_original(tmp_path: Path) -> None:
    # What a locals-capturing crash reporter reads. The module's own frames are gone by then only
    # because the original is, so nothing here may keep it.
    _write(tmp_path, "feed.py", f"raise ValueError({NEEDLE!r})\n")
    assert _frames_holding(_load_error(tmp_path), ValueError) == []


@pytest.mark.usefixtures("sigint_raises")
def test_no_loader_frame_on_an_interrupt_holds_the_original(tmp_path: Path) -> None:
    _write(tmp_path, "feed.py", _thrown(f"KeyboardInterrupt({NEEDLE!r})"))
    with pytest.raises(KeyboardInterrupt) as ei:
        load_config(tmp_path)
    assert _frames_holding(ei.value, KeyboardInterrupt) == []


_REFUSED_FACTORY = "Http(port=8080, reply_from='OB_X', reply_on_timeout='500')"


def test_what_a_read_queues_is_not_drained_by_the_next_module(tmp_path: Path) -> None:
    # A read can import a helper, which queues its own body imports. The next module must not run
    # them, or a clean file is blamed for another's helper.
    _write(tmp_path, "_broken.py", "raise ValueError('helper')\n")
    _write(tmp_path, "_h.py", "def later():\n    import _broken\n")
    body = (
        "from messagefoundry.config.wiring import WiringError\n\n"
        "class Bad(Exception):\n    def __str__(self):\n        import _h\n        return 'x'\n\n"
        "try:\n"
        "    raise Bad()\n"
        "except Bad:\n"
        "    from messagefoundry import Http\n"
        "    Http(port=8080, reply_from='OB_X', reply_on_timeout='500')\n"
    )
    _write(tmp_path, "a_first.py", body)
    _write(tmp_path, "b_second.py", "x = 1\n")
    assert not any("b_second.py" in m for m in _messages(tmp_path))


def test_a_helper_left_to_its_guard_is_logged_by_its_real_type_name(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    _write(
        tmp_path,
        "_opt.py",
        "class Meta(type):\n    @property\n    def __name__(cls):\n"
        f"        return {NEEDLE!r}\n\n"
        "class Bad(ImportError, metaclass=Meta):\n    pass\n\nraise Bad()\n",
    )
    body = "def later():\n    try:\n        import _opt\n    except ImportError:\n        pass\n"
    _write(tmp_path, "feed.py", body)
    with caplog.at_level(logging.WARNING, logger="messagefoundry.config.wiring"):
        assert _messages(tmp_path) == []
    assert "failed to load (Bad)" in caplog.text
    assert NEEDLE not in caplog.text


def test_an_engine_raised_class_whose_str_faults_cannot_escape_the_loader(
    tmp_path: Path, engine_probe: str
) -> None:
    # Text the engine would keep, so it is read outside any chain walk.
    bad_class = (
        f"class Bad(Exception):\n    def __str__(self):\n        raise OSError({NEEDLE!r})\n"
    )
    body = f"import {engine_probe} as probe\n\n{bad_class}\nprobe.raises_this_type(Bad)\n"
    _write(tmp_path, "feed.py", body)
    err = _load_error(tmp_path)
    assert NEEDLE not in str(err) and "withheld" in str(err)
    assert err.__cause__ is None and err.__context__ is None


def test_a_fault_reading_a_failure_is_logged_with_no_text(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    body = (
        "class Bad(Exception):\n    def __getattr__(self, name):\n"
        f"        raise BaseException({NEEDLE!r})\n\nraise Bad()\n"
    )
    _write(tmp_path, "feed.py", body)
    with caplog.at_level(logging.WARNING, logger="messagefoundry.config.wiring"):
        (msg,) = _messages(tmp_path)
    assert NEEDLE not in msg
    records = [r for r in caplog.records if "reading its failure raised" in r.getMessage()]
    assert records and "BaseException" in records[0].getMessage()
    assert NEEDLE not in caplog.text
    assert all(r.exc_info is None for r in records)


_RAISED_ON = (
    "from messagefoundry import Http\n"
    "from messagefoundry.config.wiring import WiringError\n\n"
    "try:\n"
    f"    {_REFUSED_FACTORY}\n"
    "except WiringError as exc:\n"
    "    {raises}\n"
)


@pytest.mark.parametrize(
    "raises",
    [
        f"raise ValueError({NEEDLE!r}).with_traceback(exc.__traceback__)",
        f"raise WiringError({NEEDLE!r}).with_traceback(exc.__traceback__)",
        f"raise MemoryError({NEEDLE!r}).with_traceback(exc.__traceback__)",
        f"raise RecursionError({NEEDLE!r}).with_traceback(exc.__traceback__) from None",
    ],
    ids=["value-error", "wiring-error", "memory-error", "recursion-error"],
)
def test_a_module_raising_on_a_refusals_traceback_is_not_engine_wording(
    tmp_path: Path, raises: str
) -> None:
    _write(tmp_path, "feed.py", _RAISED_ON.format(raises=raises))
    (msg,) = _messages(tmp_path)
    assert NEEDLE not in msg and "withheld" in msg


def test_a_refusal_a_module_raises_by_name_is_withheld_too(tmp_path: Path) -> None:
    # The price of judging the raise: on a traceback, `raise exc` reads as the case above.
    _write(tmp_path, "feed.py", _RAISED_ON.format(raises="raise exc"))
    (msg,) = _messages(tmp_path)
    assert "WiringError at line 5" in msg and "withheld" in msg


def test_a_refusal_a_module_reraises_bare_keeps_its_text(tmp_path: Path) -> None:
    # A bare `raise` adds no traceback entry, so it is not the case above.
    _write(tmp_path, "feed.py", _RAISED_ON.format(raises="raise"))
    (msg,) = _messages(tmp_path)
    assert "reply_on_timeout must be" in msg


@pytest.mark.parametrize(
    "body",
    [
        f"__name__ = 'messagefoundry.x'\nraise ValueError({NEEDLE!r})\n",
        "from messagefoundry.config.wiring import WiringError\n"
        f"__name__ = 'messagefoundry.x'\nraise WiringError({NEEDLE!r})\n",
    ],
    ids=["value-error", "wiring-error"],
)
def test_a_module_that_renames_itself_is_not_engine_wording(tmp_path: Path, body: str) -> None:
    _write(tmp_path, "feed.py", body)
    (msg,) = _messages(tmp_path)
    assert NEEDLE not in msg and "withheld" in msg


# Item 4: whatever else a config module raises is a failed module, and carries no text.


@pytest.mark.parametrize(
    ("raised", "name"),
    [
        (f"BaseException({NEEDLE!r})", "BaseException"),
        (f"GeneratorExit({NEEDLE!r})", "GeneratorExit"),
        (f"asyncio.CancelledError({NEEDLE!r})", "CancelledError"),
        (f"Mine({NEEDLE!r})", "Mine"),
        (f"BaseExceptionGroup({NEEDLE!r}, [KeyboardInterrupt()])", "BaseExceptionGroup"),
        (f"Stop({NEEDLE!r})", "Stop"),
    ],
    ids=["plain", "generator-exit", "cancelled", "subclass", "group", "interrupt-subclass"],
)
def test_a_base_exception_is_a_refused_module_with_no_text(
    tmp_path: Path, raised: str, name: str
) -> None:
    _write(
        tmp_path,
        "feed.py",
        "import asyncio\n\nclass Mine(BaseException):\n    pass\n\n"
        f"class Stop(KeyboardInterrupt):\n    pass\n\nraise {raised}\n",
    )
    before = set(sys.modules)
    err = _load_error(tmp_path)
    assert NEEDLE not in str(err)
    assert f"feed.py: {name} at line 9" in str(err) and "withheld" in str(err)
    assert err.__cause__ is None and err.__context__ is None
    added = (sys.modules[m] for m in set(sys.modules) - before)
    assert not [m for m in added if getattr(m, "__file__", None) == str(tmp_path / "feed.py")]


def test_a_base_exception_from_a_helper_names_the_helper(tmp_path: Path) -> None:
    _write(tmp_path, "_helper.py", f"raise BaseException({NEEDLE!r})\n")
    _write(tmp_path, "feed.py", "import _helper\n")
    (msg,) = _messages(tmp_path)
    assert NEEDLE not in msg and "BaseException in _helper.py at line 1" in msg


def test_a_base_exception_does_not_stop_validate_reading_the_next_module(tmp_path: Path) -> None:
    _write(tmp_path, "a_feed.py", f"raise BaseException({NEEDLE!r})\n")
    _write(tmp_path, "b_feed.py", "raise RuntimeError('second')\n")
    assert [m.split(":")[0] for m in _messages(tmp_path)] == [
        "error loading config module a_feed.py",
        "error loading config module b_feed.py",
    ]


@pytest.mark.parametrize(
    "body",
    [
        "class Bad(Exception):\n"
        f"    def __getattr__(self, name):\n        raise BaseException({NEEDLE!r})\n\n"
        "raise Bad()\n",
        "class Bad(Exception):\n"
        f"    @property\n    def __traceback__(self):\n        raise RuntimeError({NEEDLE!r})\n\n"
        "raise Bad()\n",
    ],
    ids=["getattr-base-exception", "traceback-property"],
)
def test_a_module_cannot_carry_text_out_past_the_loaders_own_reads(
    tmp_path: Path, body: str
) -> None:
    _write(tmp_path, "feed.py", body)
    (msg,) = _messages(tmp_path)
    assert NEEDLE not in msg and "withheld" in msg


def _assert_bare(exc: BaseException) -> None:
    assert not exc.args and not hasattr(exc, "__notes__")
    assert exc.__cause__ is None and exc.__context__ is None


def _thrown(exc: str) -> str:
    """Module code that puts ``exc`` on the stack with no ``raise`` statement, as a signal does."""
    return f"g = (x for x in [0]); next(g); g.throw({exc})"


def _assert_the_load_stops(d: Path, caplog: pytest.LogCaptureFixture) -> None:
    """It stops as a bare interrupt, and one line says which module was loading, quoting nothing."""
    with caplog.at_level(logging.INFO), pytest.raises(KeyboardInterrupt) as ei:
        load_config(d)
    _assert_bare(ei.value)
    (line,) = [r.getMessage() for r in caplog.records if "stopped the load" in r.getMessage()]
    assert "feed.py" in line
    assert NEEDLE not in caplog.text


def _refusal_with_no_stop(d: Path, caplog: pytest.LogCaptureFixture) -> WiringError:
    with caplog.at_level(logging.INFO):
        try:
            err = _load_error(d)
        except KeyboardInterrupt:  # one left alone ends the whole run
            pytest.fail("the interrupt left the load as a Ctrl-C")
    assert NEEDLE not in str(err) and NEEDLE not in caplog.text
    assert "stopped the load" not in caplog.text
    return err


def _load_on_a_worker(d: Path) -> BaseException | None:
    def outcome() -> BaseException | None:
        try:
            load_config(d)
        except BaseException as exc:  # noqa: BLE001 - what crosses the thread is the assertion
            return exc
        return None

    with ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(outcome).result()


@pytest.fixture
def sigint_raises() -> Iterator[None]:
    """A pytest-xdist worker can run with SIGINT ignored."""
    previous = signal.signal(signal.SIGINT, signal.default_int_handler)
    yield
    signal.signal(signal.SIGINT, previous)


@pytest.mark.parametrize(
    "body",
    [
        "import signal\nsignal.default_int_handler(2, None)\n",
        _thrown(f"KeyboardInterrupt({NEEDLE!r})"),
        f"e = KeyboardInterrupt()\ne.__cause__ = ValueError({NEEDLE!r})\n{_thrown('e')}\n",
        f"try:\n    raise ValueError({NEEDLE!r})\n"
        f"except ValueError:\n    {_thrown('KeyboardInterrupt()')}\n",
        f"e = KeyboardInterrupt()\ne.add_note({NEEDLE!r})\n{_thrown('e')}\n",
        # A real signal: asyncio's handler cancels the task, and the runner raises one in its file.
        "import asyncio\nimport signal\n\n\nasync def main():\n"
        "    signal.raise_signal(signal.SIGINT)\n    await asyncio.sleep(30)\n\n\n"
        "asyncio.run(main())\n",
        # The second raises in asyncio's handler, and the run puts Python's back as it leaves. Sent
        # in a loop for the reason test_a_real_interrupt_inside_a_handler_stops_the_load gives.
        "import asyncio\nimport signal\n\n\nasync def main():\n"
        "    while True:\n        signal.raise_signal(signal.SIGINT)\n\n\n"
        "asyncio.run(main())\n",
    ],
    ids=[
        "handler-called",
        "with-text",
        "from",
        "in-handler",
        "with-note",
        "asyncio-run",
        "asyncio-run-second-ctrl-c",
    ],
)
@pytest.mark.usefixtures("sigint_raises")
def test_an_interrupt_no_frame_can_tell_from_a_signal_stops_the_load(
    tmp_path: Path, body: str, caplog: pytest.LogCaptureFixture
) -> None:
    # None of these stops on a `raise` statement in a config file, so each looks as a signal does.
    _write(tmp_path, "feed.py", body)
    _assert_the_load_stops(tmp_path, caplog)


@pytest.mark.parametrize(
    "body",
    [
        "raise KeyboardInterrupt\n",
        f"raise KeyboardInterrupt({NEEDLE!r})\n",
        f"raise KeyboardInterrupt from ValueError({NEEDLE!r})\n",
        f"try:\n    raise ValueError({NEEDLE!r})\nexcept ValueError:\n    raise KeyboardInterrupt\n",
        f"e = KeyboardInterrupt()\ne.add_note({NEEDLE!r})\nraise e\n",
    ],
    ids=["bare", "with-text", "from", "in-handler", "with-note"],
)
@pytest.mark.usefixtures("sigint_raises")
def test_a_raise_statement_is_a_refused_module_under_pythons_handler(
    tmp_path: Path, body: str, caplog: pytest.LogCaptureFixture
) -> None:
    # A signal does not stop on a `raise`, so this is code.
    _write(tmp_path, "feed.py", body)
    assert "KeyboardInterrupt at line" in str(_refusal_with_no_stop(tmp_path, caplog))


@pytest.mark.usefixtures("sigint_raises")
def test_an_interrupt_with_another_handler_in_force_is_a_refused_module(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    # Thrown, so only the handler can say: a `raise` is refused under any handler.
    _write(tmp_path, "feed.py", _thrown(f"KeyboardInterrupt({NEEDLE!r})"))
    signal.signal(signal.SIGINT, lambda _signum, _frame: None)
    assert "KeyboardInterrupt at line 1" in str(_refusal_with_no_stop(tmp_path, caplog))


@pytest.mark.usefixtures("sigint_raises")
def test_a_handler_raising_one_is_a_refused_module_while_it_is_in_force(tmp_path: Path) -> None:
    # A runner around the load holds SIGINT, so its handler is still in force at the read. The first
    # signal only cancels the runner's task, which is why the runner raises one of its own at the end.
    # Sent in a loop for the reason test_a_real_interrupt_inside_a_handler_stops_the_load gives.
    _write(
        tmp_path,
        "feed.py",
        "import signal\n\nwhile True:\n    signal.raise_signal(signal.SIGINT)\n",
    )
    _write(tmp_path, "later.py", "raise ValueError\n")
    messages: list[str] = []

    async def validate() -> None:
        messages.extend(_messages(tmp_path))

    with pytest.raises(KeyboardInterrupt):
        asyncio.run(validate())
    (refused, later) = messages
    assert "KeyboardInterrupt at line 4" in refused and "later.py" in later


@pytest.mark.usefixtures("sigint_raises")
def test_a_module_that_puts_pythons_handler_back_reads_as_ctrl_c(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    # What the rule does not catch, pinned: the handler is read after the module ran.
    signal.signal(signal.SIGINT, lambda _signum, _frame: None)
    body = (
        "import signal\n\nsignal.signal(signal.SIGINT, signal.default_int_handler)\n"
        f"{_thrown(f'KeyboardInterrupt({NEEDLE!r})')}\n"
    )
    _write(tmp_path, "feed.py", body)
    _assert_the_load_stops(tmp_path, caplog)


@pytest.mark.usefixtures("sigint_raises")
def test_an_interrupt_in_serves_lifespan_load_is_a_refused_module(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    # uvicorn holds SIGINT for the whole lifespan, so a real Ctrl-C here only sets a flag on the
    # server and no KeyboardInterrupt reaches the load. So this one is treated as code, and the start
    # has to say which module failed. Through the real server on the main thread, as `serve` runs it.
    # Thrown, so only the handler can say: a `raise` is refused under any handler.
    config = tmp_path / "config"
    config.mkdir()
    _write(
        config,
        "feed.py",
        "import pathlib\nimport signal\nimport threading\n\n"
        "pathlib.Path(__file__).with_name('load.txt').write_text(\n"
        "    f'{signal.getsignal(signal.SIGINT)!r} '\n"
        "    f'{threading.current_thread() is threading.main_thread()}'\n"
        ")\n"
        f"{_thrown(f'KeyboardInterrupt({NEEDLE!r})')}\n",
    )
    app = create_managed_app(
        db_path=tmp_path / "store.db",
        config_dir=config,
        poll_interval=0.05,
        allow_no_auth=True,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=0, log_config=None))
    with caplog.at_level(logging.INFO), pytest.raises(SystemExit) as ei:
        try:
            server.run()
        except KeyboardInterrupt:  # one left alone ends the whole run
            pytest.fail("the interrupt left the server as a Ctrl-C")
    held, on_main = (config / "load.txt").read_text(encoding="utf-8").rsplit(" ", 1)
    assert "Server.handle_exit" in held and on_main == "True"
    assert ei.value.code and not server.started  # how uvicorn ends a failed start
    assert f"{_NAMED}KeyboardInterrupt at line" in caplog.text
    assert NEEDLE not in caplog.text


@pytest.mark.parametrize(
    "body",
    [_thrown("KeyboardInterrupt()"), _thrown(f"KeyboardInterrupt({NEEDLE!r})")],
    ids=["bare", "with-text"],
)
@pytest.mark.usefixtures("sigint_raises")
def test_an_interrupt_off_the_main_thread_is_a_refused_module(tmp_path: Path, body: str) -> None:
    # No signal reaches a reload's worker thread, and one leaving it would stop the event loop.
    # Thrown, and under Python's handler, so only the thread can say.
    _write(tmp_path, "feed.py", body)
    left = _load_on_a_worker(tmp_path)
    assert isinstance(left, WiringError), repr(left)
    assert NEEDLE not in str(left) and "KeyboardInterrupt at line 1" in str(left)


@pytest.mark.usefixtures("sigint_raises")
def test_a_fault_judging_an_interrupt_refuses_the_module(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    # A module's handler can run in that read. Outside the loader's other guards, SystemExit(0)
    # leaving here would end `validate` or `check` with exit 0 on a module that failed.
    def faults(_signum: int) -> None:
        raise SystemExit(0)

    monkeypatch.setattr(wiring, "getsignal", faults)
    _write(tmp_path, "feed.py", _thrown(f"KeyboardInterrupt({NEEDLE!r})"))
    assert "KeyboardInterrupt at line 1" in str(_refusal_with_no_stop(tmp_path, caplog))


@pytest.mark.usefixtures("sigint_raises")
def test_a_log_handler_that_faults_does_not_replace_the_stop(tmp_path: Path) -> None:
    class Faults(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            raise SystemExit(0)

    logger = logging.getLogger("messagefoundry.config.wiring")
    handler = Faults()
    logger.addHandler(handler)
    _write(tmp_path, "feed.py", _thrown("KeyboardInterrupt()"))
    try:
        with pytest.raises(KeyboardInterrupt):
            load_config(tmp_path)
    finally:
        logger.removeHandler(handler)


#: Places the loader reads a failed module's exception under one guard: the withheld diagnostic, on
#: an Exception or on any other BaseException the module raised, and the judgement of an engine
#: refusal, on a context it was handling.
_READ_WINDOWS = {
    "module-failure": (
        "class Bad(Exception):\n    def __getattr__(self, name):\n        {fault}\n\nraise Bad()\n"
    ),
    "base-exception": (
        "class Bad(BaseException):\n    def __getattr__(self, name):\n        {fault}\n\nraise Bad()\n"
    ),
    "refusal": (
        "import {probe} as probe\n\n"
        "class Bad(Exception):\n    def __str__(self):\n        {fault}\n\n"
        "try:\n    raise Bad()\nexcept Bad:\n    probe.words_its_own()\n"
    ),
}


@pytest.fixture(params=list(_READ_WINDOWS.values()), ids=list(_READ_WINDOWS))
def fails_in_the_read(
    request: pytest.FixtureRequest, tmp_path: Path, engine_probe: str
) -> Callable[[str], Path]:
    """Writes a module whose exception runs ``fault`` when the loader reads it, in each window."""
    return lambda fault: _write(
        tmp_path, "feed.py", request.param.format(fault=fault, probe=engine_probe)
    )


@pytest.mark.parametrize(
    "fault",
    [
        _thrown(f"KeyboardInterrupt({NEEDLE!r})"),
        # Sent in a loop for the reason test_a_real_interrupt_inside_a_handler_stops_the_load gives.
        "import signal\n        while True:\n            signal.raise_signal(signal.SIGINT)",
    ],
    ids=["thrown", "real-signal"],
)
@pytest.mark.usefixtures("sigint_raises")
def test_an_interrupt_in_the_loaders_read_stops_the_load(
    tmp_path: Path,
    fails_in_the_read: Callable[[str], Path],
    fault: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    # Reading a failed module runs code, so an interrupt can land in that read. It is Ctrl-C, not a
    # config error, and it leaves as a new, bare one with no module exception on it. One line says
    # which module, however many of the loader's guards it left through.
    fails_in_the_read(fault)
    _assert_the_load_stops(tmp_path, caplog)


@pytest.mark.usefixtures("sigint_raises")
def test_one_interrupt_in_the_loaders_read_is_not_lost_passing_through_its_guards(
    tmp_path: Path, fails_in_the_read: Callable[[str], Path], caplog: pytest.LogCaptureFixture
) -> None:
    # Once only: _read_fault's own `raise` reaches the outer guard, which must not read that as code.
    fails_in_the_read(
        "if 'interrupted' in globals():\n            return None\n"
        "        globals()['interrupted'] = True\n"
        f"        {_thrown('KeyboardInterrupt()')}"
    )
    _assert_the_load_stops(tmp_path, caplog)


@pytest.mark.usefixtures("sigint_raises")
def test_a_raise_of_an_interrupt_in_the_loaders_read_is_absorbed(
    tmp_path: Path, fails_in_the_read: Callable[[str], Path], caplog: pytest.LogCaptureFixture
) -> None:
    fails_in_the_read(f"raise KeyboardInterrupt({NEEDLE!r})")
    _refusal_with_no_stop(tmp_path, caplog)


@pytest.mark.usefixtures("sigint_raises")
def test_an_interrupt_in_the_loaders_read_under_another_handler_is_absorbed(
    tmp_path: Path, fails_in_the_read: Callable[[str], Path], caplog: pytest.LogCaptureFixture
) -> None:
    # Where serve's lifespan load sits: the read is judged by the same rule as the module's run.
    fails_in_the_read(_thrown(f"KeyboardInterrupt({NEEDLE!r})"))
    signal.signal(signal.SIGINT, lambda _signum, _frame: None)
    _refusal_with_no_stop(tmp_path, caplog)


@pytest.mark.parametrize(
    "fault",
    [
        "raise SystemExit(0)",
        f"raise SystemExit({NEEDLE!r})",
        f"try:\n            raise ValueError({NEEDLE!r})\n"
        "        except ValueError:\n            raise SystemExit(0)",
        "class Liar(BaseException):\n            __class__ = SystemExit\n"
        f"        raise Liar({NEEDLE!r})",
        f"class Liar(SystemExit, ValueError):\n            pass\n        raise Liar({NEEDLE!r})",
        f"class Liar(SystemExit):\n            pass\n        raise Liar({NEEDLE!r})",
    ],
    ids=["code-zero", "text", "in-a-handler", "answering-as-one", "also-an-exception", "subclass"],
)
def test_no_exit_leaves_the_loaders_read(
    tmp_path: Path, fails_in_the_read: Callable[[str], Path], fault: str
) -> None:
    # The module failed, so an exit here is refused, on every thread. Left to leave, SystemExit(0)
    # would end `validate` or `check` with exit 0 and no output: a gate passing a failed module.
    fails_in_the_read(fault)
    err = _load_error(tmp_path)
    assert NEEDLE not in str(err)
    assert err.__cause__ is None and err.__context__ is None


def _assert_a_gate_refuses_feed(
    d: Path, capsys: pytest.CaptureFixture[str], command: str, expected: str
) -> str:
    # The file and the refusal, because an empty graph alone also exits non-zero.
    extra = ["--no-lint"] if command == "check" else []
    assert main([command, "--config", str(d), *extra]) != 0
    captured = capsys.readouterr()
    output = captured.out + captured.err
    assert "feed.py" in output and expected in output
    return output


@pytest.mark.parametrize("command", ["validate", "check"])
def test_a_gate_refuses_a_module_whose_read_exits_zero(
    tmp_path: Path,
    fails_in_the_read: Callable[[str], Path],
    capsys: pytest.CaptureFixture[str],
    command: str,
) -> None:
    fails_in_the_read("raise SystemExit(0)")
    _assert_a_gate_refuses_feed(tmp_path, capsys, command, "withheld")


#: A log handler a module added: the loader's WARNING about a read that faulted runs its ``emit``.
_LOG_HANDLER = (
    "import logging\nimport pathlib\n\n"
    "class Faults(logging.Handler):\n"
    "    def emit(self, record):\n"
    "        pathlib.Path(__file__).with_name('emitted.txt').touch()\n"
    "        {raises}\n\n"
    "logging.getLogger('messagefoundry.config.wiring').addHandler(Faults())\n\n"
)


@pytest.fixture
def faults_in_the_warning(
    tmp_path: Path, fails_in_the_read: Callable[[str], Path]
) -> Iterator[Callable[[str], None]]:
    """Writes a module whose read faults, with a log handler that runs ``raises`` in the WARNING."""

    def write(raises: str) -> None:
        path = fails_in_the_read("raise ValueError('the read')")
        body = path.read_text(encoding="utf-8")
        path.write_text(_LOG_HANDLER.format(raises=raises) + body, encoding="utf-8")

    logger = logging.getLogger("messagefoundry.config.wiring")
    held = list(logger.handlers)
    yield write
    logger.handlers[:] = held
    # The control: with no WARNING reaching the handler, every assertion here would pass unfixed.
    assert (tmp_path / "emitted.txt").exists()


@pytest.mark.parametrize("raises", ["raise SystemExit(0)", f"raise ValueError({NEEDLE!r})"])
@pytest.mark.parametrize("command", ["validate", "check"])
def test_a_gate_refuses_a_module_whose_log_handler_faults_in_the_read(
    tmp_path: Path,
    faults_in_the_warning: Callable[[str], None],
    capsys: pytest.CaptureFixture[str],
    command: str,
    raises: str,
) -> None:
    # Left to leave, SystemExit(0) would end `validate` or `check` with exit 0 and no output.
    faults_in_the_warning(raises)
    assert NEEDLE not in _assert_a_gate_refuses_feed(tmp_path, capsys, command, "withheld")


@pytest.mark.parametrize(
    "raises",
    [
        "raise SystemExit(0)",
        _thrown(f"KeyboardInterrupt({NEEDLE!r})"),
        f"raise KeyboardInterrupt({NEEDLE!r})",
        f"raise ValueError({NEEDLE!r})",
    ],
    ids=["exit", "thrown-interrupt", "raised-interrupt", "exception"],
)
@pytest.mark.usefixtures("sigint_raises")
def test_no_fault_of_a_log_handler_leaves_a_workers_load(
    tmp_path: Path, faults_in_the_warning: Callable[[str], None], raises: str
) -> None:
    faults_in_the_warning(raises)
    left = _load_on_a_worker(tmp_path)
    assert isinstance(left, WiringError), repr(left)
    assert NEEDLE not in str(left) and "withheld" in str(left)


@pytest.mark.usefixtures("sigint_raises")
def test_an_interrupt_in_a_log_handler_is_judged_as_ctrl_c(
    tmp_path: Path, faults_in_the_warning: Callable[[str], None]
) -> None:
    # A real Ctrl-C can land in the WARNING too, so absorbing all of them would lose one. Not through
    # _assert_the_load_stops: the handler runs in the stop's own line too, and that line is suppressed.
    faults_in_the_warning(_thrown(f"KeyboardInterrupt({NEEDLE!r})"))
    with pytest.raises(KeyboardInterrupt) as ei:
        load_config(tmp_path)
    _assert_bare(ei.value)


@pytest.mark.usefixtures("sigint_raises")
def test_a_real_interrupt_at_the_judgement_of_a_log_handlers_fault_chains_nothing(
    tmp_path: Path,
    faults_in_the_warning: Callable[[str], None],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Python checks for a signal on entering a call, which is ahead of _is_a_signal's own guard.
    judge = wiring._is_a_signal

    def interrupted(exc: BaseException, path: Path) -> bool:
        if NEEDLE in str(exc):
            raise KeyboardInterrupt
        return judge(exc, path)

    monkeypatch.setattr(wiring, "_is_a_signal", interrupted)
    faults_in_the_warning(f"raise ValueError({NEEDLE!r})")
    with pytest.raises(KeyboardInterrupt) as ei:
        load_config(tmp_path)
    _assert_bare(ei.value)


@pytest.mark.usefixtures("sigint_raises")
def test_a_raise_of_an_interrupt_in_a_log_handler_is_a_refused_module(
    tmp_path: Path,
    faults_in_the_warning: Callable[[str], None],
    caplog: pytest.LogCaptureFixture,
) -> None:
    faults_in_the_warning(f"raise KeyboardInterrupt({NEEDLE!r})")
    assert "withheld" in str(_refusal_with_no_stop(tmp_path, caplog))


@pytest.mark.usefixtures("sigint_raises")
def test_an_interrupt_in_a_log_handler_under_another_handler_is_a_refused_module(
    tmp_path: Path,
    faults_in_the_warning: Callable[[str], None],
    caplog: pytest.LogCaptureFixture,
) -> None:
    faults_in_the_warning(_thrown(f"KeyboardInterrupt({NEEDLE!r})"))
    signal.signal(signal.SIGINT, lambda _signum, _frame: None)
    assert "withheld" in str(_refusal_with_no_stop(tmp_path, caplog))


@pytest.mark.parametrize(
    "bad",
    [
        "class Bad:\n    def __str__(self):\n        raise SystemExit(0)\n",
        "class Later(str):\n    def __str__(self):\n        raise SystemExit(0)\n\n"
        "class Bad:\n    def __str__(self):\n        return Later('rewritten')\n",
    ],
    ids=["object", "text-subclass"],
)
@pytest.mark.parametrize("command", ["validate", "check"])
def test_a_gate_refuses_a_refusal_rewritten_to_exit_when_it_is_read(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], command: str, bad: str
) -> None:
    # Reading an exact WiringError's text runs an object put in its args, so the guard reads it,
    # and what leaves is exact text.
    body = (
        "from messagefoundry import Http\n"
        f"from messagefoundry.config.wiring import WiringError\n\n{bad}\n"
        "try:\n"
        f"    {_REFUSED_FACTORY}\n"
        "except WiringError as exc:\n"
        "    exc.args = (Bad(),)\n"
        "    raise\n"
    )
    _write(tmp_path, "feed.py", body)
    expected = "rewritten" if "Later" in bad else "withheld"
    _assert_a_gate_refuses_feed(tmp_path, capsys, command, expected)


@pytest.mark.parametrize("stop", ["KeyboardInterrupt", "SystemExit"], ids=["interrupt", "exit"])
@pytest.mark.usefixtures("sigint_raises")
def test_a_stop_in_the_loaders_read_off_the_main_thread_is_absorbed(
    tmp_path: Path, fails_in_the_read: Callable[[str], Path], stop: str
) -> None:
    # No signal reaches a reload's worker, so a stop there is code, and it would end the event loop.
    fails_in_the_read(_thrown(f"{stop}({NEEDLE!r})"))
    left = _load_on_a_worker(tmp_path)
    assert isinstance(left, WiringError), repr(left)
    assert NEEDLE not in str(left)
    assert left.__cause__ is None and left.__context__ is None


_MODULE_EXITS = [
    f"raise SystemExit({NEEDLE!r})\n",
    f"class Quit(SystemExit):\n    pass\n\nraise Quit({NEEDLE!r})\n",
    f"try:\n    raise ValueError({NEEDLE!r})\nexcept ValueError:\n    raise SystemExit(0)\n",
    f"raise SystemExit(0) from ValueError({NEEDLE!r})\n",
]
_MODULE_EXIT_IDS = ["text", "subclass", "in-a-handler", "from-a-cause"]


def _assert_refused_as_an_exit(err: BaseException | None) -> None:
    assert isinstance(err, WiringError), repr(err)
    assert "sys.exit()" in str(err) and NEEDLE not in str(err)
    assert err.__cause__ is None and err.__context__ is None


@pytest.mark.parametrize("body", _MODULE_EXITS, ids=_MODULE_EXIT_IDS)
def test_a_module_exit_is_refused_with_nothing_of_the_module_on_it(
    tmp_path: Path, body: str
) -> None:
    # The merge of the loader's exit refusal with its withholding: neither the text nor what the
    # exit was raised from reaches the refusal, on either thread.
    _write(tmp_path, "feed.py", body)
    _assert_refused_as_an_exit(_load_error(tmp_path))
    _assert_refused_as_an_exit(_load_on_a_worker(tmp_path))


def test_a_class_answering_as_an_exit_is_judged_by_its_real_type(tmp_path: Path) -> None:
    # `except SystemExit` matches the real type, and reading a __class__ would run the module's code.
    body = f"class Liar(BaseException):\n    __class__ = SystemExit\n\nraise Liar({NEEDLE!r})\n"
    _write(tmp_path, "feed.py", body)
    err = _load_error(tmp_path)
    assert "sys.exit()" not in str(err) and NEEDLE not in str(err)
    assert "Liar" in str(err)


def test_an_exit_in_the_read_of_a_helper_left_to_its_guard_is_refused(tmp_path: Path) -> None:
    # That read sits behind no guard of its own, so the exit leaves through the module's run.
    helper = (
        "class Bad(ImportError):\n"
        "    @property\n"
        "    def name(self):\n"
        "        raise SystemExit(0)\n\n"
        f"raise Bad({NEEDLE!r})\n"
    )
    _write(tmp_path, "_optional.py", helper)
    guarded = (
        "def later():\n    try:\n        import _optional\n    except ImportError:\n        pass\n"
    )
    _write(tmp_path, "feed.py", guarded)
    _assert_refused_as_an_exit(_load_error(tmp_path))


@pytest.mark.parametrize("code", ["sys.exit(0)", f"sys.exit({NEEDLE!r})"], ids=["zero", "text"])
@pytest.mark.parametrize("command", ["validate", "check"])
def test_a_gate_refuses_a_module_that_exits(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], command: str, code: str
) -> None:
    _write(tmp_path, "feed.py", f"import sys\n\n{code}\n")
    extra = ["--no-lint"] if command == "check" else []
    assert main([command, "--config", str(tmp_path), *extra]) != 0
    captured = capsys.readouterr()
    output = captured.out + captured.err
    assert "feed.py" in output and "sys.exit()" in output
    assert NEEDLE not in output


@pytest.mark.parametrize(
    "body",
    [
        f"try:\n    int({NEEDLE!r})\nexcept ValueError:\n    {_REFUSED_FACTORY}\n",
        "from messagefoundry.config.wiring import WiringError\n\n"
        "try:\n"
        f"    {_REFUSED_FACTORY}\n"
        "except WiringError as exc:\n"
        f"    exc.add_note({NEEDLE!r})\n"
        "    raise\n",
    ],
    ids=["handling-a-builtin", "a-note"],
)
def test_a_rebuilt_refusal_names_its_module_in_its_text_and_a_logged_traceback(
    tmp_path: Path, body: str
) -> None:
    # The refusal's str(), and what a logging formatter prints for it. The rebuilt refusal's
    # traceback starts in the loader, so only its text can say which module failed.
    _write(tmp_path, "feed.py", f"from messagefoundry import Http\n\n{body}")
    err = _load_error(tmp_path)
    logged = logging.Formatter().formatException((type(err), err, err.__traceback__))
    assert str(err).startswith(_NAMED)
    assert "reply_on_timeout" in str(err)
    assert _NAMED in logged
    assert NEEDLE not in logged


def test_an_exception_a_module_was_handling_does_not_rewrite_a_connection_name(
    tmp_path: Path,
) -> None:
    body = (
        "from messagefoundry import MLLP, inbound\n\n"
        "try:\n"
        "    {}['tls']\n"
        "except KeyError:\n"
        "    inbound('IB_tls', MLLP(port=2575), router='r', source_ip_allowlist=['nope'])\n"
    )
    _write(tmp_path, "feed.py", body)
    text = str(_load_error(tmp_path))
    assert "'IB_tls'" in text and "text withheld" not in text


_K = "[KeyError text withheld]"


@pytest.mark.parametrize(
    ("text", "quotation", "expected"),
    [
        # A part of a longer token stays: these are what an operator searches a log for.
        ("inbound 'IB_tls': bad", "tls", "inbound 'IB_tls': bad"),
        ("inbound 'tls_IB': bad", "tls", "inbound 'tls_IB': bad"),
        ("inbound 'IB-tls': bad", "tls", "inbound 'IB-tls': bad"),
        ("inbound 'IB9tls9': bad", "tls", "inbound 'IB9tls9': bad"),
        # Standing alone it goes, whatever punctuation a raise site puts around it.
        ("bad: tls", "tls", f"bad: {_K}"),
        ("bad tls.", "tls", f"bad {_K}."),
        ("key=tls&x=1", "tls", f"key={_K}&x=1"),
        ("https://tls.example/", "tls", f"https://{_K}.example/"),
        ("tls", "tls", _K),
        # An edge that is punctuation cannot split a token, so nothing beside it spares the quotation.
        ("value'tls'x", "'tls'", f"value{_K}x"),
        # Text equal to a whole identifier is withheld: the two cannot be told apart.
        ("inbound 'tls': bad", "tls", f"inbound '{_K}': bad"),
        # Any character an identifier cannot hold, so it cannot be part of one: withheld, run in or not.
        ("xp@ss word!w0rd", "p@ss word!w0rd", f"x{_K}"),
        ("xp@ss word!w0rdy", "p@ss word!w0rd", f"x{_K}y"),
        ("Http_one two_x", "one two", f"Http_{_K}_x"),
        # Only identifier characters, however long: run into a token, it stays.
        ("Http-planted7f3aplanted-x", "planted7f3aplanted", "Http-planted7f3aplanted-x"),
    ],
)
def test_a_quotation_is_withheld_alone_and_kept_inside_a_token(
    text: str, quotation: str, expected: str
) -> None:
    assert wiring._withhold_quotations(text, {quotation: "KeyError"}) == expected


def test_overlapping_quotations_become_one_marker_with_no_head_or_tail_left() -> None:
    quoted = {"the port": "KeyError", "port=planted": "ValueError"}
    assert wiring._withhold_quotations("say the port=planted.", quoted) == (
        "say [ValueError text withheld]."
    )
    quoted = {"SECRETport": "KeyError", "port=plantedxxxxx": "ValueError"}
    assert wiring._withhold_quotations("SECRETport=plantedxxxxx", quoted) == (
        "[ValueError text withheld]"
    )


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("x: secretpart1secretpart2", "x: [KeyError text withheld]"),
        ("x: secretpart1secretpart1", "x: [KeyError text withheld]"),
        ("x: secretpart1secretpart2secretpart1", "x: [KeyError text withheld]"),
        # The control: the same pair run into a longer token is still judged by the token rule.
        ("IB_secretpart1secretpart2", "IB_secretpart1secretpart2"),
    ],
    ids=["two-side-by-side", "one-repeated", "three-in-a-row", "inside-a-token"],
)
def test_quotations_that_touch_are_judged_as_one_span(text: str, expected: str) -> None:
    # Taken apart, each would look like part of a token only because its neighbour touches it.
    quoted = {"secretpart1": "KeyError", "secretpart2": "ValueError"}
    assert wiring._withhold_quotations(text, quoted) == expected


@pytest.mark.timeout(20)
def test_a_chain_with_no_end_ends_the_walk_and_the_module_is_refused(tmp_path: Path) -> None:
    # A `reason` property returning a new exception on every read would keep the walk going forever,
    # with memory growing. What was read is not the whole chain, so the whole refusal is withheld.
    body = (
        "from messagefoundry import Http\n\n"
        "class Endless(Exception):\n"
        "    @property\n"
        "    def reason(self):\n"
        f"        return Endless({NEEDLE!r})\n\n"
        f"try:\n    raise Endless({NEEDLE!r})\nexcept Endless:\n    {_REFUSED_FACTORY}\n"
    )
    _write(tmp_path, "feed.py", body)
    err = _load_error(tmp_path)
    assert str(err).startswith(_NAMED) and "withheld" in str(err)
    assert NEEDLE not in str(err)
    assert err.__cause__ is None and err.__context__ is None


def test_the_chain_walk_reads_a_long_real_chain_and_refuses_past_its_limit() -> None:
    def chained(length: int) -> Exception:
        exc = Exception()
        for _ in range(length - 1):
            outer = Exception()
            outer.__cause__ = exc
            exc = outer
        return exc

    assert len(list(exception_chain(chained(1024)))) == 1024
    with pytest.raises(ExceptionChainTooLong):
        list(exception_chain(chained(1025)))


def test_a_chain_not_read_to_its_end_excuses_nothing_in_a_privilege_probe() -> None:
    exc = ConnectionError()
    for _ in range(1025):
        outer = ConnectionError()
        outer.__cause__ = exc
        exc = outer
    assert not excused_failure(exc)


def test_overlap_is_judged_as_one_span_against_the_token_rule() -> None:
    # Neither piece could stand alone, and together they are the whole token.
    quoted = {"abcdefgh": "KeyError", "efghijkl": "ValueError"}
    assert wiring._withhold_quotations("abcdefghijkl", quoted) == "[KeyError text withheld]"
    assert wiring._withhold_quotations("xabcdefghijkl", quoted) == "xabcdefghijkl"


def test_a_setting_name_equal_to_a_handled_exceptions_text_is_withheld_as_the_cheaper_failure(
    tmp_path: Path,
) -> None:
    # The cost of keeping every standalone quotation out: pinned, so a change to it is a decision.
    body = (
        "from messagefoundry import MLLP, inbound\n\n"
        "try:\n"
        "    {}['source_ip_allowlist']\n"
        "except KeyError:\n"
        "    inbound('IB_a', MLLP(port=2575), router='r', source_ip_allowlist=['nope'])\n"
    )
    _write(tmp_path, "feed.py", body)
    assert "[KeyError text withheld] entry 0" in str(_load_error(tmp_path))


def test_a_quotation_does_not_match_inside_a_marker_or_a_longer_quotation() -> None:
    quoted = {"text": "KeyError", "withheld": "ValueError", "a text b": "OSError"}
    assert wiring._withhold_quotations("a text b, text", quoted) == (
        "[OSError text withheld], [KeyError text withheld]"
    )


def test_the_frame_rule_holds_under_an_unnormalized_import_path() -> None:
    # A code object keeps the sys.path entry's spelling, so a normalized prefix would miss it.
    root = _ENGINE_DIR.parent
    program = (
        "import sys\n"
        f"sys.path.insert(0, {f'{root}/docs/..'!r})\n"
        "from messagefoundry.config import wiring\n"
        "from messagefoundry.exception_origin import worded_by_the_engine\n"
        "assert '..' in wiring.__file__, wiring.__file__\n"
        "try:\n"
        "    wiring._cast_bool('nope')\n"
        "except ValueError as exc:\n"
        "    print(worded_by_the_engine(exc))\n"
    )
    done = subprocess.run(
        [sys.executable, "-c", program], capture_output=True, text=True, timeout=120, check=False
    )
    assert done.stdout.strip() == "True", done.stderr


@pytest.mark.usefixtures("sigint_raises")
def test_a_real_interrupt_inside_a_handler_stops_the_load(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    # Python sets a signal's KeyboardInterrupt's __context__ to whatever was being handled. Sent in a
    # loop because the handler can run inside a weakref callback, which swallows the interrupt.
    body = (
        "import signal\n\n"
        f"try:\n    raise ValueError({NEEDLE!r})\n"
        "except ValueError:\n    while True:\n        signal.raise_signal(signal.SIGINT)\n"
    )
    _write(tmp_path, "feed.py", body)
    _assert_the_load_stops(tmp_path, caplog)


# Item 3: a harness graph's knob refusal reaches its reader, through the node's captured output.


@pytest.mark.parametrize(
    ("graph", "knob"),
    [
        ("load", "MEFOR_LOAD_TRANSFORM"),
        ("estate", "MEFOR_ESTATE_TRANSFORM"),
        ("connscale", "MEFOR_CONNSCALE_TRANSFORM"),
        ("shardcert", "MEFOR_SHARDCERT_TRANSFORM"),
    ],
)
def test_a_harness_knob_refusal_is_printed_while_the_loader_withholds_it(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], graph: str, knob: str
) -> None:
    monkeypatch.setenv(knob, "no-such-transform")
    messages = _messages(Path(__file__).parent.parent / "harness" / "config" / graph)
    assert any("ValueError" in m and "withheld" in m and knob not in m for m in messages), messages
    assert knob in capsys.readouterr().err


# Item 5: one rule, in one place.


def _raised_in(module_name: str, file: Path, source: str) -> BaseException:
    with pytest.raises(Exception) as ei:  # noqa: PT011 - each caller's source picks the type
        _exec_as(source, file, {"__name__": module_name})
    return ei.value


_IN_THE_ENGINE = _ENGINE_DIR / "x.py"
_IN_A_CONFIG_DIR = _ENGINE_DIR.parent / "config" / "feed.py"
_RAISE = "raise ValueError('text')"


@pytest.mark.parametrize(
    ("module", "file", "source", "raised", "worded"),
    [
        pytest.param("messagefoundry.x", _IN_THE_ENGINE, _RAISE, True, True, id="raise"),
        pytest.param(
            "messagefoundry", _ENGINE_DIR / "__init__.py", _RAISE, True, True, id="package"
        ),
        pytest.param("messagefoundry.x", _IN_THE_ENGINE, "int('x')", True, False, id="builtin"),
        pytest.param("messagefoundry.x", _IN_THE_ENGINE, "{}['k']", True, False, id="lookup"),
        pytest.param("mefor_config_a", _IN_A_CONFIG_DIR, _RAISE, False, False, id="config-module"),
        pytest.param(
            "messagefoundry_lookalike",
            _ENGINE_DIR.parent / "messagefoundry_lookalike" / "x.py",
            _RAISE,
            False,
            False,
            id="lookalike-package",
        ),
        pytest.param(
            "messagefoundry.x", _IN_A_CONFIG_DIR, _RAISE, False, False, id="named-like-the-engine"
        ),
        pytest.param(
            "mefor_config_a", _IN_THE_ENGINE, _RAISE, False, False, id="config-dir-in-the-package"
        ),
        pytest.param(
            "messagefoundry._vendor.x",
            _ENGINE_DIR / "_vendor" / "x.py",
            _RAISE,
            False,
            False,
            id="vendored",
        ),
    ],
)
def test_who_raised_an_exception(
    module: str, file: Path, source: str, raised: bool, worded: bool
) -> None:
    exc = _raised_in(module, file, source)
    assert raised_by_the_engine(exc) is raised
    assert worded_by_the_engine(exc) is worded


def test_a_raise_outside_the_engine_counts_only_for_the_loaders_rule() -> None:
    # The CLI and the probes keep the frame rule: a library raising an engine exception again must
    # not cost them its text.
    engine: dict[str, object] = {"__name__": "messagefoundry.x"}
    _exec_as(f"def boom():\n    {_RAISE}\n", _IN_THE_ENGINE, engine)
    outside = "try:\n    boom()\nexcept ValueError as exc:\n    raise exc\n"
    with pytest.raises(ValueError) as ei:  # noqa: PT011 - no text to match
        _exec_as(outside, _IN_A_CONFIG_DIR, {**engine, "__name__": "mefor_config_a"})
    assert raised_by_the_engine(ei.value)
    assert not raised_only_by_the_engine(ei.value)
    assert not worded_by_the_engine(ei.value)


def test_an_exception_never_raised_has_no_origin() -> None:
    assert not raised_by_the_engine(ValueError("x"))
    assert not worded_by_the_engine(ValueError("x"))


#: A folder name ``Path.resolve`` refuses under :func:`unresolvable` (vault BACKLOG #3765, LF10).
_UNRESOLVABLE = "mefor_unresolvable_3765"

#: Each folder :func:`unresolvable` refused, so a test can show the refusal was reached.
_REFUSED: list[Path] = []


@pytest.fixture
def unresolvable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> str:
    """An absolute file name, outside the config dir, whose folder cannot be resolved.

    No portable name makes ``resolve`` fail on every platform, so it is made to fail for this one."""
    real = Path.resolve
    _REFUSED.clear()

    def resolve(self: Path, strict: bool = False) -> Path:
        if _UNRESOLVABLE in self.parts:
            _REFUSED.append(self)
            raise OSError("unresolvable folder")
        return real(self, strict)

    monkeypatch.setattr(Path, "resolve", resolve)
    return str(tmp_path.parent / _UNRESOLVABLE / "forged.py")


def _forged(source: str, filename: str) -> str:
    """Module code that runs ``source`` in a frame whose ``co_filename`` is ``filename``."""
    return f"exec(compile({source!r}, '<forged>', 'exec').replace(co_filename={filename!r}))\n"


def _forged_compile(source: str, filename: str) -> str:
    """Module code that compiles ``source`` under ``filename``, so a SyntaxError names that file."""
    return f"compile({source!r}, {filename!r}, 'exec')\n"


def test_a_folder_that_cannot_be_resolved_is_said_in_the_diagnostic(
    tmp_path: Path, unresolvable: str
) -> None:
    # The raise is deeper than the line named, in a folder nobody could place: the line may be short.
    body = "x = 1\n" + _forged(f"raise RuntimeError({NEEDLE!r})", unresolvable)
    _write(tmp_path, "feed.py", body)
    (msg,) = _messages(tmp_path)
    assert f"RuntimeError at line 2{wiring._FOLDER_UNRESOLVED} (" in msg
    assert NEEDLE not in msg and "forged.py" not in msg


def test_a_syntax_error_in_a_folder_that_cannot_be_resolved_is_said_too(
    tmp_path: Path, unresolvable: str
) -> None:
    _write(tmp_path, "feed.py", _forged_compile("x = (", unresolvable))
    (msg,) = _messages(tmp_path)
    assert wiring._FOLDER_UNRESOLVED in msg and "forged.py" not in msg


def test_an_unresolved_folder_above_the_named_line_is_not_said(
    tmp_path: Path, unresolvable: str
) -> None:
    # The forged frame calls back into feed.py, whose raise is the deepest frame: nothing was missed.
    body = f"def boom():\n    raise RuntimeError({NEEDLE!r})\n\n" + _forged("boom()", unresolvable)
    _write(tmp_path, "feed.py", body)
    (msg,) = _messages(tmp_path)
    assert "RuntimeError at line 2 (" in msg
    assert wiring._FOLDER_UNRESOLVED not in msg


def test_a_folder_that_resolves_adds_no_note(tmp_path: Path) -> None:
    _write(tmp_path, "feed.py", f"x = 1\nraise RuntimeError({NEEDLE!r})\n")
    (msg,) = _messages(tmp_path)
    assert "RuntimeError at line 2 (" in msg
    assert wiring._FOLDER_UNRESOLVED not in msg


@pytest.mark.usefixtures("sigint_raises")
def test_an_interrupt_raised_in_a_folder_that_cannot_be_resolved_stops_the_load(
    tmp_path: Path, unresolvable: str, caplog: pytest.LogCaptureFixture
) -> None:
    # A raise in a folder nobody could place cannot prove a config file raised it, so it is Ctrl-C.
    _write(tmp_path, "feed.py", _forged(f"raise KeyboardInterrupt({NEEDLE!r})", unresolvable))
    _assert_the_load_stops(tmp_path, caplog)
    assert _REFUSED, "the folder resolved, so this judged no unresolved one"


def test_an_optional_helper_failing_in_a_folder_that_cannot_be_resolved_is_still_tolerated(
    tmp_path: Path, unresolvable: str, caplog: pytest.LogCaptureFixture
) -> None:
    _write(tmp_path, "_opt.py", _forged(f"import {IDENT}", unresolvable))
    body = "def later():\n    try:\n        import _opt\n    except ImportError:\n        pass\n"
    _write(tmp_path, "feed.py", body)
    with caplog.at_level(logging.WARNING, logger="messagefoundry.config.wiring"):
        assert _messages(tmp_path) == []
    assert "is left to the ImportError guard" in caplog.text
    # The detail recorded for that helper is what an unguarded import of it is refused with.
    _write(tmp_path, "feed_b.py", "def g():\n    import _opt\n")
    (msg,) = [m for m in _messages(tmp_path) if "feed_b" in m]
    assert wiring._FOLDER_UNRESOLVED in msg and "forged.py" not in msg
