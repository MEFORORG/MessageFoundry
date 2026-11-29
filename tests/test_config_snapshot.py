# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The bytes a config load hashes are the bytes it compiles and runs (vault BACKLOG #2596).

Two probes from the 2026-10-01 architecture review, as tests that fail on the code before the
change:

* A cache file planted under ``__pycache__``, whose header matches the source's size and time,
  ran in place of the source while the fingerprint stayed the same. The loader now compiles each
  module from the one snapshot it hashed, so the cache is never consulted.
* A sandbox worker respawn loaded whatever was on disk then, with no reload. The worker is now sent
  the engine's snapshot and never reads the directory, so a respawn runs what the engine loaded.

Plus the two points the row folds in: a code-set table spelled ``x.CSV`` is hashed as the loader
reads it, on POSIX too, and a module linked in beside another changes the digest.

Synthetic HL7 and marker strings only."""

from __future__ import annotations

import errno
import importlib
import importlib.machinery
import importlib.util
import logging
import marshal
import ntpath
import os
import posixpath
import re
import runpy
import subprocess
import sys
import tokenize
from pathlib import Path, PurePath
from types import CodeType, SimpleNamespace
from typing import Any, cast

import pytest

from messagefoundry.config import snapshot as snapshot_module
from messagefoundry.config import wiring
from messagefoundry.config.code_sets import is_code_set_name
from messagefoundry.config.fingerprint import (
    UNREADABLE_FILES_KEY,
    config_fingerprint,
    config_fingerprint_detail,
    digest_coverage,
)
from messagefoundry.config.run_context import RunContext
from messagefoundry.config.snapshot import (
    ConfigDirMissing,
    ConfigSnapshot,
    NotInSnapshot,
    config_py_files,
    is_missing_directory,
    read_config_snapshot,
)
from messagefoundry.config.wiring import (
    ConfigDirUnlistable,
    WiringError,
    load_config,
    load_snapshot,
    read_trusted_snapshot,
    validate_config,
)
from messagefoundry.pipeline import _sandbox_codec as codec
from messagefoundry.pipeline.dryrun import transform_one
from messagefoundry.pipeline.engine import ConfigDirUnreadable, Engine
from messagefoundry.pipeline.sandbox import (
    SandboxError,
    SandboxMode,
    SandboxPolicy,
    SandboxSession,
    SandboxWorkerRefused,
    graph_shape,
)
from tests._share_fault import UNREACHABLE_SHARE, _share_fault, unlistable_dir

RAW = "MSH|^~\\&|SEND|F|RECV|F|20240101120000||ADT^A01|MSG00001|P|2.3\rPID|1||900001||DOE^JANE\r"

_GRAPH = """
import os
from messagefoundry import inbound, outbound, router, handler, MLLP, Send

inbound("IB_SNAP", MLLP(port=19471), router="r")
outbound("OB_SNAP", MLLP(host="127.0.0.1", port=19472))


@router("r")
def r(msg):
    return "h_ver"


@handler("h_ver")
def h_ver(msg):
    return Send("OB_SNAP", "__VERSION__")


@handler("h_die")
def h_die(msg):
    os._exit(3)
"""


def _graph(version: str) -> str:
    return _GRAPH.replace("__VERSION__", version)


def _ran(registry: object, name: str = "h_ver", **kwargs: object) -> str:
    deliveries, _, _, _ = transform_one(registry, name, RAW, **kwargs)  # type: ignore[arg-type]
    return str(deliveries[0].payload)


def _strings(code: CodeType | None) -> set[str]:
    """Every string constant in ``code`` and the code objects nested in it."""
    found: set[str] = set()
    if code is None:
        return found
    for const in code.co_consts:
        if isinstance(const, str):
            found.add(const)
        elif isinstance(const, CodeType):
            found |= _strings(const)
    return found


def _plant_cache(graph: Path, source: str) -> Path:
    """A timestamp-validated cache file for ``graph``, compiled from ``source``, whose header
    carries ``graph``'s own size and time: Python's source loader takes it as current."""
    st = graph.stat()
    header = (
        importlib.util.MAGIC_NUMBER
        + (0).to_bytes(4, "little")
        + (int(st.st_mtime) & 0xFFFFFFFF).to_bytes(4, "little")
        + (st.st_size & 0xFFFFFFFF).to_bytes(4, "little")
    )
    cache = Path(importlib.util.cache_from_source(str(graph)))
    cache.parent.mkdir(exist_ok=True)
    cache.write_bytes(header + marshal.dumps(compile(source, str(graph), "exec")))
    return cache


# --- probe 1: a planted cache file -----------------------------------------------------------------


def test_a_planted_cache_file_does_not_run_and_the_digest_names_what_does(tmp_path: Path) -> None:
    graph = tmp_path / "graph.py"
    graph.write_text(_graph("V1"), encoding="utf-8")
    before = config_fingerprint(tmp_path)
    cache = _plant_cache(graph, _graph("V2"))
    # Control: the planted file is one Python's ordinary source loader runs in place of graph.py,
    # which is the loader this module used before (vault BACKLOG #2596).
    spec = importlib.util.spec_from_file_location("mefor_probe_control", graph)
    assert spec is not None and isinstance(spec.loader, importlib.machinery.SourceFileLoader)
    control = _strings(spec.loader.get_code("mefor_probe_control"))
    assert "V2" in control and "V1" not in control
    registry = load_config(tmp_path)
    assert _ran(registry) == "V1"
    assert config_fingerprint(tmp_path) == before  # the cache is not part of what loads
    assert cache.exists(), "control: the planted file is still there"


def test_the_loader_never_reads_the_cache_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    graph = tmp_path / "graph.py"
    graph.write_text(_graph("V1"), encoding="utf-8")
    _plant_cache(graph, _graph("V2"))
    opened: list[str] = []
    real_open = open

    def recording_open(file: object, *args: object, **kwargs: object) -> object:
        opened.append(os.fspath(file) if isinstance(file, (str, os.PathLike)) else repr(file))
        return real_open(file, *args, **kwargs)  # type: ignore[call-overload]

    monkeypatch.setattr("builtins.open", recording_open)
    registry = load_config(tmp_path)
    monkeypatch.undo()
    assert _ran(registry) == "V1"
    assert not [name for name in opened if "__pycache__" in name]


def test_a_helper_runs_the_snapshot_bytes_too(tmp_path: Path) -> None:
    """A config module and a helper are each executed by an importlib loader over the snapshot,
    not by the source loader that finds cache files."""
    (tmp_path / "_shared.py").write_text('VERSION = "V1"\n', encoding="utf-8")
    graph = tmp_path / "graph.py"
    graph.write_text(
        "import _shared\n" + _graph("V0").replace('"V0"', "_shared.VERSION"), encoding="utf-8"
    )
    _plant_cache(tmp_path / "_shared.py", 'VERSION = "V2"\n')
    registry = load_config(tmp_path)
    assert _ran(registry) == "V1"
    module_globals = registry.handlers["h_ver"].__globals__
    helper = module_globals["_shared"]
    for spec, path in (
        (module_globals["__spec__"], graph),
        (helper.__spec__, tmp_path / "_shared.py"),
    ):
        assert isinstance(spec.loader, wiring._SnapshotLoader)
        assert spec.origin == str(path)
    assert module_globals["__file__"] == str(graph)
    assert module_globals["__cached__"] is None and helper.__cached__ is None


def test_a_config_module_cannot_be_reloaded_from_disk(tmp_path: Path) -> None:
    """Nothing re-runs a loaded config module: ``importlib.reload`` finds no spec for the mangled
    name, so it never reads the directory or its cache, and ``runpy`` gets no second code object."""
    graph = tmp_path / "graph.py"
    graph.write_text(_graph("V1"), encoding="utf-8")
    registry = load_config(tmp_path)
    module = sys.modules[registry.handlers["h_ver"].__module__]
    spec = module.__spec__
    graph.write_text(_graph("V2"), encoding="utf-8")
    try:
        with pytest.raises(ModuleNotFoundError):
            importlib.reload(module)
        module.__spec__ = spec
        # Nor does runpy: the loader served its one code object to the load.
        with pytest.raises(ImportError, match="No code object"):
            runpy.run_module(module.__name__)
        # A reload that ran would have re-bound the module's names to new functions.
        assert module.__dict__["h_ver"] is registry.handlers["h_ver"]
    finally:
        module.__spec__ = spec  # reload cleared it before it raised


def test_a_compile_failure_is_still_judged_as_raised_in_the_loader(tmp_path: Path) -> None:
    """The loader compiles each module in this package, so a parser wall (a MemoryError or
    RecursionError from compile, not from author code running) keeps the engine's wording."""
    (tmp_path / "graph.py").write_text("X = " + "-" * 200_000 + "1\n", encoding="utf-8")
    with pytest.raises(WiringError) as info:
        load_config(tmp_path)
    assert wiring._WITHHELD not in str(info.value)
    assert isinstance(info.value.__cause__, MemoryError | RecursionError)  # compile's own wall


# --- probe 2: a sandbox worker respawn -------------------------------------------------------------


def _session(registry: object, config_dir: Path, *, snapshot: bool = True) -> SandboxSession:
    return SandboxSession(
        SandboxPolicy(mode=SandboxMode.SUBPROCESS, wall_seconds=30.0),
        inbound="IB_SNAP",
        config_dir=config_dir,
        env=None,
        graph=lambda: graph_shape(registry),
        snapshot=registry.config_snapshot if snapshot else None,  # type: ignore[attr-defined]
    )


def test_a_respawned_worker_runs_the_engines_bytes_not_the_disk(tmp_path: Path) -> None:
    graph = tmp_path / "graph.py"
    graph.write_text(_graph("V1"), encoding="utf-8")
    registry = load_config(tmp_path)  # the engine's graph, never reloaded below
    session = _session(registry, tmp_path)
    try:
        assert _ran(registry, sandbox=session, run_context=RunContext()) == "V1"
        first = session._proc.pid if session._proc else None
        graph.write_text(_graph("V2"), encoding="utf-8")
        with pytest.raises(SandboxError):
            _ran(registry, "h_die", sandbox=session, run_context=RunContext())
        # The next dispatch respawns the worker, with no reload asked for. Before, it loaded the
        # edited file from disk; then, with the digest comparison, it was refused.
        assert _ran(registry, sandbox=session, run_context=RunContext()) == "V1"
        assert session._proc is not None and session._proc.pid != first, "control: it respawned"
    finally:
        session.close()
    # Control: a session handed no snapshot reads the directory, and the edit is there to read, so
    # its worker is refused for loading other bytes than the engine's.
    blind = _session(registry, tmp_path, snapshot=False)
    try:
        with pytest.raises(SandboxWorkerRefused, match="config module content"):
            _ran(registry, sandbox=blind, run_context=RunContext())
    finally:
        blind.close()


def test_the_boot_frame_carries_the_snapshot_and_no_directory(tmp_path: Path) -> None:
    (tmp_path / "graph.py").write_text(_graph("V1"), encoding="utf-8")
    (tmp_path / "environments").mkdir()
    (tmp_path / "environments" / "dev.toml").write_text('X = "1"\n', encoding="utf-8")
    snapshot = load_config(tmp_path).config_snapshot
    assert snapshot is not None
    frame = codec.encode_boot(snapshot=snapshot, forbidden=(), mem_mb=None, code_sets=None)
    boot = codec.decode_boot(frame)
    assert dict(boot.snapshot.files) == {"graph.py": snapshot.files["graph.py"]}
    assert b"config_dir" not in frame
    # The worker's load reads nothing from disk: it runs with the directory gone.
    (tmp_path / "graph.py").unlink()
    assert _ran(load_snapshot(boot.snapshot)) == "V1"


@pytest.mark.parametrize(
    "rel", ["../graph.py", "sub/graph.py", "codesets/x.py", "/abs.py", ".hidden.py", "a\0b.py"]
)
def test_a_snapshot_refuses_a_path_no_load_reads(rel: str) -> None:
    with pytest.raises(ValueError, match="config snapshot path"):
        ConfigSnapshot(directory=Path("cfg"), files={rel: b""})


@pytest.mark.skipif(os.name != "nt", reason="a backslash and a drive are plain names on POSIX")
@pytest.mark.parametrize("rel", ["a\\b.py", "C:x.py", "codesets/C:x.csv"])
def test_a_snapshot_refuses_a_name_windows_would_not_keep_in_the_folder(rel: str) -> None:
    """Joined to the directory, ``C:x.py`` names another drive and ``a\\b.py`` a sub-folder, and
    either path's ``name`` is ``x.py`` or ``b.py``: a boot frame naming one could run another
    module's bytes under its name."""
    with pytest.raises(ValueError, match="config snapshot path"):
        ConfigSnapshot(directory=Path("cfg"), files={rel: b""})


@pytest.mark.skipif(os.name == "nt", reason="Windows refuses a backslash in a file name")
def test_a_posix_module_named_with_a_backslash_loads(tmp_path: Path) -> None:
    """A name the listing returns is one a snapshot holds, so it loads as it did, rather than
    escaping the load as a bare ValueError."""
    (tmp_path / "a\\graph.py").write_text(_graph("V1"), encoding="utf-8")
    registry = load_config(tmp_path)
    assert _ran(registry) == "V1"
    assert registry.config_snapshot is not None
    assert registry.config_snapshot.modules == ("a\\graph.py",)


def test_a_snapshot_holds_a_module_by_the_listing_s_case_rule(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A received frame names a module by the rule the listing selects one by: ``X.PY`` is a
    module where ``normcase`` folds case, as on Windows, and where it does not, as on POSIX, the
    listing does not select it, so a frame naming it is refused there (vault BACKLOG #5323 item
    B). It was held on both. Each rule is set by hand, so every platform pins both."""
    # Captured first: on POSIX os.path is posixpath, so after the first patch the name
    # posixpath.normcase would read back ntpath's.
    nt_rule, posix_rule = ntpath.normcase, posixpath.normcase
    monkeypatch.setattr(os.path, "normcase", nt_rule)
    assert ConfigSnapshot(directory=Path("cfg"), files={"X.PY": b""}).modules == ("X.PY",)
    monkeypatch.setattr(os.path, "normcase", posix_rule)
    assert ConfigSnapshot(directory=Path("cfg"), files={"x.py": b""}).modules == ("x.py",)
    for rel in ("X.PY", "x.Py"):
        with pytest.raises(ValueError, match="is not a file a config load reads"):
            ConfigSnapshot(directory=Path("cfg"), files={rel: b""})


@pytest.mark.skipif(os.name != "nt", reason="these are ordinary characters on POSIX")
@pytest.mark.parametrize(
    "rel",
    [
        "x.txt:y.py",
        "graph.py:$DATA.py",
        "codesets/tab.csv:s.csv",
        "a?.py",
        "a*.py",
        "codesets/a|b.csv",
        "a\x01.py",
    ],
)
def test_a_snapshot_refuses_a_name_no_windows_listing_returns(rel: str) -> None:
    """``x.txt:y.py`` names a stream of ``x.txt``, and Win32 refuses at least ``?``, ``*``, ``|``
    and a control character in a name (``snapshot._WINDOWS_REFUSED_CHARS`` says where a listing
    can still return one), so a frame naming one is refused as a backslash or a drive is (vault
    BACKLOG #5323 item B)."""
    with pytest.raises(ValueError, match="is not a plain relative path"):
        ConfigSnapshot(directory=Path("cfg"), files={rel: b""})


@pytest.mark.skipif(os.name != "nt", reason="the refusal it controls for is Windows only")
@pytest.mark.parametrize("rel", ["x.py", "a b.py", "NUL.py", "a~1.py", "codesets/a-b.csv"])
def test_a_snapshot_holds_a_windows_name_win32_allows(rel: str) -> None:
    """The negative control: a name Win32 lets a file have is held, a reserved device name
    included, since Windows 11 lists a file so named."""
    assert rel in ConfigSnapshot(directory=Path("cfg"), files={rel: b""}).files


def _refuse_tilde(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make the frame check refuse a ``~`` in a part, on every platform, standing in for a name a
    Windows listing returns from outside Win32 (``x.txt:y.py`` made in the NTFS POSIX namespace),
    which no test can create."""
    plain = snapshot_module._plain_name
    monkeypatch.setattr(
        snapshot_module, "_plain_name", lambda part: "~" not in part and plain(part)
    )


def test_a_listed_name_the_frame_check_refuses_is_unreadable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A listed name the frame check refuses is a fault in reading a file the load would run, as
    an unreadable file is: a lax read records it, a strict one raises ``OSError``, and a load
    refuses with ``WiringError``. It escaped all three as a bare ValueError (vault BACKLOG #5323)."""
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    (cfg / "graph.py").write_text(_graph("V1"), encoding="utf-8")
    (cfg / "a~b.py").write_text("X = 1\n", encoding="utf-8")
    _refuse_tilde(monkeypatch)
    with caplog.at_level(logging.WARNING, logger="messagefoundry.config.snapshot"):
        lax = read_config_snapshot(cfg, strict=False)
    assert lax.unreadable_loaded == ("a~b.py",)
    assert lax.modules == ("graph.py",)
    assert any("a~b.py" in r.getMessage() and "rename" in r.getMessage() for r in caplog.records)
    with pytest.raises(OSError) as raised:
        read_config_snapshot(cfg, strict=True)
    assert raised.value.errno == errno.EINVAL
    assert "a~b.py" in str(raised.value.filename)
    with pytest.raises(WiringError, match="could not read a~b.py; rename") as refused:
        load_config(cfg)
    assert "permissions" not in str(refused.value)
    assert validate_config(cfg)[0].message.startswith("could not read a~b.py; rename")


def test_refusal_text_escapes_a_refused_name_and_names_its_cause(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A listed name can hold any character, so the refusal escapes it rather than carrying a
    line break or a terminal control into a log or a diagnostic, and it names the cause: a name
    to rename, with the permissions hint only for an entry that is a read fault."""
    _refuse_tilde(monkeypatch)
    text = snapshot_module.unreadable_text(["a~\x1b[2J\r\nFAKE.py"])
    assert "\x1b" not in text and "\r" not in text and "\n" not in text
    assert "rename" in text and "permissions" not in text
    mixed = snapshot_module.unreadable_text(["a~b.py", "graph.py"])
    assert "rename" in mixed and "permissions" in mixed
    assert snapshot_module.unreadable_text(["graph.py"], permissions_hint=False) == (
        "could not read graph.py"
    )


@pytest.mark.skipif(os.name == "nt", reason="Windows refuses a colon in a file name")
def test_a_posix_module_named_with_a_colon_loads(tmp_path: Path) -> None:
    """The Windows refusal is Windows only: on POSIX a colon is an ordinary character, so a module
    so named loads rather than escaping the load as a bare ValueError."""
    (tmp_path / "a:graph.py").write_text(_graph("V1"), encoding="utf-8")
    registry = load_config(tmp_path)
    assert _ran(registry) == "V1"
    assert registry.config_snapshot is not None
    assert registry.config_snapshot.modules == ("a:graph.py",)


def test_modules_run_in_the_order_the_directory_listing_gave(tmp_path: Path) -> None:
    """Path order, as the loader globbed it: without case on Windows, so a bundle's load order and
    the file a duplicate-name refusal names stay as they were."""
    names = ["A_feed.py", "a2.py", "b_feed.py", "Router.py"]
    for name in names:
        (tmp_path / name).write_text("X = 1\n", encoding="utf-8")
    snapshot = read_config_snapshot(tmp_path, strict=True)
    assert snapshot.modules == tuple(p.name for p in config_py_files(tmp_path))
    assert snapshot.modules == tuple(sorted(names, key=PurePath))


def test_a_worker_sent_the_engines_tables_is_not_sent_their_files(tmp_path: Path) -> None:
    """One boot frame carries each table once: the engine's parsed tables when it publishes any,
    so the frame's 64 MiB cap admits as many tables under ``subprocess`` as under ``off``. The
    worker's load publishes them before any module runs, so a top-level capture resolves."""
    (tmp_path / "graph.py").write_text(
        _graph("V1") + '\nfrom messagefoundry import code_set\nDIETS = code_set("diets")\n',
        encoding="utf-8",
    )
    (tmp_path / "codesets").mkdir()
    (tmp_path / "codesets" / "diets.csv").write_text("k,v\na,b\n", encoding="utf-8")
    registry = load_config(tmp_path)
    snapshot = registry.config_snapshot
    assert snapshot is not None and "codesets/diets.csv" in snapshot.files
    published = codec.decode_boot(
        codec.encode_boot(
            snapshot=snapshot, forbidden=(), mem_mb=None, code_sets=registry.code_sets
        )
    )
    assert set(published.snapshot.files) == {"graph.py"}
    assert published.code_sets is not None
    worker = load_snapshot(published.snapshot, code_sets=published.code_sets)
    assert worker.code_sets["diets"]["a"] == "b"
    assert worker.code_digest == registry.code_digest
    # Control: with no tables published, the files go instead, and the worker parses them.
    unpublished = codec.decode_boot(
        codec.encode_boot(snapshot=snapshot, forbidden=(), mem_mb=None, code_sets=None)
    )
    assert "codesets/diets.csv" in unpublished.snapshot.files
    assert load_snapshot(unpublished.snapshot).code_sets["diets"]["a"] == "b"


def test_a_session_that_cannot_read_its_snapshot_starts_no_worker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A session given no snapshot reads its directory before the child is started, so a read
    that fails leaves no child, job handle or drain thread behind."""

    def no_child(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("a worker was started")

    monkeypatch.setattr(subprocess, "Popen", no_child)
    session = SandboxSession(
        SandboxPolicy(mode=SandboxMode.SUBPROCESS, wall_seconds=30.0),
        inbound="IB_SNAP",
        config_dir=tmp_path / "missing",
        env=None,
        graph=None,
    )
    try:
        with pytest.raises(SandboxError, match="failed to bootstrap"):
            session._spawn()
        assert session._proc is None
    finally:
        session.close()


def test_a_load_failure_reads_its_line_from_the_bytes_that_ran(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The diagnostic names an identifier only when the line spells it, and that line comes from
    the snapshot: the file may hold other bytes by now, and a worker reads no file."""
    (tmp_path / "graph.py").write_text("X = undefined_marker_name\n", encoding="utf-8")

    def no_file(*_args: object, **_kwargs: object) -> object:
        raise OSError("the directory was read")

    monkeypatch.setattr(tokenize, "open", no_file)
    with pytest.raises(WiringError, match="naming 'undefined_marker_name'"):
        load_config(tmp_path)


# --- the points the row folds in -------------------------------------------------------------------

#: Spellings of a code-set table the loader reads (vault BACKLOG #5323), one table each.
_LOADED_SPELLINGS = ("X.CSV", "X.Csv", "x.cSv", "X.TOML", "x.Toml")
#: Names in ``codesets/`` that look like a table and are not read, so not hashed either. No two
#: differ only in case, so they can share one folder on a case-insensitive file system.
_NEAR_MISSES = ("notes.txt", "x.csv.bak", "xcsv", "x.TSV", "x.policy")


def test_a_code_set_spelled_in_upper_case_is_hashed_as_it_loads(tmp_path: Path) -> None:
    """``codesets/*.csv`` was a case-sensitive glob on POSIX, while the loader matches the suffix
    in lower case, so ``x.CSV`` loaded unhashed on Linux. Only a POSIX run discriminates: a
    Windows glob already matched it."""
    (tmp_path / "graph.py").write_text(_graph("V1"), encoding="utf-8")
    (tmp_path / "codesets").mkdir()
    table = tmp_path / "codesets" / "diets.CSV"
    table.write_text("k,v\na,b\n", encoding="utf-8")
    assert "diets" in load_config(tmp_path).code_sets
    before = config_fingerprint(tmp_path)
    table.write_text("k,v\na,c\n", encoding="utf-8")
    assert config_fingerprint(tmp_path) != before
    assert "codesets/diets.CSV" in read_config_snapshot(tmp_path, strict=True).files


@pytest.mark.parametrize("strict", [False, True], ids=["observational", "strict"])
@pytest.mark.parametrize("name", _LOADED_SPELLINGS)
def test_every_code_set_spelling_the_loader_reads_is_in_the_digest(
    tmp_path: Path, name: str, strict: bool
) -> None:
    """Vault BACKLOG #5323: the digest, the strict one a dual-control reload binds included, covers
    each code-set table the loader reads, whatever case its suffix is spelled in. As the test
    above says, only a POSIX run discriminates a case-sensitive glob here; the next test pins the
    rule itself, on any platform."""
    (tmp_path / "graph.py").write_text(_graph("V1"), encoding="utf-8")
    (tmp_path / "codesets").mkdir()
    table = tmp_path / "codesets" / name
    body = "k,v\na,{}\n" if name.lower().endswith(".csv") else 'a = "{}"\n'
    table.write_text(body.format("b"), encoding="utf-8")
    assert Path(name).stem in load_config(tmp_path).code_sets
    assert f"codesets/{name}" in read_config_snapshot(tmp_path, strict=strict).files
    before = config_fingerprint(tmp_path, strict=strict)
    table.write_text(body.format("c"), encoding="utf-8")
    assert config_fingerprint(tmp_path, strict=strict) != before


def test_the_snapshot_selects_code_sets_by_the_loader_s_own_rule(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Vault BACKLOG #5323, on any platform: the snapshot asks
    :func:`~messagefoundry.config.code_sets.is_code_set_name` about every name in ``codesets/``
    and keeps exactly the ones it accepts. A selection by the platform's own case rule, such as
    the ``codesets/*.csv`` glob that was case-sensitive only on POSIX, would not consult it, and
    the rule itself folds the suffix to lower case without asking the platform."""
    (tmp_path / "codesets").mkdir()
    names = ["X.CSV", "x.Toml", *_NEAR_MISSES, "keep.txt"]
    for name in names:
        (tmp_path / "codesets" / name).write_text("k,v\na,b\n", encoding="utf-8")
    asked: list[str] = []

    def rule(name: str) -> bool:
        asked.append(name)
        return name == "keep.txt"  # the opposite of the real rule, so obedience is visible

    monkeypatch.setattr(snapshot_module, "is_code_set_name", rule)
    held = read_config_snapshot(tmp_path, strict=True).files
    assert set(asked) >= set(names)
    assert [rel for rel in held if rel.startswith("codesets/")] == ["codesets/keep.txt"]
    monkeypatch.undo()
    # The rule asks no platform: with normcase case-preserving, as on POSIX, it still folds.
    monkeypatch.setattr(os.path, "normcase", posixpath.normcase)
    assert [n for n in names if is_code_set_name(n)] == ["X.CSV", "x.Toml"]


@pytest.mark.parametrize("strict", [False, True], ids=["observational", "strict"])
def test_a_file_the_loader_does_not_read_as_a_code_set_is_not_in_the_digest(
    tmp_path: Path, strict: bool
) -> None:
    """The control for the tests above: the rule is the loader's, not "everything in the folder"."""
    (tmp_path / "graph.py").write_text(_graph("V1"), encoding="utf-8")
    (tmp_path / "codesets").mkdir()
    skipped = [tmp_path / "codesets" / n for n in _NEAR_MISSES]
    for path in skipped:
        path.write_text("k,v\na,b\n", encoding="utf-8")
    assert not load_config(tmp_path).code_sets
    before = config_fingerprint(tmp_path, strict=strict)
    for path in skipped:
        path.write_text("k,v\na,c\n", encoding="utf-8")
    assert config_fingerprint(tmp_path, strict=strict) == before


@pytest.mark.parametrize("name", [*_LOADED_SPELLINGS, *_NEAR_MISSES, "x.policy.toml"])
def test_the_digest_holds_a_code_set_file_exactly_when_the_loader_reads_it(
    tmp_path: Path, name: str
) -> None:
    """Vault BACKLOG #5323: over one name list, the strict snapshot a dual-control reload binds
    holds a lone file in ``codesets/`` if and only if the loader reads it as a table, rather than each
    side being pinned on a sample of its own. A lone ``x.policy.toml`` has no table beside it, so
    it loads as a code set of its own and is hashed. A sidecar beside a table is hashed and read as
    that table's policy, and is not one of the cases here."""
    (tmp_path / "graph.py").write_text(_graph("V1"), encoding="utf-8")
    (tmp_path / "codesets").mkdir()
    body = 'a = "b"\n' if name.lower().endswith(".toml") else "k,v\na,b\n"
    (tmp_path / "codesets" / name).write_text(body, encoding="utf-8")
    loaded = bool(load_config(tmp_path).code_sets)
    hashed = f"codesets/{name}" in read_config_snapshot(tmp_path, strict=True).files
    assert loaded == hashed
    assert loaded == (name not in _NEAR_MISSES)


def test_a_module_linked_in_beside_another_changes_the_digest(tmp_path: Path) -> None:
    """A path that resolves to a file another path names was hashed once, so a ``_`` helper added
    as a link to an existing module released with an unchanged digest (vault BACKLOG #3535 item 2).
    Each path is hashed now. The link sorts after its target on every platform, which is the
    order in which the old fold skipped it; a link sorting first replaced its target's path and
    did change the digest."""
    (tmp_path / "graph.py").write_text(_graph("V1"), encoding="utf-8")
    (tmp_path / "_shared.py").write_text("X = 1\n", encoding="utf-8")
    before = config_fingerprint(tmp_path)
    try:
        os.symlink(tmp_path / "_shared.py", tmp_path / "_shared_copy.py")
    except (OSError, NotImplementedError) as exc:  # Windows without the symlink privilege
        pytest.skip(f"cannot create a symlink here: {exc}")
    assert config_fingerprint(tmp_path) != before


def test_a_load_refuses_a_module_it_cannot_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """It cannot run bytes it does not have. The observational digest names the file instead."""
    (tmp_path / "graph.py").write_text(_graph("V1"), encoding="utf-8")
    real = Path.read_bytes

    def refuse(self: Path) -> bytes:
        if self.name == "graph.py":
            raise PermissionError(13, "Permission denied", str(self))
        return real(self)

    monkeypatch.setattr(Path, "read_bytes", refuse)
    with pytest.raises(WiringError, match="could not read graph.py"):
        load_config(tmp_path)
    assert read_config_snapshot(tmp_path, strict=False).unreadable == ("graph.py",)


def test_an_unreadable_module_named_like_the_tables_folder_still_declares(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``codesets_map.py`` is a module, which can declare connections, not a table in
    ``codesets/``: its read failure explains an empty graph, so no second, derived diagnostic."""
    (tmp_path / "codesets_map.py").write_text(_graph("V1"), encoding="utf-8")
    real = Path.read_bytes

    def refuse(self: Path) -> bytes:
        if self.name == "codesets_map.py":
            raise PermissionError(13, "Permission denied", str(self))
        return real(self)

    monkeypatch.setattr(Path, "read_bytes", refuse)
    messages = [d.message for d in validate_config(tmp_path)]
    assert messages == ["could not read codesets_map.py"]


def test_a_boot_frame_file_that_is_not_ascii_base64_is_a_codec_refusal() -> None:
    """``b64decode`` of a str with a non-ASCII character raises a plain ValueError, not
    binascii.Error; a frame rejection is still the codec's own error."""
    node = {"dir": "cfg", "files": [["graph.py", "éAAA"]]}
    with pytest.raises(codec.SandboxCodecError, match="not base64"):
        codec.dec_snapshot(node, codec._Reader([]))


def test_a_directory_gone_after_its_check_still_answers_as_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A lax read reads a vanished directory as an empty one. A load must refuse it as missing,
    not run an empty graph, or with ``allow_empty`` return one (BACKLOG #3157)."""
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    (cfg / "graph.py").write_text(_graph("V1"), encoding="utf-8")

    def vanishing(directory: Path, *, strict: bool) -> ConfigSnapshot:
        (cfg / "graph.py").unlink()
        cfg.rmdir()
        return read_config_snapshot(directory, strict=strict)

    monkeypatch.setattr(wiring, "read_config_snapshot", vanishing)
    with pytest.raises(ConfigDirMissing):
        load_config(cfg, allow_empty=True)


# --- vault BACKLOG #2596: a reload's value file comes from the snapshot the digest covered -------


def test_a_snapshot_names_the_value_file_bytes_it_read(tmp_path: Path) -> None:
    """``environment_file`` gives the bytes the snapshot read for a file in its own
    ``environments/`` folder, never the file's bytes now, and ``None`` for one that is still not
    there. A file created or removed since is ``OSError``, and a file in any other folder, a
    differently named one under the config directory included, is ``NotInSnapshot``."""
    cfg = tmp_path / "cfg"
    (cfg / "environments").mkdir(parents=True)
    (cfg / "environments" / "dev.toml").write_bytes(b'host = "approved"\n')
    (cfg / "environments" / "gone.toml").write_bytes(b'host = "gone"\n')
    snapshot = read_config_snapshot(cfg, strict=True)
    (cfg / "environments" / "dev.toml").write_bytes(b'host = "edited"\n')
    (cfg / "environments" / "new.toml").write_bytes(b'host = "created"\n')
    (cfg / "environments" / "gone.toml").unlink()

    assert snapshot.environment_file(cfg / "environments" / "dev.toml") == b'host = "approved"\n'
    assert snapshot.environment_file(cfg / "sub" / ".." / "environments" / "absent.toml") is None
    for changed in (cfg / "environments" / "new.toml", cfg / "environments" / "gone.toml"):
        with pytest.raises(OSError):
            snapshot.environment_file(changed)
    for elsewhere in (
        tmp_path / "environments" / "dev.toml",
        cfg / "values" / "dev.toml",
        cfg / "environments" / "sub" / "dev.toml",
    ):
        assert not snapshot.covers_environment_file(elsewhere)
        with pytest.raises(NotInSnapshot):
            snapshot.environment_file(elsewhere)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows names folders and files without case")
def test_a_value_file_spelled_in_another_case_is_covered_on_windows(tmp_path: Path) -> None:
    cfg = tmp_path / "cfg"
    (cfg / "environments").mkdir(parents=True)
    (cfg / "environments" / "dev.toml").write_bytes(b'host = "approved"\n')
    snapshot = read_config_snapshot(cfg, strict=True)
    assert snapshot.environment_file(cfg / "Environments" / "DEV.toml") == b'host = "approved"\n'


@pytest.mark.skipif(sys.platform == "win32", reason="a symlink needs a privilege on Windows")
def test_a_value_file_reached_through_a_linked_folder_is_covered(tmp_path: Path) -> None:
    cfg = tmp_path / "cfg"
    (cfg / "environments").mkdir(parents=True)
    (cfg / "environments" / "dev.toml").write_bytes(b'host = "approved"\n')
    (tmp_path / "alias").symlink_to(cfg, target_is_directory=True)
    snapshot = read_config_snapshot(cfg, strict=True)
    alias = tmp_path / "alias" / "environments" / "dev.toml"
    assert snapshot.environment_file(alias) == b'host = "approved"\n'


def test_a_snapshot_that_could_not_read_a_value_file_names_none_for_it(tmp_path: Path) -> None:
    """A lax snapshot that left a value file, or the folder, out cannot say what was there, so it
    refuses rather than answer that there was no file. Another environment's unreadable file does
    not stop a lookup of one it read."""
    cfg = tmp_path / "cfg"
    (cfg / "environments").mkdir(parents=True)
    (cfg / "environments" / "dev.toml").write_bytes(b'host = "dev"\n')
    for unreadable in (("environments/dev.toml",), ("environments",)):
        snapshot = ConfigSnapshot(directory=cfg, files={}, unreadable=unreadable)
        with pytest.raises(OSError):
            snapshot.environment_file(cfg / "environments" / "dev.toml")
    other = ConfigSnapshot(
        directory=cfg,
        files={"environments/dev.toml": b'host = "dev"\n'},
        unreadable=("environments/prod.toml",),
    )
    assert other.environment_file(cfg / "environments" / "dev.toml") == b'host = "dev"\n'


def test_an_unlisted_config_directory_covers_its_environments_folder_but_not_the_value_file(
    tmp_path: Path,
) -> None:
    """Vault BACKLOG #5120 step 2. A snapshot that could not list the config directory itself
    (``.`` unreadable) cannot say what its ``environments`` folder held. Before, a lookup there
    answered no file. Defence in depth: the shipped reload reads strictly and never hands this
    lookup a lax snapshot, so a constructed one stands in."""
    cfg = tmp_path / "cfg"
    (cfg / "environments").mkdir(parents=True)
    in_folder = cfg / "environments" / "dev.toml"  # absent, as an unlisted folder can look
    held = tmp_path / "values" / "dev.toml"
    held.parent.mkdir()
    held.write_bytes(b'host = "held"\n')
    # The control: with nothing unreadable, the same lookup answers no file.
    assert ConfigSnapshot(directory=cfg, files={}).environment_file(in_folder) is None
    snapshot = ConfigSnapshot(
        directory=cfg,
        files={"@value-file/dev.toml": b'host = "held"\n'},
        unreadable=(".",),
        value_file=held,
    )
    with pytest.raises(OSError, match="could not read this value file"):
        snapshot.environment_file(in_folder)
    # The value file is read by its own path wherever it sits, so "." says nothing about it.
    assert snapshot.environment_file(held) == b'host = "held"\n'


def test_serve_s_value_reader_parses_the_snapshot_or_answers_none(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``serve``'s provider parses a value file the snapshot covers from the snapshot's bytes. For a
    value file outside the config directory it answers ``None``, so the engine reads the disk."""
    from messagefoundry.__main__ import _environment_values_reader
    from messagefoundry.config.environments import SnapshotEnvValuesProvider

    monkeypatch.setattr(
        "messagefoundry.config.wiring.assert_trusted_start_paths", lambda *_a, **_k: None
    )
    cfg = tmp_path / "cfg"
    (cfg / "environments").mkdir(parents=True)
    (cfg / "environments" / "dev.toml").write_bytes(b'HOST = "approved"\n')
    snapshot = read_config_snapshot(cfg, strict=True)
    (cfg / "environments" / "dev.toml").write_bytes(b'HOST = "edited"\n')

    inside = _environment_values_reader(base_dir=cfg, dir_name="environments", environment="dev")
    assert isinstance(inside, SnapshotEnvValuesProvider)
    assert inside.from_snapshot(snapshot) == {"host": "approved"}
    assert inside() == {"host": "edited"}  # the control: a start reads the disk

    (tmp_path / "environments").mkdir()
    (tmp_path / "environments" / "dev.toml").write_bytes(b'HOST = "outside"\n')
    outside = _environment_values_reader(
        base_dir=tmp_path, dir_name="environments", environment="dev"
    )
    assert outside.from_snapshot(snapshot) is None
    assert outside() == {"host": "outside"}


# --- vault BACKLOG #3535: a share Windows cannot reach is a fault, not a missing path ------------


def _lost_share(
    monkeypatch: pytest.MonkeyPatch,
    path: Path,
    *,
    winerror: int = 53,
    after: int = 0,
    answers_is_dir: bool = False,
) -> None:
    """Make every listing of ``path`` past the first ``after`` raise :func:`_share_fault`, and
    ``Path.is_dir`` of it answer ``False``, as both do for a real share that cannot be reached
    (measured on ``\\\\127.0.0.1\\nosuchshare``). ``answers_is_dir`` leaves ``is_dir`` alone, for a
    share lost between the two calls."""
    real_scandir, real_is_dir = os.scandir, Path.is_dir
    listings = 0

    def scandir(target: Any) -> Any:
        nonlocal listings
        if Path(target) == path:
            listings += 1
            if listings > after:
                raise _share_fault(winerror)
        return real_scandir(target)

    def is_dir(self: Path, **kwargs: Any) -> bool:
        return self != path and real_is_dir(self, **kwargs)

    monkeypatch.setattr(os, "scandir", scandir)
    if not answers_is_dir:
        monkeypatch.setattr(Path, "is_dir", is_dir)


def _config(directory: Path) -> Path:
    """A config directory holding one module, one code set and one value file."""
    (directory / "codesets").mkdir(parents=True)
    (directory / "environments").mkdir()
    (directory / "graph.py").write_text(_graph("V1"), encoding="utf-8")
    (directory / "codesets" / "diets.csv").write_text("key,value\na,b\n", encoding="utf-8")
    (directory / "environments" / "dev.toml").write_bytes(b'host = "dev"\n')
    return directory


@pytest.mark.parametrize("winerror", [53, 67])
def test_a_share_fault_is_not_a_missing_directory(winerror: int) -> None:
    assert not is_missing_directory(_share_fault(winerror))
    assert is_missing_directory(FileNotFoundError(2, "no such file"))  # the control


@pytest.mark.skipif(sys.platform != "win32", reason="only Windows maps these codes")
@pytest.mark.parametrize("winerror", [2, 3, 15])
def test_the_other_windows_errors_python_maps_to_not_found_stay_missing(winerror: int) -> None:
    fault = _share_fault(winerror)
    assert isinstance(fault, FileNotFoundError) and is_missing_directory(fault)


@pytest.mark.parametrize("winerror", [53, 67])
@pytest.mark.parametrize("folder", [".", "codesets", "environments"])
def test_a_strict_read_refuses_a_lost_share_rather_than_read_it_as_empty(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, folder: str, winerror: int
) -> None:
    """A digest that gates a load must not go on without the folder. Nor is the base a missing
    directory: only that is ``ConfigDirMissing``, which a reload answers as ``not_found``."""
    cfg = _config(tmp_path / "cfg")
    _lost_share(monkeypatch, cfg / folder, winerror=winerror)
    with pytest.raises(OSError) as refused:
        read_config_snapshot(cfg, strict=True)
    assert not isinstance(refused.value, ConfigDirMissing)


@pytest.mark.parametrize("after", [0, 1], ids=["first-listing", "second-listing"])
@pytest.mark.parametrize("folder", [".", "codesets", "environments"])
def test_a_lax_read_names_a_folder_on_a_lost_share(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, folder: str, after: int
) -> None:
    cfg = _config(tmp_path / "cfg")
    _lost_share(monkeypatch, cfg / folder, after=after)
    assert read_config_snapshot(cfg, strict=False).unreadable == (folder,)


@pytest.mark.parametrize("folder", [".", "codesets", "environments"])
def test_a_share_lost_after_the_first_listing_refuses_a_strict_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, folder: str
) -> None:
    """The base's own second listing included, where a glob would raise nothing, and the modules
    would drop out of a digest that gates."""
    cfg = _config(tmp_path / "cfg")
    _lost_share(monkeypatch, cfg / folder, after=1)
    with pytest.raises(OSError):
        read_config_snapshot(cfg, strict=True)


@pytest.mark.parametrize("winerror", [53, 67])
def test_a_module_whose_stat_meets_a_lost_share_is_not_dropped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, winerror: int
) -> None:
    """A stat raising the mapped error read as a file that is gone, so a strict read left the module
    out and raised nothing."""
    cfg = _config(tmp_path / "cfg")
    real = Path.stat

    def stat(self: Path, **kwargs: Any) -> os.stat_result:
        if self.name == "graph.py":
            raise _share_fault(winerror)
        return real(self, **kwargs)

    monkeypatch.setattr(Path, "stat", stat)
    with pytest.raises(OSError):
        read_config_snapshot(cfg, strict=True)
    snapshot = read_config_snapshot(cfg, strict=False)
    assert snapshot.unreadable == ("graph.py",) and "graph.py" not in snapshot.files


def test_a_module_whose_read_meets_a_lost_share_is_not_dropped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``open`` carries no Windows error (measured on ``\\\\127.0.0.1\\nosuchshare``), so a share
    lost after the stat fails as a plain file-not-found; the second stat tells it from a file
    removed since, which is ``test_a_file_removed_mid_digest_is_gone_not_unreadable``."""
    cfg = _config(tmp_path / "cfg")
    real_stat, real_read = Path.stat, Path.read_bytes
    lost = False

    def stat(self: Path, **kwargs: Any) -> os.stat_result:
        if self.name == "graph.py" and lost:
            raise _share_fault(67)
        return real_stat(self, **kwargs)

    def read_bytes(self: Path) -> bytes:
        nonlocal lost
        if self.name == "graph.py":
            lost = True
            raise FileNotFoundError(2, "No such file", str(self))
        return real_read(self)

    monkeypatch.setattr(Path, "stat", stat)
    monkeypatch.setattr(Path, "read_bytes", read_bytes)
    assert read_config_snapshot(cfg, strict=False).unreadable == ("graph.py",)


def test_a_load_refuses_a_code_set_folder_on_a_lost_share(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """It loaded without its tables before, and a graph that asks for one fails only at run time."""
    cfg = _config(tmp_path / "cfg")
    _lost_share(monkeypatch, cfg / "codesets")
    with pytest.raises(WiringError, match="could not read codesets") as refused:
        load_config(cfg)
    # A folder in the directory, not the directory itself: a config to fix, as it always was.
    assert not isinstance(refused.value, ConfigDirUnlistable)


def test_validate_config_reports_a_code_set_folder_on_a_lost_share(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = _config(tmp_path / "cfg")
    _lost_share(monkeypatch, cfg / "codesets")
    assert "could not read codesets" in [d.message for d in validate_config(cfg)]


def test_a_load_goes_on_past_a_value_folder_on_a_lost_share_and_the_digest_says_so(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A config load reads no file in ``environments/``, so this folder alone refuses no load. A
    value provider reads that folder itself, and is not what this pins. The digest is partial, so
    it compares only with a digest that left out the same folder."""
    cfg = _config(tmp_path / "cfg")
    whole = digest_coverage(config_fingerprint_detail(cfg))
    _lost_share(monkeypatch, cfg / "environments")
    assert load_config(cfg).config_snapshot is not None
    detail = config_fingerprint_detail(cfg)
    assert detail[UNREADABLE_FILES_KEY] == ["environments"]
    partial = digest_coverage(detail)
    assert whole is not None and whole[1] == ()
    assert partial is not None and partial[1] == ("environments",)


@pytest.mark.parametrize(
    "after", [1, 2], ids=["lost-before-the-trust-check", "lost-before-the-read"]
)
def test_a_load_refuses_a_base_directory_on_a_lost_share_rather_than_run_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, after: int
) -> None:
    """The first check lists it, and it still answers ``is_dir``, so only a later listing can
    refuse: the trust check's (vault BACKLOG #5117), or past that the read's. It read as an empty
    bundle before, and with ``allow_empty`` that returned an empty graph. Either way the refusal is
    :class:`ConfigDirUnlistable`, which a reload audits as ``unreadable``: the trust check's
    listing fault is judged again, and it read as a source the check could not vet, audited
    ``invalid_config`` (vault BACKLOG #5248 item 4)."""
    cfg = _config(tmp_path / "cfg")
    _lost_share(monkeypatch, cfg, answers_is_dir=True, after=after)
    with pytest.raises(ConfigDirUnlistable, match=r"could not read \."):
        load_config(cfg, allow_empty=True)


def test_a_directory_that_lists_but_is_not_a_directory_to_is_dir_runs_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``is_dir`` and the listing disagree about such a directory, so it must not reach the load
    that runs its modules. ``_lost_share`` with every listing allowed is that case."""
    cfg = _config(tmp_path / "cfg")
    ran = tmp_path / "ran.txt"
    (cfg / "graph.py").write_text(f"open({str(ran)!r}, 'w').close()\n", encoding="utf-8")
    _lost_share(monkeypatch, cfg, after=sys.maxsize)
    with pytest.raises(WiringError, match=r"could not read \."):
        load_config(cfg, allow_empty=True)
    with pytest.raises(OSError) as refused:
        read_trusted_snapshot(cfg, strict=True)
    assert not isinstance(refused.value, ConfigDirMissing)
    assert "could not read ." in validate_config(cfg, allow_empty=True)[0].message
    assert not ran.exists()


def test_validate_config_reports_a_trust_check_that_cannot_list_a_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """It returns every problem and raises none, and the check's walk raises what it cannot list."""
    cfg = _config(tmp_path / "cfg")

    def unlistable(directory: Path, **_: Any) -> tuple[list[Path], list[Path]]:
        raise PermissionError(13, "Permission denied", str(directory))

    monkeypatch.setattr(wiring, "_config_source_trust_lists", unlistable)
    [diagnostic] = validate_config(cfg, allow_empty=True)
    assert "Permission denied" in diagnostic.message


def test_a_trust_check_that_cannot_list_a_folder_refuses_a_load(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A raw error here is no reload refusal, so a reload would answer 500 as a fault. A strict read
    raises it, which its caller reports as a digest it could not take."""
    cfg = _config(tmp_path / "cfg")

    def unlistable(directory: Path, **_: Any) -> tuple[list[Path], list[Path]]:
        raise PermissionError(13, "Permission denied", str(directory))

    monkeypatch.setattr(wiring, "_config_source_trust_lists", unlistable)
    with pytest.raises(WiringError, match="could not vet it"):
        load_config(cfg, allow_empty=True)
    with pytest.raises(PermissionError):
        read_trusted_snapshot(cfg, strict=True)


def test_a_name_listing_refuses_outright_is_logged(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level("WARNING", logger=wiring.__name__), pytest.raises(ConfigDirMissing):
        load_config(tmp_path / "embedded\0nul", allow_empty=True)
    assert "cannot be opened" in caplog.text


def test_a_lax_load_of_a_base_lost_after_its_check_keeps_the_fault_the_read_recorded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``Path.is_dir`` answers ``False`` for a lost share, so judging the base by it threw away the
    ``.`` the read had just recorded and called the share a missing directory."""
    cfg = _config(tmp_path / "cfg")

    def losing(directory: Path, *, strict: bool) -> ConfigSnapshot:
        _lost_share(monkeypatch, cfg)
        return read_config_snapshot(directory, strict=strict)

    monkeypatch.setattr(wiring, "read_config_snapshot", losing)
    with pytest.raises(WiringError, match=r"could not read \."):
        load_config(cfg, allow_empty=True)


def test_a_lax_load_of_a_base_lost_after_an_empty_read_is_not_a_missing_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The read recorded nothing here, so only the check after it can tell this from a directory
    moved away."""
    cfg = tmp_path / "cfg"
    cfg.mkdir()

    def losing(directory: Path, *, strict: bool) -> ConfigSnapshot:
        snapshot = read_config_snapshot(directory, strict=strict)
        _lost_share(monkeypatch, cfg)
        return snapshot

    monkeypatch.setattr(wiring, "read_config_snapshot", losing)
    with pytest.raises(WiringError, match=r"could not read \."):
        load_config(cfg, allow_empty=True)


def test_a_base_gone_behind_a_value_folder_fault_still_answers_as_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A folder no load reads refuses no load, so the empty read still gets its check of the base."""
    cfg = tmp_path / "cfg"
    cfg.mkdir()

    def vanishing(directory: Path, *, strict: bool) -> ConfigSnapshot:
        cfg.rmdir()
        return ConfigSnapshot(directory=directory, files={}, unreadable=("environments",))

    monkeypatch.setattr(wiring, "read_config_snapshot", vanishing)
    with pytest.raises(ConfigDirMissing):
        load_config(cfg, allow_empty=True)


@pytest.mark.parametrize("winerror", [53, 67])
def test_a_base_on_a_lost_share_at_the_first_check_is_a_fault(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, winerror: int
) -> None:
    """The check before the trust check: a load refuses it, a strict read raises the fault, and a
    report names a read that failed. None of them calls it a missing directory."""
    cfg = _config(tmp_path / "cfg")
    _lost_share(monkeypatch, cfg, winerror=winerror)
    with pytest.raises(ConfigDirUnlistable, match=r"could not read \."):
        load_config(cfg, allow_empty=True)
    with pytest.raises(OSError) as refused:
        read_trusted_snapshot(cfg, strict=True)
    assert not isinstance(refused.value, ConfigDirMissing)
    [diagnostic] = validate_config(cfg, allow_empty=True)
    assert "could not read ." in diagnostic.message and "not found" not in diagnostic.message


@pytest.mark.skipif(sys.platform != "win32", reason="a UNC path means nothing on POSIX")
def test_a_share_windows_really_cannot_reach_is_a_fault() -> None:
    """The same answers from the operating system itself, with no double. Skipped where this
    host's redirector does not answer the two errors, since the path then proves nothing."""
    share = UNREACHABLE_SHARE
    with pytest.raises(OSError) as listing:
        os.scandir(share)
    if getattr(listing.value, "winerror", None) not in (53, 67):
        pytest.skip(f"this host answers {listing.value!r}")
    with pytest.raises(WiringError, match=r"could not read \."):
        load_config(share, allow_empty=True)
    with pytest.raises(OSError) as refused:
        read_trusted_snapshot(share, strict=True)
    assert not isinstance(refused.value, ConfigDirMissing)
    assert "could not read ." in validate_config(share, allow_empty=True)[0].message


@pytest.mark.parametrize(
    "name", ["gone", "a-file", "embedded\0nul"], ids=["absent", "a-file", "embedded-nul"]
)
def test_a_directory_really_missing_still_answers_as_missing(tmp_path: Path, name: str) -> None:
    """The listing that replaced ``Path.is_dir`` keeps its answer for these, a name ``os.scandir``
    refuses with ``ValueError`` included. A reserved Windows device name such as ``NUL`` is not one
    of them: its listing raises an error ``is_missing_directory`` does not class as missing."""
    (tmp_path / "a-file").write_text("", encoding="utf-8")
    target = tmp_path / name
    message = re.escape(f"config directory not found: {target}")
    with pytest.raises(ConfigDirMissing, match=message):
        load_config(target, allow_empty=True)
    with pytest.raises(ConfigDirMissing, match=message):
        read_trusted_snapshot(target, strict=True)
    assert [(d.message, d.file) for d in validate_config(target, allow_empty=True)] == [
        (f"config directory not found: {target}", str(target))
    ]


def test_the_code_digest_of_a_base_directory_on_a_lost_share_is_none(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Not the digest of no modules, which a sandbox worker's own digest could then be held to."""
    cfg = _config(tmp_path / "cfg")
    assert wiring.config_code_digest(cfg) is not None  # the control
    _lost_share(monkeypatch, cfg)
    assert wiring.config_code_digest(cfg) is None


@pytest.mark.parametrize("winerror", [53, 67])
def test_the_engine_refuses_a_reload_target_on_a_lost_share_as_unreadable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, winerror: int
) -> None:
    """``ConfigDirUnreadable``, which a reload route answers as 422 ``unreadable``. It answered
    404 ``not_found``, as if nothing were there."""
    cfg = _config(tmp_path / "cfg")
    engine = cast(Engine, SimpleNamespace(_resolve_reload_target=Path))
    _lost_share(monkeypatch, cfg, winerror=winerror)
    with pytest.raises(ConfigDirUnreadable):
        Engine._existing_reload_target_blocking(engine, cfg)


@pytest.mark.parametrize("folder", [".", "codesets", "environments"])
def test_the_engine_takes_no_gating_digest_of_a_bundle_on_a_lost_share(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, folder: str
) -> None:
    """Both of the engine's strict reads answer ``None``, which a release refuses as
    ``digest_unavailable``. Before, each went on without the folder."""
    cfg = _config(tmp_path / "cfg")
    assert Engine._content_snapshot_blocking(cfg) is not None  # the control
    assert Engine._reload_snapshot_blocking(cfg) is not None  # the control
    _lost_share(monkeypatch, cfg / folder)
    assert Engine._content_snapshot_blocking(cfg) is None
    assert Engine._reload_snapshot_blocking(cfg) is None


# --- vault BACKLOG #5117: the trust check's listing raises what it cannot list --------------------


def test_the_glob_this_replaced_swallows_a_listing_fault(tmp_path: Path) -> None:
    """The premise, measured: a ``Path.glob`` of a folder that cannot be listed answers ``[]``
    with nothing raised, the same answer as an empty folder."""
    with unlistable_dir(tmp_path) as folder:
        assert list(folder.glob("*.py")) == []


def test_config_py_files_raises_on_a_real_folder_it_cannot_list(tmp_path: Path) -> None:
    with unlistable_dir(tmp_path) as folder, pytest.raises(OSError) as refused:
        config_py_files(folder)
    # What the lint legs and the load tell a fault from a missing directory by.
    assert not is_missing_directory(refused.value)


def test_a_config_dir_moved_away_before_the_trust_check_is_still_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The trust check now lists the directory itself, so it is the first to meet one moved away
    after the load's own check. It answers missing as that check would, which a reload maps to
    not_found (BACKLOG #3157), rather than a refusal or a digest it could not take."""
    cfg = _config(tmp_path / "cfg")
    real = wiring._require_config_dir

    def then_moved(directory: Path, *, strict: bool) -> None:
        real(directory, strict=strict)
        if directory.exists():
            directory.rename(tmp_path / "moved")

    monkeypatch.setattr(wiring, "_require_config_dir", then_moved)
    with pytest.raises(ConfigDirMissing):
        read_trusted_snapshot(cfg, strict=False)
    (tmp_path / "moved").rename(cfg)
    with pytest.raises(ConfigDirMissing):
        read_trusted_snapshot(cfg, strict=True)


def test_config_py_files_raises_on_a_missing_directory(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        config_py_files(tmp_path / "absent")


def test_config_py_files_keeps_the_dot_and_case_rules(tmp_path: Path) -> None:
    """The listing changed and the rule did not: the old glob-and-filter answer, on each
    platform, is the control (vault BACKLOG #2781 for the dot rule)."""
    for name in ("b.py", "_helpers.py", ".IB_OLD.py", "._a.py", "UPPER.PY", "notes.txt"):
        (tmp_path / name).write_text("X = 1\n", encoding="utf-8")
    (tmp_path / "pkg.py").mkdir()  # a folder the glob matched too
    old = sorted(p for p in tmp_path.glob("*.py") if not p.name.startswith("."))
    assert config_py_files(tmp_path) == old
    assert tmp_path / "b.py" in old and tmp_path / ".IB_OLD.py" not in old  # the control


def test_the_trust_check_refuses_a_folder_it_cannot_list(tmp_path: Path) -> None:
    """It returned with nothing vetted: on Windows ``is_dir`` answers ``False`` for the share and
    the check stopped there, and on POSIX the glob listed no module, so only the folder was
    vetted while a load would list and run what is in it."""
    with unlistable_dir(tmp_path) as folder, pytest.raises(OSError):
        wiring._assert_safe_config_source(folder)


def test_the_trust_check_refuses_a_folder_listed_by_nothing_but_itself(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With the load's own directory check passed, a folder lost before the trust check lists it
    refuses the load rather than vetting nothing."""
    cfg = _config(tmp_path / "cfg")
    monkeypatch.setattr(wiring, "_require_config_dir", lambda directory, *, strict: None)
    _lost_share(monkeypatch, cfg)
    with pytest.raises(WiringError, match="could not vet it"):
        load_config(cfg, allow_empty=True)
    with pytest.raises(OSError):
        read_trusted_snapshot(cfg, strict=True)
