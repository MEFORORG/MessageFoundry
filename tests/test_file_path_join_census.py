# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""File-path join census: the places the code builds a file path, in the shapes listed below, each
graded with a written reason and derived from the code, so a new site of those shapes fails the
build until graded.

A file path should come from internally generated or trusted data, or a supplied name should pass a
named guard before it is joined. This module grades each join it can see, with its command and its
positive control, and fails when a join of those shapes appears, goes, or changes count in a graded
function (BACKLOG #1130). It is a drift check, not a proof: see *Not derived* below.

**The command.** :func:`derived_python_sites` walks the AST of every ``.py`` file under
:data:`PY_ROOTS`. A site is any of these:

1. a ``/`` division whose two sides are not number literals and where one side is path-shaped (a
   string literal, an f-string, a call such as ``Path(...)`` or ``.resolve()``, or a name holding a
   path word such as ``dir``, ``root`` or ``name``, split on underscores);
2. a call to ``os.path.join``, ``posixpath.join`` or ``ntpath.join``, or a join on ``os.sep`` or
   either module's ``sep``;
3. a call to ``.joinpath(...)``, ``.with_name(...)`` or ``.with_stem(...)``;
4. ``Path(...)`` (or a pure-path class) given two or more arguments or a ``*parts``, or given an
   f-string or a ``+`` concatenation, and ``open(...)`` given an f-string or a ``+`` concatenation;
5. an augmented ``p /= name`` that would match shape 1.

Sites are counted per enclosing function, keyed ``<file>::<qualname>``. :data:`SITES` must equal
the derived map exactly, counts included, so a new join in a graded function fails too. Line numbers
are not keys, so moving code does not churn the table. :func:`derived_ide_sites` counts
``path.join`` and ``path.resolve`` (``path.posix`` and ``path.win32`` too) and ``.joinPath`` per
file under ``ide/src/`` (tests excluded, comments stripped), and :func:`derived_script_sites`
counts ``Join-Path`` and ``[IO.Path]::Combine`` per operator-run script.

**The positive control.** :func:`test_the_walker_finds_every_shape_and_skips_arithmetic` plants each
shape and some arithmetic in a source string. The planted-omission tests prove the comparison names
a missing or a stale row. When this landed (2026-10-09), a negative control listed every ``/`` the
walker skipped as not path-shaped, and every one was arithmetic. Re-run that listing after widening
or narrowing the path words; :data:`SITES` itself is the current count.

**What it walks.** The engine, the web console, the toolkit and the harness (:data:`PY_ROOTS`), the
IDE extension, and the operator-run scripts (every ``.ps1`` directly under ``scripts/service/``:
owner ruling R3 of 2026-10-02 puts the directory in scope, and R1 of 2026-10-05 puts
``measure-store-access.ps1`` in, replacing a reading of R3 that left it out). ``tee/``, the separately run relay, is left out by owner decision.

**Grades.** Each site gets one:

- ``internal``: the name joined is a code literal, an install or package location, a value the code
  generates itself (a uuid, a token, a pid, a counter, a timestamp, a fixed enum), or a name read
  back from listing a directory the code chose itself (an install, its own staging directory). The
  directory it joins onto may be the code's own or one the operator configured.
- ``operator``: the name joined comes from the operator, through configuration, a CLI argument, an
  environment variable, or a file in (or a listing of) the operator's own config directory or
  workspace. The operator can already name any path on the host, so the join grants nothing new.
- ``guarded``: a part another party chooses (a partner server, a message, an archive, an export)
  passes the named guard before the join. The row names that guard. For Python the test checks it
  is still defined where it says, and, where the row says the unit calls it itself, that the call is
  still there. For TypeScript the guard is a fragment of code that must still be present.
- ``reviewed``: the path is built only to compare or test for existence, and nothing is opened,
  read, written, moved or deleted through it.

**Not derived, so not proved here:** at least a join spelled as string concatenation (``d + "/" +
n``) or an f-string that is not passed straight to ``Path`` or ``open``, a ``/`` whose operands carry
no path word, a literal ``"/".join`` (display text everywhere in this code), a TypeScript
template-literal path or a ``path`` module imported under another name in the IDE, a PowerShell path written as a quoted string, named in a
trailing comment, or hidden after a string that starts a line with ``<#``, and a ``tempfile`` ``prefix`` argument. A graded function that changes what feeds
a join without changing the count keeps its grade until someone re-reads it. Where the guard runs in
a caller rather than in the unit, the check proves only that the guard is still defined; where the
unit calls it, the check proves the call is there, not that it runs before the join.
"""

from __future__ import annotations

import ast
import functools
import importlib.util
import re
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import NamedTuple

import pytest

from scripts.security.js_lexer import blank_js_comments
from tests._ast_sites import callee_name, find_funcs, parse_source

_ROOT = Path(__file__).resolve().parent.parent

#: The Python trees the census walks.
PY_ROOTS: tuple[str, ...] = (
    "messagefoundry",
    "messagefoundry_webconsole",
    "messagefoundry_toolkit",
    "harness",
)

#: The operator-run scripts. Owner ruling R1 (2026-10-05) puts ``measure-store-access.ps1`` among them.
_SCRIPTS_DIR = _ROOT / "scripts" / "service"

_IDE_SRC = _ROOT / "ide" / "src"

INTERNAL = "internal"
OPERATOR = "operator"
GUARDED = "guarded"
REVIEWED = "reviewed"
GRADES = frozenset({INTERNAL, OPERATOR, GUARDED, REVIEWED})


class Site(NamedTuple):
    """One graded unit: how many sites it holds, its grade, why, and for ``guarded`` the guard as
    ``<repo-relative file>::<symbol>`` (a Python function) or ``<file>::<code fragment>`` (anything
    else). ``called`` says the unit calls a Python guard itself, which the test then checks."""

    sites: int
    grade: str
    reason: str
    guard: str = ""
    called: bool = False


# --- the walker ----------------------------------------------------------------------------------

_PATH_TOKENS = frozenset(
    {
        "archive", "assets", "companion", "cwd", "db", "dest", "dir", "directory", "dirs", "dll",
        "exe", "file", "filename", "folder", "full", "here", "home", "keep", "local", "logs", "main",
        "name", "out", "parent", "path", "paths", "pkg", "prefix", "private", "profiles", "rel",
        "repo", "resolved", "root", "scripts", "spool", "src", "staging", "static", "stem", "suffix",
        "td", "temp", "tmp", "trigger", "where", "work",
    }
)  # fmt: skip
_PATH_CALLS = frozenset(
    {
        "Path", "PurePath", "PurePosixPath", "PureWindowsPath", "absolute", "cwd", "dirname",
        "expanduser", "files", "home", "joinpath", "resolve", "with_name", "with_suffix",
    }
)  # fmt: skip
_PATH_CTORS = frozenset({"Path", "PurePath", "PurePosixPath", "PureWindowsPath"})
_JOIN_MODULES = frozenset({"os.path", "posixpath", "ntpath"})
#: Receivers of a separator join such as ``os.sep.join(parts)``. A literal ``"/".join`` is left out:
#: in this code it builds display text (``a/b/c`` in a message), never a file path.
_SEPARATORS = frozenset({"os.sep", "os.path.sep", "posixpath.sep", "ntpath.sep"})


def _ident_is_pathy(ident: str) -> bool:
    return any(token.lower() in _PATH_TOKENS for token in re.split(r"_+", ident) if token)


def _is_pathy(node: ast.expr) -> bool:
    if isinstance(node, ast.Constant):
        return isinstance(node.value, str)
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.Call):
        name = callee_name(node) or ""
        return name in _PATH_CALLS or _ident_is_pathy(name)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        return _is_pathy(node.left) or _is_pathy(node.right)
    if isinstance(node, ast.Attribute):
        return _ident_is_pathy(node.attr)
    if isinstance(node, ast.Name):
        return _ident_is_pathy(node.id)
    if isinstance(node, ast.Subscript):
        return _is_pathy(node.value)
    if isinstance(node, ast.BoolOp | ast.IfExp):
        return any(
            _is_pathy(child) for child in ast.iter_child_nodes(node) if isinstance(child, ast.expr)
        )
    return False


def _is_number(node: ast.expr) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, int | float)


def _is_composed_text(node: ast.expr) -> bool:
    return isinstance(node, ast.JoinedStr) or (
        isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add)
    )


class _Walker(ast.NodeVisitor):
    def __init__(self) -> None:
        self.stack: list[str] = []
        self.sites: Counter[str] = Counter()

    def _scope(self, node: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef) -> None:
        self.stack.append(node.name)
        self.generic_visit(node)
        self.stack.pop()

    visit_FunctionDef = visit_AsyncFunctionDef = visit_ClassDef = _scope

    def _hit(self) -> None:
        self.sites[".".join(self.stack) or "<module>"] += 1

    def visit_BinOp(self, node: ast.BinOp) -> None:
        if _is_path_div(node.op, node.left, node.right):
            # One site per chain: ``root / a / b`` is one join, so its inner ``/`` is not re-counted,
            # but a join nested in an operand (``out / os.path.join(a, b)``) still is.
            self._hit()
            self._visit_chain(node)
            return
        self.generic_visit(node)

    def _visit_chain(self, node: ast.expr) -> None:
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            self._visit_chain(node.left)
            self._visit_chain(node.right)
        else:
            self.visit(node)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        if _is_path_div(node.op, node.target, node.value):  # ``target /= name``
            self._hit()
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        if _is_path_call(node):
            self._hit()
        self.generic_visit(node)


def _is_path_div(op: ast.operator, left: ast.expr, right: ast.expr) -> bool:
    """Shape 1 of the module docstring."""
    return (
        isinstance(op, ast.Div)
        and not _is_number(left)
        and not _is_number(right)
        and (_is_pathy(left) or _is_pathy(right))
    )


def _is_path_call(node: ast.Call) -> bool:
    """Shapes 2 to 4 of the module docstring."""
    name = callee_name(node) or ""
    composed = bool(node.args) and _is_composed_text(node.args[0])
    if isinstance(node.func, ast.Attribute):
        receiver = ast.unparse(node.func.value)
        if name == "join" and (receiver in _JOIN_MODULES or receiver in _SEPARATORS):
            return True
        if name in ("joinpath", "with_name", "with_stem"):
            return True
    if name in _PATH_CTORS:
        starred = any(isinstance(arg, ast.Starred) for arg in node.args)
        return len(node.args) > 1 or composed or starred
    return name == "open" and composed


def path_sites(source: str) -> Counter[str]:
    """Path-building sites in ``source``, counted per enclosing qualname."""
    walker = _Walker()
    walker.visit(ast.parse(source))
    return walker.sites


def derived_python_sites() -> dict[str, int]:
    found: dict[str, int] = {}
    for top in PY_ROOTS:
        for path in sorted((_ROOT / top).rglob("*.py")):
            rel = path.relative_to(_ROOT).as_posix()
            for unit, count in path_sites(path.read_text(encoding="utf-8-sig")).items():
                found[f"{rel}::{unit}"] = count
    return found


_TS_JOIN = re.compile(r"\bpath\.(?:(?:posix|win32)\.)?(?:join|resolve)\s*\(|\.joinPath\s*\(")


_PS_JOIN = re.compile(r"\bJoin-Path\b|\[(?:System\.)?IO\.Path\]::Combine", re.I)


@functools.cache
def _powershell_code() -> Callable[[str], list[str]]:
    """The leak-and-crypto gate's PowerShell comment stripper, loaded the way its own tests load it.
    It knows a ``<#`` inside a string or a trailing comment opens no block."""
    spec = importlib.util.spec_from_file_location(
        "_census_crypto_inventory_check",
        _ROOT / "scripts" / "security" / "crypto_inventory_check.py",
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    strip: Callable[[str], list[str]] = module._powershell_code
    return strip


def _code_text(path: Path) -> str:
    """``path``'s code with comments removed: :func:`blank_js_comments` for TypeScript, which skips strings,
    and the crypto gate's PowerShell stripper, whose limits the module docstring lists."""
    text = path.read_text(encoding="utf-8-sig")
    if path.suffix == ".ts":
        return blank_js_comments(text)
    if path.suffix == ".ps1":
        return "\n".join(_powershell_code()(text))
    raise ValueError(f"no comment stripper for {path.suffix} files")


def _count_per_file(paths: list[Path], join: re.Pattern[str]) -> dict[str, int]:
    found: dict[str, int] = {}
    for path in paths:
        count = len(join.findall(_code_text(path)))
        if count:
            found[path.relative_to(_ROOT).as_posix()] = count
    return found


def derived_ide_sites() -> dict[str, int]:
    paths = [
        p for p in sorted(_IDE_SRC.rglob("*.ts")) if "test" not in p.relative_to(_IDE_SRC).parts
    ]
    return _count_per_file(paths, _TS_JOIN)


def derived_script_sites() -> dict[str, int]:
    paths = sorted(_SCRIPTS_DIR.glob("*.ps1"))
    return _count_per_file(paths, _PS_JOIN)


# --- the graded census ---------------------------------------------------------------------------

_PKG_LITERAL = "Package-relative literal."
_PROC_PID = "A /proc path for an integer pid."
_TRAY_FIXED = "A fixed name in the tray's config directory."
_CONFIG_FIXED = "A fixed name under the operator's config directory."
_TEMP_FIXED = "A fixed name in a temp directory the runner made."
_SQLITE_SIDECARS = "Fixed SQLite sidecar suffixes on the operator's store path."
_PKG_WALK = "Names from walking the installed package directory."
_REPO_LITERAL = "Repo-relative literal."
_CERT_OUT = "A fixed file name under the --out directory the operator named."
_STORE_PATH = "The [store].path the operator configured, or its directory, joined to a fixed name."
_CODESETS = "The operator's config directory joined to the fixed codesets directory name."
_CODESET_NAME = "A code-set name from the CLI or the IDE webview, refused by the guard before it."
_STAGING = "Fixed lock or marker names inside a staging directory this module created."
_CONFINED = (
    "Parts of a partner-dropped name the guard split below the watch root, refusing an empty, `.` "
    "or `..` part; the open then walks without following a link."
)
_DEST_NAME = "A name the engine rendered through the guard, never a raw message field."
_LISTING = (
    "A server-chosen listing name; the guard refuses it at the head of the poll loop, before every "
    "consumer."
)
_TRAY_SERVICE = "The service's app directory and parameters, read from the service registration."
_PROFILE_NAME = (
    "A profile name from the operator's CLI flag; the same flag accepts any full path, so the join "
    "grants nothing new. Read only."
)

SITES: dict[str, Site] = {
    # --- harness/ ---
    "harness/acceptance/probes.py::probe_console_no_window": Site(1, INTERNAL, _REPO_LITERAL),
    "harness/acceptance/probes.py::probe_python_runtime": Site(1, INTERNAL, _REPO_LITERAL),
    "harness/acceptance/runner.py::default_pytest_runner": Site(1, INTERNAL, _TEMP_FIXED),
    "harness/config/connscale/gen_toml.py::write_config_dir": Site(
        2, OPERATOR, "Fixed names under the output directory the operator named."
    ),
    "harness/drivers/file.py::_check_contained": Site(
        1, REVIEWED, "The containment guard itself: it builds the target only to compare it."
    ),
    "harness/drivers/file.py::drop_atomic": Site(
        2,
        GUARDED,
        "The drop name (a message's MSH-10 on the Compose tab) is refused unless it is one plain "
        "file name in the directory; the collision name adds only `-N` digits to it.",
        "harness/drivers/file.py::_check_contained",
        called=True,
    ),
    "harness/drivers/file.py::unique_path": Site(
        1, INTERNAL, "A `-N` counter on a target drop_atomic already checked."
    ),
    "harness/drivers/remotefile.py::RemoteFileDriver._upload": Site(
        2, INTERNAL, "A uuid4 name under the remote directory the operator configured."
    ),
    "harness/e2e_smoke.py::<module>": Site(3, INTERNAL, _REPO_LITERAL),
    "harness/e2e_smoke.py::run": Site(
        4, INTERNAL, "Fixed names in the temp directory the smoke made with mkdtemp."
    ),
    "harness/fuzz/campaign.py::_Session._write": Site(
        1, INTERNAL, "A name built from the seed, iteration and transport kind, all generated."
    ),
    "harness/load/_lookup.py::<module>": Site(2, INTERNAL, "Package-relative literals."),
    "harness/load/_lookup.py::local_profiles_dir": Site(
        1, INTERNAL, "A fixed subpath under the working directory."
    ),
    "harness/load/_lookup.py::resolve_profile": Site(2, OPERATOR, _PROFILE_NAME),
    "harness/load/connscale/batchbox.py::_drive_cell_fleet": Site(
        1,
        INTERNAL,
        "The cell id joins profile axis values with fixed tags; the report directory is the "
        "operator's.",
    ),
    "harness/load/connscale/probe.py::FdSampler._enumerate_posix": Site(
        1, INTERNAL, "A /proc entry name, kept only when it is all digits."
    ),
    "harness/load/connscale/probe.py::FdSampler._posix_cpu_seconds": Site(1, INTERNAL, _PROC_PID),
    "harness/load/connscale/probe.py::FdSampler._posix_handles": Site(1, INTERNAL, _PROC_PID),
    "harness/load/connscale/probe.py::FdSampler._posix_rss_bytes": Site(1, INTERNAL, _PROC_PID),
    "harness/load/connscale/runner.py::_run_one_step": Site(
        1, INTERNAL, "A tag of fixed arms and integers in a temp directory the runner made."
    ),
    "harness/load/connscale/stepconfig.py::write_step_config_dir": Site(
        1,
        INTERNAL,
        "A fixed module name in the step's config directory, a temp dir the runner made.",
    ),
    "harness/load/coord.py::FileDropCoord._path": Site(
        1,
        INTERNAL,
        "The run id and message name come from code (a base id plus a cell id or rung suffix); the "
        "coord directory is the operator's.",
    ),
    "harness/load/coord.py::FileDropCoord.post": Site(
        1, INTERNAL, "A pid and nanosecond temp suffix on the target _path built."
    ),
    "harness/load/estate/runner.py::_run_one": Site(1, INTERNAL, _TEMP_FIXED),
    "harness/load/failover.py::EngineNode.__init__": Site(
        1,
        INTERNAL,
        "The node id comes from code; the keep directory is the operator's MEFOR_BENCH_KEEP_NODE_LOGS.",
    ),
    "harness/load/ingress_probe.py::_probe": Site(
        1, INTERNAL, "A fixed name in a temp directory the probe made."
    ),
    "harness/load/shardcert.py::_restart_env": Site(
        1,
        INTERNAL,
        "A fixed subdirectory name under the operator's MEFOR_BENCH_KEEP_NODE_LOGS.",
    ),
    "harness/load/shardcert_ladder.py::_rung_log_paths": Site(
        1, INTERNAL, "Shard ids from the profile, under the operator's keep directory."
    ),
    "harness/load/shardcert_ladder.py::run_engine_ladder": Site(
        2, INTERNAL, "A rung suffix (`r<int>` or `soak`) under the operator's keep directory."
    ),
    "harness/load/tlsmat.py::harness_tls_material": Site(
        2, INTERNAL, "Fixed names in the harness state directory."
    ),
    "harness/scenarios/hostile.py::<module>": Site(1, INTERNAL, _PKG_LITERAL),
    "harness/scenarios/hostile.py::escaped_files": Site(
        1,
        REVIEWED,
        "Builds where a hostile control id WOULD land, to test for an escape; it checks existence "
        "only and skips a NUL-bearing id.",
    ),
    "harness/sinks/_sftp_server.py::_confined": Site(
        2, REVIEWED, "The served-directory guard itself: it normalizes against `/` and checks."
    ),
    "harness/sinks/_sftp_server.py::_interface._Share.canonicalize": Site(
        1, REVIEWED, "Returns a normalized remote path string; no file operation."
    ),
    "harness/sinks/_sftp_server.py::_interface._Share.list_folder": Site(
        1,
        GUARDED,
        "Lists a directory the guard confined first, then joins the names that listing returned.",
        "harness/sinks/_sftp_server.py::_confined",
        called=True,
    ),
    "harness/sinks/file.py::FileSink._walk": Site(
        1,
        GUARDED,
        "A name from listing the sink's directory, which the engine under test writes, or a "
        "folder under it, checked by `_unsafe_listed_name` before the join; see its docstring. "
        "Folders are entered only if `_is_link` reads their `lstat` as not a link. Where the OS "
        "has `dir_fd` the joined path is not opened: each entry is opened by name relative to its "
        "held folder. On Windows, which lists and opens by path, the folder-swap race stays open, "
        "as the module docstring states (BACKLOG #5426).",
        "harness/sinks/file.py::_unsafe_listed_name",
        called=True,
    ),
    "harness/sinks/file.py::FileSink._inside": Site(
        1,
        REVIEWED,
        "A listed file's name onto its folder's strict resolution, built only to compare against "
        "the root; nothing is opened through it. Under the Windows folder-swap race a file read "
        "there is also judged by its open handle's final path (`FileSink._read`); an entry "
        "recorded unread is judged by this path alone: see the `_inside` docstring.",
    ),
    "harness/sinks/file.py::FileSink.records.visit": Site(
        1,
        REVIEWED,
        "The resolved root joined with a listed file's components below the sink directory, "
        "built only to compare a read file's open-handle final path against on Windows "
        "(`_same_path`); nothing is opened through it.",
    ),
    # --- messagefoundry/ ---
    "messagefoundry/__main__.py::_cert_import": Site(3, OPERATOR, _CERT_OUT),
    "messagefoundry/__main__.py::_cert_self_signed": Site(3, OPERATOR, _CERT_OUT),
    "messagefoundry/__main__.py::_emit_anchor_diagnostics": Site(
        1, REVIEWED, "The working directory and a fixed name, tested for existence."
    ),
    "messagefoundry/__main__.py::_forward_spool_dir": Site(
        1, OPERATOR, "A shard id from --shard or the operator's config, under the spool root."
    ),
    "messagefoundry/__main__.py::_forward_spool_root": Site(1, OPERATOR, _STORE_PATH),
    "messagefoundry/__main__.py::_is_console_source_checkout": Site(
        2, REVIEWED, "Package-relative literals, tested for existence."
    ),
    "messagefoundry/__main__.py::_resolve_offline_anchor": Site(
        1, OPERATOR, "A fixed name under the project root the operator named."
    ),
    "messagefoundry/__main__.py::_supervisor_forward_spool_dir": Site(1, OPERATOR, _STORE_PATH),
    "messagefoundry/__main__.py::_webconsole_provenance_problem": Site(
        1, REVIEWED, "A package-relative literal, compared."
    ),
    "messagefoundry/_child_bootstrap.py::_load_this_build": Site(
        1, INTERNAL, "A fixed name in the engine's own package directory."
    ),
    "messagefoundry_toolkit/anon/leak.py::_scanner": Site(1, INTERNAL, _PKG_LITERAL),
    "messagefoundry_toolkit/anon/surrogates.py::_resolve_token_text": Site(
        1, INTERNAL, "One fixed path under the folder that holds the package."
    ),
    "messagefoundry/api/tls.py::_generated_pair": Site(
        2, INTERNAL, "Fixed names in the engine's state directory."
    ),
    "messagefoundry/api/tls.py::_generated_pair_lock": Site(
        1, INTERNAL, "A fixed name in the engine's state directory."
    ),
    "messagefoundry/api/tls.py::_replaced_files": Site(
        2,
        INTERNAL,
        "A fixed suffix on the generated pair's fixed names in the engine's state directory.",
    ),
    "messagefoundry/api/tls.py::_staged_files": Site(
        3, OPERATOR, "A fixed suffix on the certificate paths the operator configured."
    ),
    "messagefoundry/auth/anchor_path.py::posix_path_verdict": Site(
        2,
        OPERATOR,
        "Walks the operator's configured path component by component to judge it; names come from "
        "that path and its own link targets.",
    ),
    "messagefoundry/auth/anchor_path.py::windows_chain": Site(
        1,
        OPERATOR,
        "Joins the operator's relative path to the working directory before the walk.",
    ),
    "messagefoundry/auth/anchor_path.py::_walk_names": Site(
        3,
        OPERATOR,
        "Walks the operator's configured path component by component to judge it; names come from "
        "that path and its own reparse targets.",
    ),
    "messagefoundry/auth/policy.py::_common_passwords": Site(
        1, INTERNAL, "Package resource literal."
    ),
    "messagefoundry/checks.py::_expected_disposition": Site(
        1, OPERATOR, "A fixed suffix on a fixture path from the operator's config directory."
    ),
    "messagefoundry/checks.py::_find_service_toml": Site(
        1, OPERATOR, "A fixed name under a directory the operator named."
    ),
    "messagefoundry/checks.py::_resolve_service_toml": Site(
        1, OPERATOR, "A fixed name under the config directory the operator named."
    ),
    "messagefoundry/checks.py::_ruff_binary": Site(
        1,
        INTERNAL,
        "The literal program name ruff plus the platform's executable suffix, under a scripts "
        "folder sysconfig names: this interpreter's environment's, its base installation's, or the "
        "user scheme's, which belongs to the user rather than to this interpreter (BACKLOG #5375).",
    ),
    "messagefoundry/checks.py::_unread_working_dir_toml": Site(
        1, INTERNAL, "A fixed name in the working directory."
    ),
    "messagefoundry/childenv.py::<module>": Site(1, INTERNAL, _PKG_LITERAL),
    "messagefoundry/config/anchor.py::anchor_under_root": Site(
        2, OPERATOR, "A config path value anchored under the project root the operator named."
    ),
    "messagefoundry/config/atomic_edit.py::lock_path_for": Site(
        1, INTERNAL, "A fixed lock name beside the edited file."
    ),
    "messagefoundry/config/atomic_edit.py::replace_validated": Site(
        2,
        OPERATOR,
        "The edited config file's own name, in a private temp directory this function made.",
    ),
    "messagefoundry/config/code_sets.py::_policy_sidecar_path": Site(
        1, OPERATOR, "A fixed suffix on a code-set file found in the config directory."
    ),
    "messagefoundry/config/codeset_edit.py::_codesets_dir": Site(1, OPERATOR, _CODESETS),
    "messagefoundry/config/codeset_edit.py::_existing_path_or_none": Site(
        1,
        GUARDED,
        "Every caller runs the guard on the name first (BACKLOG #1130 shipped the rename source).",
        "messagefoundry/config/codeset_edit.py::_validate_name",
    ),
    "messagefoundry/config/codeset_edit.py::_reject_toml_collision": Site(
        1, GUARDED, _CODESET_NAME, "messagefoundry/config/codeset_edit.py::_validate_name"
    ),
    "messagefoundry/config/codeset_edit.py::_validate_name": Site(
        1, REVIEWED, "The guard itself: it resolves the candidate to check its parent."
    ),
    "messagefoundry/config/codeset_edit.py::rename_code_set": Site(
        3,
        GUARDED,
        _CODESET_NAME,
        "messagefoundry/config/codeset_edit.py::_validate_name",
        called=True,
    ),
    "messagefoundry/config/codeset_edit.py::upsert_code_set": Site(
        1,
        GUARDED,
        _CODESET_NAME,
        "messagefoundry/config/codeset_edit.py::_validate_name",
        called=True,
    ),
    "messagefoundry/config/connections_edit.py::_path": Site(1, OPERATOR, _CONFIG_FIXED),
    "messagefoundry/config/connections_file.py::connections_file_path": Site(
        1, OPERATOR, _CONFIG_FIXED
    ),
    "messagefoundry/config/connections_file.py::validating_candidate": Site(
        1, OPERATOR, _CONFIG_FIXED
    ),
    "messagefoundry/config/environments.py::values_file_path": Site(
        1,
        GUARDED,
        "It refuses a [environments].dir with a drive, a root or a '..' part, and an environment "
        "name outside the [ai].environment validator's alphabet, before it joins them under the "
        "base (BACKLOG #5322). Every caller that names a value file goes through it.",
        "messagefoundry/config/environments.py::_leaves_base",
        called=True,
    ),
    "messagefoundry/config/environments.py::resolve_values_base_dir": Site(
        1, OPERATOR, "The operator's [environments].base_dir under the working directory."
    ),
    "messagefoundry/config/fingerprint.py::_git_head": Site(
        7,
        GUARDED,
        "Reads the git metadata of the operator's own config checkout, read only, to an object id. "
        "The symbolic ref HEAD names is joined only once _confined_ref holds it, lexically, under "
        "refs/ of the root it joins (vault BACKLOG #5325). The other joins are fixed names, or the "
        "checkout's own .git and commondir pointers, which are not confined.",
        "messagefoundry/config/fingerprint.py::_confined_ref",
        called=True,
    ),
    "messagefoundry/config/impact.py::_validate_new_name": Site(1, OPERATOR, _CODESETS),
    "messagefoundry/config/impact.py::_config_modules": Site(
        2,
        OPERATOR,
        "Names os.walk listed under the operator's config directory, joined to probe a directory "
        "for pyvenv.cfg and to name each .py module a rename reads; nothing is written "
        "(BACKLOG #5980).",
    ),
    "messagefoundry/config/snapshot.py::ConfigSnapshot._folder_of": Site(
        1, OPERATOR, _CONFIG_FIXED
    ),
    "messagefoundry/config/snapshot.py::ConfigSnapshot._held_path": Site(
        2,
        REVIEWED,
        "The folder a value file was read from, or the operator's config directory's fixed "
        "environments folder, joined to a name the snapshot holds, which _check_rel holds to one "
        "plain name; stated, never opened or written (vault BACKLOG #2596).",
    ),
    "messagefoundry/config/snapshot.py::_list_folders": Site(1, OPERATOR, _CONFIG_FIXED),
    "messagefoundry/config/snapshot.py::config_py_files": Site(
        1,
        REVIEWED,
        "The operator's config directory joined to the names its own listing of that directory "
        "returned, which a glob joined the same way before (vault BACKLOG #5117).",
    ),
    "messagefoundry/config/snapshot.py::read_config_snapshot": Site(
        2,
        REVIEWED,
        "A fixed folder name under the operator's config directory, and the names its own listing "
        "of that folder returned; read, never written.",
    ),
    "messagefoundry/config/tls_policy.py::staged_crl": Site(
        1, INTERNAL, "A fixed name in a private temp directory this function made."
    ),
    "messagefoundry/config/wiring.py::_HelperImporter._load": Site(
        1, OPERATOR, "A helper module name from an import in the operator's own config code."
    ),
    "messagefoundry/config/wiring.py::_link_chain": Site(
        3,
        REVIEWED,
        "A name of the operator's settings or value file path joined to the real folder reached so "
        "far, a link's own target joined to the real folder holding the link, and the rest of the "
        "path joined to that target, to name what the start check vets. The walk lstats each "
        "joined name and reads its link target; no file's contents are read or written through "
        "any of the three (vault BACKLOG #2596, #6654).",
    ),
    "messagefoundry/config/wiring.py::_folded_as_opened": Site(
        1,
        REVIEWED,
        "Each name of the operator's own config path joined back on after a '..' is folded, to "
        "name which folders are above the config directory; nothing is opened through it.",
    ),
    "messagefoundry/config/wiring.py::_config_source_trust_lists": Site(
        3,
        REVIEWED,
        "Fixed names under the operator's config directory, built only to list, stat or read the "
        "access list of for the trust check; no file is opened through them here.",
    ),
    "messagefoundry/config/wiring.py::install_trust_paths": Site(2, INTERNAL, _PKG_LITERAL),
    "messagefoundry/config/wiring.py::load_snapshot": Site(
        2,
        REVIEWED,
        "The snapshot's directory joined to the fixed codesets name, which only names the folder in "
        "a refusal, and to each module name the snapshot holds, which ConfigSnapshot checks is a "
        "plain name on this platform (vault BACKLOG #2596). Compiled under, never opened.",
    ),
    "messagefoundry/config/wiring.py::validate_config": Site(
        3,
        REVIEWED,
        "The operator's config directory joined to the fixed codesets name, to a module name its "
        "snapshot holds (checked a plain name, compiled under and never opened), and to an "
        "unreadable file's relative path, which only names it in a diagnostic.",
    ),
    "messagefoundry_toolkit/corepoint_import.py::_replace_modules": Site(
        1, INTERNAL, "A pid temp name beside a target the importer already built."
    ),
    "messagefoundry_toolkit/corepoint_import.py::import_corepoint": Site(
        1,
        GUARDED,
        "The module stem from an export's inbound name is folded through the guard (BACKLOG #1130).",
        "messagefoundry_toolkit/corepoint_import.py::_sanitize",
    ),
    "messagefoundry/engine_secrets.py::SecretsDirectory._read_file": Site(
        1,
        GUARDED,
        "A name from the secrets directory's own listing that the open accepted: one of the fixed "
        "setting names, or the value prefix then ASCII letters, digits and underscores. No separator "
        "can reach the join (vault BACKLOG #2595).",
        "messagefoundry/engine_secrets.py::open_secrets_directory",
    ),
    "messagefoundry/restricted_file.py::_posix_parent": Site(
        1,
        INTERNAL,
        "Joins the fixed name '..' to a path its caller already holds, to stat the directory above "
        "it; no input chooses the joined part (vault BACKLOG #5636).",
    ),
    "messagefoundry_toolkit/generators/_core.py::write_corpus": Site(
        2,
        OPERATOR,
        "A trigger checked against the registry before the join, and a numbered file name, under "
        "the operator's --out.",
    ),
    "messagefoundry/integrity.py::_attested_asset_files": Site(
        1, INTERNAL, "Fixed asset paths under the installed package."
    ),
    "messagefoundry/integrity.py::_attest_distribution.record_rel": Site(
        1, INTERNAL, "A walked file's path under its root, re-anchored where that root resolves."
    ),
    "messagefoundry/integrity.py::_console_loaded_files": Site(2, INTERNAL, _PKG_WALK),
    "messagefoundry/integrity.py::_import_capable_files": Site(1, INTERNAL, _PKG_WALK),
    "messagefoundry/integrity.py::_record_place": Site(
        1, INTERNAL, "A loaded path's own name under its resolved parent."
    ),
    "messagefoundry/log_spool.py::LogSpool._path": Site(
        1, INTERNAL, "A fixed prefix and an integer sequence in the spool directory."
    ),
    "messagefoundry/log_spool.py::LogSpool.discard_unused": Site(
        1, INTERNAL, "A fixed lock name in the spool directory."
    ),
    "messagefoundry/log_spool.py::LogSpool.open": Site(
        1, INTERNAL, "A fixed lock name in the spool directory."
    ),
    "messagefoundry/parsing/x12/_deps.py::_read_map_segment_ids": Site(
        2,
        INTERNAL,
        "The fixed index name, and map names read from that index inside the installed pyx12 "
        "package, each refused unless a bare file name; no interchange value reaches either.",
    ),
    "messagefoundry/parsing/x12/_deps.py::load_x12_map_segment_ids": Site(
        1, INTERNAL, "The fixed name map under the installed pyx12 package."
    ),
    "messagefoundry/parsing/xml/schema.py::_bundled_root": Site(
        1, INTERNAL, "A fixed name, schemas, beside the installed xmlschema package's own file."
    ),
    "messagefoundry/parsing/xml/schema.py::_link_target": Site(
        1,
        GUARDED,
        "A link's target text, read from a link the walk met under a schema's confinement root, "
        "joined onto the link's directory. The guard refuses a UNC or device result on its text, "
        "and the caller, _resolve_within, refuses one outside the root before anything follows "
        "it (BACKLOG #5537).",
        "messagefoundry/parsing/xml/schema.py::_local",
        called=True,
    ),
    "messagefoundry/parsing/xml/schema.py::_resolve_within": Site(
        1,
        GUARDED,
        "One component of a location a schema names, joined onto the part of the walk that lstat "
        "has checked. The caller, _ConfinedFiles.file_open, holds the location inside the "
        "confinement root with the guard first, and this unit holds every link target to it "
        "(BACKLOG #5537).",
        "messagefoundry/parsing/xml/schema.py::_within",
        called=True,
    ),
    "messagefoundry/pipeline/dr_backup.py::BackupRunner._add_config_dir": Site(
        2,
        OPERATOR,
        "Names found walking the operator's config directory (each directory is checked for "
        "staging, each file is added); the walk prunes a link or a junction it reads (BACKLOG "
        "#5221).",
    ),
    "messagefoundry/pipeline/dr_backup.py::BackupRunner._build_archive_blocking": Site(
        1, INTERNAL, "A fixed name in a work directory this module made."
    ),
    "messagefoundry/pipeline/dr_backup.py::BackupRunner._do_backup": Site(
        3,
        GUARDED,
        "The instance name is reduced by the guard; the stamp, extension and suffixes are fixed, "
        "under the operator's backup destination.",
        "messagefoundry/pipeline/dr_backup.py::_safe_segment",
        called=True,
    ),
    "messagefoundry/pipeline/dr_backup.py::BackupRunner._keep_failed_archive": Site(
        1, INTERNAL, "A fixed suffix on an archive path this module built."
    ),
    "messagefoundry/pipeline/dr_backup.py::BackupRunner._preflight_destination": Site(
        1, OPERATOR, "A fixed probe name in the operator's backup destination."
    ),
    "messagefoundry/pipeline/dr_backup.py::_Staging.owner": Site(
        1,
        INTERNAL,
        "The fixed lock name in this run's staging directory, never opened: the owner is read "
        "from the descriptor (BACKLOG #4988).",
    ),
    "messagefoundry/pipeline/dr_backup.py::_empty_files_in_place": Site(
        3,
        INTERNAL,
        "Names from walking a staging directory this module made, never through a link; each "
        "file is then opened without following one (BACKLOG #2420).",
    ),
    "messagefoundry/pipeline/dr_backup.py::_win_held_walk": Site(
        1,
        INTERNAL,
        "A subdirectory name listed from a staging directory this module made, while that "
        "directory is held; the child is then opened as itself and refused if it names another "
        "path (BACKLOG #4992).",
    ),
    "messagefoundry/pipeline/dr_backup.py::_win_hold_below": Site(
        1,
        REVIEWED,
        "The names walked below a held staging directory, joined only to compare against the held "
        "directory's final path; never opened (BACKLOG #2420).",
    ),
    "messagefoundry/pipeline/dr_backup.py::_win_opens_another": Site(
        1,
        REVIEWED,
        "A listed name joined to its directory only to ask whether Win32 would rewrite it; never "
        "opened (BACKLOG #2420).",
    ),
    "messagefoundry/pipeline/dr_backup.py::_win_verbatim": Site(
        1,
        REVIEWED,
        "A staging directory's own name joined to its parent only to print the verbatim path an "
        "operator may remove it by; never opened (BACKLOG #2420).",
    ),
    "messagefoundry/pipeline/dr_backup.py::_fd_walk": Site(
        1,
        REVIEWED,
        "Display path for a directory listed by descriptor; every open goes by name relative to "
        "the parent's descriptor with O_NOFOLLOW, never through this path (BACKLOG #2420).",
    ),
    "messagefoundry/pipeline/dr_backup.py::_extract_config_members": Site(
        1,
        GUARDED,
        "Each archive member name passes the guard, then a resolved-path containment backstop.",
        "messagefoundry/parsing/sniff.py::archive_member_name_reason",
        called=True,
    ),
    "messagefoundry/pipeline/dr_backup.py::_extract_member": Site(
        1, INTERNAL, "A fixed name in a destination this module chose."
    ),
    "messagefoundry/pipeline/dr_backup.py::_is_staging_dir": Site(1, REVIEWED, _STAGING),
    "messagefoundry/pipeline/dr_backup.py::_open_staging": Site(2, INTERNAL, _STAGING),
    "messagefoundry/pipeline/dr_backup.py::_refuse_colliding_config_members": Site(
        2,
        REVIEWED,
        "Archive member names joined only to compare against the paths the restore writes; the "
        "restore itself gates every name.",
    ),
    "messagefoundry/pipeline/dr_backup.py::_restore_blocking": Site(
        1, INTERNAL, "A fixed name in a staging directory this module made."
    ),
    "messagefoundry/pipeline/dr_backup.py::_staging_root_for": Site(
        1, INTERNAL, "A fixed directory name under the operator's destination."
    ),
    "messagefoundry/pipeline/dr_backup.py::_store_names": Site(
        1, REVIEWED, "Fixed sidecar suffixes on the operator's --to path, tested for existence."
    ),
    "messagefoundry/pipeline/dr_backup.py::_sweep_owned": Site(
        1,
        INTERNAL,
        "A fixed lock name inside directories listed by this module's own prefix, after link "
        "checks; tested for existence only.",
    ),
    "messagefoundry/pipeline/dr_backup.py::_HeldStagingDir.has": Site(
        1,
        INTERNAL,
        "A fixed marker name in a staging directory, joined where it goes by path; tested for "
        "existence only.",
    ),
    "messagefoundry/pipeline/dr_backup.py::_HeldStagingDir.mark": Site(
        3,
        INTERNAL,
        "Fixed lock and marker names in a staging directory, joined where it goes by path: on "
        "Windows created exclusively and otherwise only lstat'ed; on POSIX created with "
        "O_NOFOLLOW.",
    ),
    "messagefoundry/pipeline/dr_backup.py::_HeldStagingDir.open_lock": Site(
        1,
        INTERNAL,
        "A fixed lock name in a staging directory, joined where it goes by path, as the sweep "
        "opened it before.",
    ),
    "messagefoundry/pipeline/dr_backup.py::_teardown_staging": Site(
        2,
        INTERNAL,
        "The names of files a restore spared, inside a staging directory; lstat'ed or read only.",
    ),
    "messagefoundry/pipeline/dr_backup.py::_spare_records": Site(
        2,
        INTERNAL,
        "The names of files a restore spared, and their markers, inside a staging directory this "
        "module created; lstat'ed and read only.",
    ),
    "messagefoundry/pipeline/dr_backup.py::_empty_files_in_place._is_spared": Site(
        1,
        INTERNAL,
        "A spare marker's name, listed by the fail-safe's own walk at the top of a restore's "
        "staging directory, lstat'ed as a plain file (_not_a_plain_marker) and read only.",
    ),
    "messagefoundry/pipeline/dr_backup.py::_spare_marker": Site(
        1, INTERNAL, "A fixed suffix on the name of a file in a staging directory this module made."
    ),
    "messagefoundry/pipeline/dr_backup.py::_spared_items": Site(
        2,
        INTERNAL,
        "Names listed from, or spared by this module's restore in, a staging directory this "
        "module created; a marker is lstat'ed as a plain file (_not_a_plain_marker) and read only.",
    ),
    "messagefoundry/pipeline/dr_backup.py::_withhold_from_sweep": Site(1, INTERNAL, _STAGING),
    "messagefoundry/pipeline/dr_backup.py::_tree_size": Site(
        1, INTERNAL, "Names from walking a directory this module measures; lstat only."
    ),
    "messagefoundry/pipeline/dr_backup.py::_win_create_owner_probe": Site(
        1,
        INTERNAL,
        "A fixed prefix and random hex under the root its caller names; CREATE_NEW with "
        "FILE_FLAG_OPEN_REPARSE_POINT refuses a name already taken, by a file or a link.",
    ),
    "messagefoundry/pipeline/dr_backup.py::_verify_in_staging": Site(
        1, INTERNAL, "A fixed name in a staging directory this module made."
    ),
    "messagefoundry/pipeline/dr_backup.py::_walk_unfollowed": Site(
        1,
        OPERATOR,
        "A directory name os.walk listed under the operator's config directory, joined to lstat "
        "it for a link or a junction and, when pruned, named in the caller's WARNING (BACKLOG "
        "#5221).",
    ),
    "messagefoundry/pipeline/supervisor.py::_shard_db_path": Site(
        1,
        OPERATOR,
        "An engine shard tag from the operator's config on the base store path, --db or the merged "
        "[store].path (BACKLOG #5817).",
    ),
    "messagefoundry_toolkit/scaffold.py::<module>": Site(1, INTERNAL, "Package resource literal."),
    "messagefoundry_toolkit/scaffold.py::scaffold": Site(
        1, INTERNAL, "Template paths from the module's own table, under the operator's target."
    ),
    "messagefoundry/security/__init__.py::handler_semgrep_rules": Site(
        1, INTERNAL, "Package resource literal."
    ),
    "messagefoundry/security/audit_all_platforms.py::main": Site(
        1, INTERNAL, "The final component of the named lock, inside a temp directory main created."
    ),
    "messagefoundry/service.py::install_script_path": Site(
        1, INTERNAL, "A repo-relative literal beside the installed package."
    ),
    "messagefoundry/service.py::uninstall_script_path": Site(
        1, INTERNAL, "A repo-relative literal beside the installed package."
    ),
    "messagefoundry/service_status.py::_system_dir": Site(
        1, OPERATOR, "The system directory from the OS, or the host's SystemRoot as a fallback."
    ),
    "messagefoundry/service_status.py::_system_exe": Site(
        1, INTERNAL, "Fixed executable names in the system directory."
    ),
    "messagefoundry/startupcode.py::_made_by_a_packaging_tool": Site(
        1, INTERNAL, "A fixed name under the interpreter prefix."
    ),
    "messagefoundry/startupcode.py::_pth_items": Site(
        1, INTERNAL, "`.pth` names from listing a site-packages directory, to inventory them."
    ),
    "messagefoundry/store/custody.py::read_systemd_credential": Site(
        1,
        OPERATOR,
        "The credential name the caller configures, refused unless it is a plain file name, under "
        "the directory systemd names in $CREDENTIALS_DIRECTORY.",
    ),
    "messagefoundry/store/custody_host.py::_custody_paths": Site(
        2,
        OPERATOR,
        "The two fixed custody file names under the directory MEFOR_CUSTODY_DIRECTORY or "
        "MEFOR_SECRETS_DIRECTORY names, or the operator's [store].path directory.",
    ),
    "messagefoundry/store/store.py::MessageStore._db_size_bytes": Site(
        1, OPERATOR, _SQLITE_SIDECARS
    ),
    "messagefoundry/store/store.py::MessageStore._ensure_schema": Site(
        2, OPERATOR, _SQLITE_SIDECARS
    ),
    "messagefoundry/store/store.py::_write_closed_store": Site(
        1, OPERATOR, "A fixed SQLite sidecar suffix on the operator's store path."
    ),
    "messagefoundry/transports/database.py::_capath_folder_clear": Site(
        2,
        OPERATOR,
        "A name from listing the sslcapath folder the operator configured, joined to judge the "
        "entry before the driver is given that folder; and that relative folder joined to the "
        "engine's working directory, only to read the last name its walk ends on.",
    ),
    "messagefoundry/transports/database.py::_libpq_homes": Site(
        3,
        INTERNAL,
        "The fixed names `postgresql` and `.postgresql` under the engine process's own homes: the "
        "roaming application-data folder the Windows shell names, else $HOME and the effective "
        "user's password-file home, with `os.sep` for an empty one. No message or peer input.",
    ),
    "messagefoundry/transports/database.py::_libpq_root_certs": Site(
        1,
        INTERNAL,
        "The fixed name `root.crt` under each libpq default home `_libpq_homes` names. A set "
        "$PGSSLROOTCERT is returned unjoined. No message or peer input.",
    ),
    "messagefoundry/transports/file.py::FileDestination._write": Site(
        1, GUARDED, _DEST_NAME, "messagefoundry/transports/file.py::render_filename", called=True
    ),
    "messagefoundry/transports/file.py::_archive_subdir": Site(
        2,
        OPERATOR,
        "The operator's processed or error subdirectory setting, normalised, and refused when it "
        "names the watch directory or one above it (BACKLOG #5682).",
    ),
    "messagefoundry/transports/file.py::FileSource.guarded_dirs": Site(
        1,
        OPERATOR,
        "The operator's error subdirectory setting, joined unnormalised only when `_archive_subdir` "
        "refuses it, so the guard still protects what a refused value names.",
    ),
    "messagefoundry/transports/file.py::_prune_entries": Site(
        1,
        REVIEWED,
        "A bare name from listing the archive directory the sweep opened through no link, joined "
        "into that held directory; the Windows delete then opens it as itself, refusing a link.",
    ),
    "messagefoundry/transports/file.py::_archive": Site(
        1,
        GUARDED,
        "The listed file's own base name, which the read already confined, into an archive "
        "directory opened through no link.",
        "messagefoundry/transports/file.py::_listed_parts",
    ),
    "messagefoundry/transports/file.py::_free_names": Site(
        1, INTERNAL, "A `-N` counter on a target the caller already built."
    ),
    "messagefoundry/transports/file.py::_mkstemp_at": Site(
        1, INTERNAL, "A pid and monotonic-clock temp name."
    ),
    "messagefoundry/transports/file.py::_open_confined": Site(
        1, GUARDED, _CONFINED, "messagefoundry/transports/file.py::_listed_parts", called=True
    ),
    "messagefoundry/transports/file.py::_open_dest": Site(
        1,
        OPERATOR,
        "The operator's archive directory, split below the watch root.",
    ),
    "messagefoundry/transports/file.py::_win_hold_dirs": Site(
        1, OPERATOR, "Parts of the operator's archive directory below the watch root."
    ),
    "messagefoundry/transports/file.py::_win_open_confined": Site(
        1, GUARDED, _CONFINED, "messagefoundry/transports/file.py::_listed_parts"
    ),
    "messagefoundry/transports/remotefile.py::RemoteFileDestination._unique": Site(
        1,
        GUARDED,
        "Candidates come from the rendered name; names the partner server lists are only compared.",
        "messagefoundry/transports/file.py::render_filename",
    ),
    "messagefoundry/transports/remotefile.py::RemoteFileDestination._upload": Site(
        2, GUARDED, _DEST_NAME, "messagefoundry/transports/file.py::render_filename", called=True
    ),
    "messagefoundry/transports/remotefile.py::RemoteFileSource.__init__": Site(
        1, OPERATOR, "The operator's error subdirectory setting."
    ),
    "messagefoundry/transports/remotefile.py::_remote_processed_dir": Site(
        2,
        OPERATOR,
        "The operator's processed subdirectory setting, refused when it names the poll directory "
        "or one above it (BACKLOG #5682).",
    ),
    "messagefoundry/transports/remotefile.py::RemoteFileSource._after_processing": Site(
        1, GUARDED, _LISTING, "messagefoundry/transports/remotefile.py::_is_contained_name"
    ),
    "messagefoundry/transports/remotefile.py::RemoteFileSource._examine": Site(
        1,
        GUARDED,
        _LISTING,
        "messagefoundry/transports/remotefile.py::_is_contained_name",
        called=True,
    ),
    "messagefoundry/transports/remotefile.py::RemoteFileSource._file_key_forms": Site(
        1, GUARDED, _LISTING, "messagefoundry/transports/remotefile.py::_is_contained_name"
    ),
    "messagefoundry/transports/remotefile.py::RemoteFileSource._move": Site(
        1, GUARDED, _LISTING, "messagefoundry/transports/remotefile.py::_is_contained_name"
    ),
    "messagefoundry/transports/remotefile.py::_FtpClient._list": Site(
        1,
        GUARDED,
        "An NLST entry loses only an exact `remote_dir/` prefix (as spelled, or with trailing "
        "slashes collapsed) and is never folded, so `../x/a.hl7` reaches the guard as sent. "
        "It is sized only when the guard accepts it (BACKLOG #1130); a refused one still lists, "
        "unsized, for the poll loop to refuse and log.",
        "messagefoundry/transports/remotefile.py::_is_contained_name",
        called=True,
    ),
    "messagefoundry/tray/__main__.py::_setup_logging": Site(
        1, INTERNAL, "A fixed log name in the tray's config directory."
    ),
    "messagefoundry/tray/actions.py::_launcher_for": Site(
        1, OPERATOR, "A fixed executable name beside the VS Code install the host reports."
    ),
    "messagefoundry/tray/autostart.py::pythonw_executable": Site(
        1, INTERNAL, "A fixed name beside the running interpreter."
    ),
    "messagefoundry/tray/branding.py::_base_pythonw": Site(
        2, INTERNAL, "A fixed name beside the base interpreter."
    ),
    "messagefoundry/tray/branding.py::_stage_runtime": Site(
        1, INTERNAL, "Runtime DLL names found beside the base interpreter, copied into Scripts."
    ),
    "messagefoundry/tray/branding.py::ensure_branded_launcher": Site(
        1, INTERNAL, "A fixed launcher name in the venv's Scripts directory."
    ),
    "messagefoundry/tray/config.py::default_config_dir": Site(
        2, INTERNAL, "Fixed names under the user's profile directories."
    ),
    "messagefoundry/tray/config.py::ensure_tray_toml": Site(1, INTERNAL, _TRAY_FIXED),
    "messagefoundry/tray/config.py::generated_cert_path": Site(2, OPERATOR, _TRAY_SERVICE),
    "messagefoundry/tray/config.py::load_config": Site(1, INTERNAL, _TRAY_FIXED),
    "messagefoundry/tray/config.py::service_toml_path": Site(4, OPERATOR, _TRAY_SERVICE),
    "messagefoundry/tray/iconset.py::<module>": Site(1, INTERNAL, _PKG_LITERAL),
    "messagefoundry/tray/iconset.py::icon_path": Site(
        1, INTERNAL, "An icon name built from fixed state and theme values."
    ),
    "messagefoundry/uploads.py::UploadStore._paths_unfollowed": Site(
        2,
        INTERNAL,
        "A 32-hex id the store generated, refused by regex if malformed. `_paths` adds a check that "
        "each path resolves to itself, which refuses a symlink but not a hard link; the reseal "
        "instead opens only a regular file, by lstat.",
    ),
    "messagefoundry/uploads.py::UploadStore._reseal_to_active_sync": Site(
        1, INTERNAL, "The fixed pair lock file name (`LOCK_FILE_NAME`) under the uploads root."
    ),
    "messagefoundry/uploads.py::UploadStore._sweep_orphans_sync": Site(
        1,
        REVIEWED,
        "A sidecar name built from the stem of a listed `.blob` name that passed `_FILE_ID_RE`, "
        "plus the fixed `.meta` suffix. The join is reached only when that sidecar name is not in "
        "the listing, and the path is passed to the absence check `_sidecar_is_absent` and nowhere "
        "else. The unlink acts on the listed entry.",
    ),
    "messagefoundry/uploads.py::_atomic_write_text": Site(
        1, INTERNAL, "A random-token temp name beside a path the store built."
    ),
    "messagefoundry/verify/cipher_policy.py::_openssl_default_file": Site(
        1,
        INTERNAL,
        "The fixed `openssl.cnf` name under the OPENSSLDIR printed by the `openssl` on the "
        "operator's PATH. A planted binary gains nothing new by naming the directory, since it "
        "already runs code as the operator; a PASS from that file alone is capped at MANUAL.",
    ),
    "messagefoundry/verify/cipher_policy.py::_powershell_pins": Site(
        1, INTERNAL, "The fixed `Modules` name under the system's Windows PowerShell directory."
    ),
    "messagefoundry_toolkit/adr_analyze.py::_criteria": Site(
        1,
        GUARDED,
        "A test reference from an ADR, kept only when it stays inside the repo; existence check only.",
        "messagefoundry_toolkit/adr_analyze.py::_inside",
        called=True,
    ),
    "messagefoundry_webconsole/__init__.py::<module>": Site(1, INTERNAL, _PKG_LITERAL),
}

_IDE_WORKSPACE = (
    "The workspace folder joined to the extension's own settings or fixed names; the workspace and "
    "its settings are the operator's."
)
_IDE_MEDIA = "The extension's install directory joined to fixed media or snippet names."

IDE_SITES: dict[str, Site] = {
    "ide/src/chat.ts": Site(1, INTERNAL, _IDE_MEDIA),
    "ide/src/cli.ts": Site(2, OPERATOR, "Fixed venv interpreter paths under the workspace."),
    "ide/src/collectionCaseFiles.ts": Site(
        6,
        GUARDED,
        "A temp directory the extension made and generated case-file names, plus names read back"
        " from listing the shared OS temp directory, which another account can plant; the sweep"
        " tries one only if it lstats as a directory this user owns (POSIX), and the delete refuses"
        " a run directory the OS does not resolve to its own path. Names listed from a run"
        " directory are unlinked only when they match the case-file name, lstat as a regular file"
        " and resolve to their own path, and the directory goes only by rmdir, never a recursive"
        " delete. The races that can get past these checks are in the deleteCaseDir and"
        " sweepStaleCaseDirs docblocks.",
        "ide/src/collectionCaseFiles.ts::st.uid !== uid",
    ),
    "ide/src/configEditorModel.ts": Site(
        4,
        REVIEWED,
        "The open document's path and the config-dir setting, resolved only to compare them.",
    ),
    "ide/src/configRefresh.ts": Site(1, OPERATOR, _IDE_WORKSPACE),
    "ide/src/editorToolbar.ts": Site(1, OPERATOR, _IDE_WORKSPACE),
    "ide/src/engineTrustModel.ts": Site(
        1, OPERATOR, "The trust anchor setting, resolved under the workspace."
    ),
    "ide/src/extension.ts": Site(
        2,
        OPERATOR,
        "openSource joins a file the engine's graph reports, or the open document, onto the "
        "workspace and opens it in an ordinary, editable editor; the second join is a settings "
        "directory.",
    ),
    "ide/src/generate.ts": Site(
        2, OPERATOR, "A message type picked from a fixed list, under the message-sets setting."
    ),
    "ide/src/graphTree.ts": Site(1, OPERATOR, _IDE_WORKSPACE),
    "ide/src/hl7schema.ts": Site(1, INTERNAL, _IDE_MEDIA),
    "ide/src/insertElement.ts": Site(1, INTERNAL, _IDE_MEDIA),
    "ide/src/liveDebug.ts": Site(
        2, OPERATOR, "A sample the operator picked from a listing of the samples setting."
    ),
    "ide/src/newRoute.ts": Site(
        1,
        GUARDED,
        "The wizard's inbound name is reduced to `[A-Za-z0-9_-]` before it names the new file, "
        "joined onto a config directory workspaceContainment.ts has held inside the workspace.",
        'ide/src/newRoute.ts::.replace(/[^A-Za-z0-9_-]/g, "_")}.py`',
    ),
    "ide/src/pathFold.ts": Site(
        1,
        REVIEWED,
        "nonAsciiCaseVariant joins the target's own root and its first segments, as the target spells "
        "them, to name the folder at the workspace's depth, with no I/O. Its callers, "
        "escapesUnderCaseVariant in workspaceContainment.ts and isWorkspaceFolder in "
        "securityEditorModel.ts, only read that folder's real path, file id or lstat to compare it "
        "with the workspace folder; nothing is opened, read, written, moved or deleted through it.",
    ),
    "ide/src/pathIdentity.ts": Site(
        2,
        OPERATOR,
        "A file path resolved against a base folder, for an identity key to compare and for a "
        "diagnostic's file.",
    ),
    "ide/src/promote.ts": Site(1, OPERATOR, _IDE_WORKSPACE),
    "ide/src/securityEditorModel.ts": Site(
        4,
        OPERATOR,
        "Every join runs only after securityConfigTarget has refused an untrusted workspace. Two "
        "resolve the workspace folder and, against it, the messagefoundry.serviceConfig value: the "
        "user's, the default, or that of a workspace the operator has trusted. The other two start at "
        "the workspace folder or, for a user-set path placed outside it, at the folder that holds the "
        "window's .code-workspace file. They add components of that resolved path, a user value "
        "spelled with a non-ASCII case variant of the workspace folder included, or of the real path "
        "of a folder on it, where reachesWorkspace in workspaceContainment.ts placed the value. "
        "noLinkBelow adds them one at a time to lstat each, until one is a link, is missing or cannot "
        "be read, then reads the real path of the deepest one that exists, and opens nothing through "
        "them. The last join rebuilds the path from them. The CLI is handed that path to read and "
        "write, or the resolved value itself when it was placed by file id alone, or when it is "
        "user-set and was placed inside neither folder. "
        "Not guarded: the containment and link checks run on paths already joined, and a user-set "
        "path placed inside neither folder gets no link check. "
        "The rules are in the securityConfigTarget docblock (BACKLOG #5411).",
    ),
    "ide/src/sourceControl.ts": Site(
        11,
        OPERATOR,
        _IDE_WORKSPACE
        + " Three more only compare paths: wireHooksPath resolves core.hooksPath against the "
        "repository's top level, both read from the operator's own git, and sameDir resolves its "
        "two arguments, one the extension derives from the workspace folder and one that top level "
        "or that core.hooksPath. When the two spellings differ, sameDir reads the real path of the "
        "first, and of the second unless it is spelled as a UNC share, which it compares by "
        "spelling alone (BACKLOG #5404). A realpath opens the path, and one that reaches a share "
        "opens an SMB connection, but no file content is read or written at them.",
    ),
    "ide/src/statusBar.ts": Site(
        5,
        REVIEWED,
        "Existence checks only; nothing is opened through any of them. Three are fixed names under "
        "the workspace. Two `path.resolve` the `messagefoundry.serviceConfig` setting, or serve's "
        "default name, from the workspace and stat the result; the setting may name a path outside "
        "it. Both run only in a trusted workspace: behind `canControl` in `controlContextFor`, and "
        "after the trust refusals in Start and Restart.",
    ),
    "ide/src/stepsView.ts": Site(3, OPERATOR, _IDE_WORKSPACE + " Two are fixed media names."),
    "ide/src/symbolIndex.ts": Site(
        1, OPERATOR, "Names from listing the operator's config directory."
    ),
    "ide/src/testBench.ts": Site(1, OPERATOR, "The fixtures setting, under the workspace."),
    "ide/src/testBenchDebugProgram.ts": Site(
        5,
        INTERNAL,
        "Every part is the extension's own: the global storage folder VS Code assigns the extension "
        "(never a workspace or setting value), the fixed folder `testbench-debug`, a file name made "
        "from a checksum of the extension's own program text, and a folder `mkdtemp` makes there "
        "with the fixed name `program.py` inside it. The fifth only names that folder below the "
        "storage root for a log line and opens nothing (BACKLOG #5409).",
    ),
    "ide/src/workspaceContainment.ts": Site(
        15,
        GUARDED,
        "The containment checks themselves. resolveInsideWorkspace refuses a setting whose spelling, "
        "and then whose real path, is outside the workspace folder, and otherwise returns the path it "
        "resolved. realpathOfNearestExisting appends missing components to an existing ancestor's "
        "real path. "
        "containedPathSetting resolves a workspace value only to compare its spelling with the "
        "folder, and drops it when it is outside or, on a Windows host, has a Win32 device prefix. "
        "committedRelativePath resolves a value only to return it relative to the folder, and refuses "
        "one outside it by spelling. "
        "escapesUnderCaseVariant resolves a value spelled outside only by a non-ASCII case, reads "
        "real paths and file ids to compare the folder it names with the workspace, and joins the "
        "rest of the value onto the workspace only to run escapesByLink on it again, which refuses it "
        "or ends in resolveInsideWorkspace's real-path check. "
        "escapesByRealLocation, on a Windows host only, resolves a value spelled outside the folder, "
        "after it has refused a device prefix. That value is never the workspace's, which "
        "containedPathSetting has dropped. Before its own reads it refuses a server, share, folder or "
        "file name that ends in a dot or a space or holds a colon, and a folder or file name that is "
        "a device name. Where reachesWorkspace cannot read the placement, it refuses. Where the value is "
        "placed inside the folder, it joins the segments below the folder onto the workspace only to "
        "run escapesByLink on them, as above. A value placed outside is not checked further. "
        "prefixOf joins the root and leading segments of a value's path, or of the real path of such "
        "a prefix, for reachesWorkspace to read. The other caller of reachesWorkspace, "
        "securityConfigTarget in securityEditorModel.ts, has by then refused an untrusted workspace, "
        "a value spelled outside that the workspace set and, on Windows, a name of those kinds below the "
        "path's root. The names on a real path are not checked before they are read, and a link on "
        "the value's path, one the repository holds included, can choose them: a value that such a "
        "link leads outside is placed outside, and the link is not checked, as the reachesWorkspace "
        "docblock says (BACKLOG #5404, #8339 item 1). "
        "This file reads the joined paths only for their real path, lstat or file id, which can reach "
        "a share; it reads and writes no file content.",
        "ide/src/workspaceContainment.ts::return isWithin(root, target) ? logical : undefined",
    ),
}

SCRIPT_SITES: dict[str, Site] = {
    "scripts/service/install-net-helper.ps1": Site(
        7, OPERATOR, "Fixed names under the repo root, the helper source and the install directory."
    ),
    "scripts/service/install-service.ps1": Site(
        45,
        OPERATOR,
        "Fixed names, and a folder named from a fresh GUID under the Windows temp folder, under "
        "paths the operator passes or the script derives (repo root, install "
        "root and its site-packages, dist-info, wheelhouse and buildtemp folders, the engine "
        "wheel's folder, "
        "the base interpreter's folder and the one above it, "
        "project root, data directory and the folder above it, ProgramData, NSSM directory, temp), "
        "the data directory's own leaf name with -secrets or -custody after it, the leaf name of "
        "the engine wheel "
        "the operator passes, which must match messagefoundry-<version>-*.whl, plus registry keys "
        "named after the service's own images, and the fixed Parameters key under each key the "
        "registry lists below Services.",
    ),
    "scripts/service/measure-store-access.ps1": Site(
        17,
        OPERATOR,
        "Fixed names under paths the operator passes or the script derives (data directory, NSSM "
        "directory, repo root, temp and its work directory), and a phase label the script itself "
        "passes with every non-alphanumeric run replaced.",
    ),
    "scripts/service/uninstall-net-helper.ps1": Site(
        1, OPERATOR, "A fixed name under the install directory."
    ),
    "scripts/service/uninstall-service.ps1": Site(
        8,
        OPERATOR,
        "Fixed names, and a folder named from a fresh GUID, under the Windows temp folder or a "
        "parent the tests pass, registry keys named after the service's images, and the two "
        "fixed custody file names under the custody directory the registration names.",
    ),
}


# --- the checks ----------------------------------------------------------------------------------


def _compare(derived: dict[str, int], graded: dict[str, Site]) -> list[str]:
    """Every way ``graded`` disagrees with ``derived``, as one line each. Empty means equal."""
    problems: list[str] = []
    for key in sorted(derived.keys() - graded.keys()):
        problems.append(f"UNGRADED: {key} builds {derived[key]} path(s); add a SITES row")
    for key in sorted(graded.keys() - derived.keys()):
        problems.append(f"STALE: {key} builds no path now; remove its row")
    for key in sorted(derived.keys() & graded.keys()):
        if derived[key] != graded[key].sites:
            problems.append(
                f"RECOUNT: {key} builds {derived[key]} path(s), graded for {graded[key].sites}; "
                "re-read it and re-grade"
            )
    return problems


def _guard_problems(graded: dict[str, Site]) -> list[str]:
    problems: list[str] = []
    for key, site in sorted(graded.items()):
        if site.grade not in GRADES:
            problems.append(f"{key}: unknown grade {site.grade!r}")
        if not site.reason.strip():
            problems.append(f"{key}: no reason")
        if site.grade != GUARDED:
            if site.guard or site.called:
                problems.append(f"{key}: names a guard but is graded {site.grade}")
            continue
        if not site.guard:
            problems.append(f"{key}: graded guarded but names no guard")
            continue
        problems.extend(f"{key}: {p}" for p in _guard_missing(key, site))
    return problems


_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)


def _scopes_named(node: ast.AST, name: str) -> list[ast.AST]:
    """The scopes named ``name`` directly inside ``node``, looking through ``if``, ``try`` and other
    statements the walker also looks through, but not into another scope."""
    found: list[ast.AST] = []
    for child in ast.iter_child_nodes(node):
        if isinstance(child, _SCOPES):
            if child.name == name:
                found.append(child)
        else:
            found.extend(_scopes_named(child, name))
    return found


def _unit_node(tree: ast.AST, qualname: str) -> list[ast.AST]:
    """Every class or function ``qualname`` names under ``tree``. More than one when the same name
    is defined in two branches, which the walker counts as one unit. ``<module>`` is the tree."""
    nodes: list[ast.AST] = [tree]
    if qualname == "<module>":
        return nodes
    for part in qualname.split("."):
        nodes = [found for node in nodes for found in _scopes_named(node, part)]
    return nodes


def _calls_itself(unit: ast.AST, guard: str) -> bool:
    """Whether ``unit``'s own code calls ``guard``: a nested function, class or lambda is its own
    unit, so a call there does not count for this one."""
    for child in ast.iter_child_nodes(unit):
        if isinstance(child, (*_SCOPES, ast.Lambda)):
            continue
        if isinstance(child, ast.Call) and callee_name(child) == guard:
            return True
        if _calls_itself(child, guard):
            return True
    return False


def _guard_missing(key: str, site: Site) -> list[str]:
    file, _, guard = site.guard.partition("::")
    path = _ROOT / file
    if not path.is_file():
        return [f"its guard file {file} does not exist"]
    if path.suffix != ".py":
        if site.called:
            return ["`called` checks a Python guard only"]
        if path.suffix not in (".ts", ".ps1"):
            return [f"no comment stripper for a {path.suffix} guard file"]
        return [] if guard in _code_text(path) else [f"its guard {site.guard} is not in the code"]
    if not find_funcs(parse_source(path.read_text(encoding="utf-8")), guard):
        return [f"its guard {site.guard} is not defined there"]
    if not site.called:
        return []
    unit_file, _, qualname = key.partition("::")
    units = _unit_node(parse_source((_ROOT / unit_file).read_text(encoding="utf-8")), qualname)
    if not units or not all(_calls_itself(unit, guard) for unit in units):
        return [f"no longer calls its guard {guard}"]
    return []


def test_every_python_path_site_is_graded() -> None:
    assert _compare(derived_python_sites(), SITES) == []


def test_every_ide_path_site_is_graded() -> None:
    assert _compare(derived_ide_sites(), IDE_SITES) == []


def test_every_operator_script_path_site_is_graded() -> None:
    assert _compare(derived_script_sites(), SCRIPT_SITES) == []


def test_every_grade_is_known_and_every_guard_still_exists() -> None:
    assert _guard_problems({**SITES, **IDE_SITES, **SCRIPT_SITES}) == []


_PLANTED = """
import os, posixpath, ntpath
from pathlib import Path, PurePosixPath

def joins(directory, name, rel):
    a = directory / name
    b = directory / "fixed" / f"{name}.hl7"
    c = os.path.join(directory, name)
    d = posixpath.join("/in", name)
    e = ntpath.join("C:\\\\x", name)
    f = Path(directory).joinpath(rel)
    g = Path(directory).with_name(name)
    h = Path(directory, name)
    i = PurePosixPath(f"/in/{name}")
    j = open(directory + "/" + name)
    k = Path(f"{directory}.expect")
    m = Path(directory).with_stem(name)
    n = os.sep.join([directory, name])
    o = directory / os.path.join(rel, name)
    p = Path(*rel)
    q = os.path.sep.join([directory, name])
    directory /= name
    return a, b, c, d, e, f, g, h, i, j, k, m, n, o, p, q, directory


def display(parts):
    return "/".join(parts)

class Holder:
    def method(self, root):
        return root / "x.toml"

def arithmetic(total, count, rate):
    return total / count, rate / 2, 1 / rate, (total - count) / total

MODULE = Path(__file__).parent / "static"
"""


def test_the_walker_finds_every_shape_and_skips_arithmetic() -> None:
    # The positive control: each shape the docstring lists is planted once, and so is arithmetic.
    assert path_sites(_PLANTED) == Counter({"joins": 18, "Holder.method": 1, "<module>": 1})


def test_a_missing_row_and_a_stale_row_are_both_named() -> None:
    derived = {"a.py::f": 1, "b.py::g": 2}
    graded = {"b.py::g": Site(1, INTERNAL, "x"), "c.py::h": Site(1, INTERNAL, "x")}
    assert _compare(derived, graded) == [
        "UNGRADED: a.py::f builds 1 path(s); add a SITES row",
        "STALE: c.py::h builds no path now; remove its row",
        "RECOUNT: b.py::g builds 2 path(s), graded for 1; re-read it and re-grade",
    ]


@pytest.mark.parametrize(
    ("site", "expected"),
    [
        (Site(1, "trusted", "x"), "unknown grade"),
        (Site(1, INTERNAL, " "), "no reason"),
        (Site(1, GUARDED, "x"), "names no guard"),
        (Site(1, INTERNAL, "x", "harness/drivers/file.py::drop_name"), "names a guard"),
        (Site(1, GUARDED, "x", "harness/drivers/file.py::no_such_guard"), "is not defined there"),
        (Site(1, INTERNAL, "x", called=True), "names a guard"),
        (Site(1, GUARDED, "x", "ide/src/newRoute.ts::A-Za-z", called=True), "Python guard only"),
        (Site(1, GUARDED, "x", "ide/src/newRoute.ts::no such fragment"), "is not in the code"),
        # unique_path builds a name but never calls _check_contained; drop_atomic does.
        (
            Site(1, GUARDED, "x", "harness/drivers/file.py::_check_contained", called=True),
            "no longer calls its guard",
        ),
    ],
)
def test_a_bad_grade_is_named(site: Site, expected: str) -> None:
    problems = _guard_problems({"harness/drivers/file.py::unique_path": site})
    assert any(expected in p for p in problems), problems


@pytest.mark.parametrize(
    ("key", "site"),
    [
        (
            "harness/drivers/file.py::drop_atomic",
            Site(1, GUARDED, "x", "harness/drivers/file.py::_check_contained", called=True),
        ),
        ("harness/x.py::f", Site(1, GUARDED, "x", "harness/drivers/file.py::_check_contained")),
        ("ide/src/newRoute.ts", Site(1, GUARDED, "x", "ide/src/newRoute.ts::A-Za-z0-9_-")),
    ],
)
def test_a_guard_that_holds_passes(key: str, site: Site) -> None:
    assert _guard_problems({key: site}) == []
