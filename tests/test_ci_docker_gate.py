# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Meta-test: the `docker` path gate admits the engine's start path (vault BACKLOG #3455).

Why the gate names these modules, and what it leaves out, is stated once, in the comment above the
docker arm in ``ci.yml``'s ``changes`` job. This file pins that arm. The invariants, at least these:

1. **Every ENTRYPOINT in the image runs one module, and it trips the gate.** Read out of
   ``docker/Dockerfile``, not restated here.
2. **The engine files PR 2284 changed trip the gate**, each file alone.
3. **Every repo script the ``docker-smoke`` steps run trips the gate, and so does each repo helper
   such a script imports.** Read out of the job's ``run:`` blocks and the scripts' own imports.
4. **The gate admits exactly the named start-path modules and the engine modules the smoke sender
   runs (BACKLOG #8269), and each exists.** The list below and
   the regex move together, so a widening to ``^messagefoundry/`` is caught here rather than in the
   ubuntu pool's queue, and a renamed module is caught here rather than by the nightly.
5. **It still refuses unrelated paths**, including two shape probes that match only if the regex
   loses its ``\\.py$`` anchor.
6. **The build context the images read is filtered as intended** (BACKLOG #5996): ``.dockerignore``
   keeps at least the secret, store and key-bundle shapes listed below out at any depth, and drops
   no tracked file a Dockerfile COPYs. That half is at the end of this file, with its own reader of
   the ``.dockerignore`` rule.

THE RUN RATE, measured 2026-11-05 over the 544 first-parent commits on engine ``main``
(``4b006afc69``) since 2026-10-04, each read with ``git diff-tree --name-only -r``: the arms that
predate #3455 fired on 67, the arm as it stood then fires on 278 (before BACKLOG #5472 added
README.md, LICENSE and NOTICE), and the old arms plus
``^messagefoundry/`` would fire on 413. These count squash commits on ``main``, not pull-request
runs, and a pull request pushed more than once runs the job more than once.

The regex is READ OUT OF ``ci.yml``, never copied here, for the reason
``tests/test_ci_tooling_gate.py`` states. Pure text analysis: Python's ``re`` reads this pattern as
GNU ``grep -E`` does, since it uses only groups, alternation, escaped dots, ``.+`` and ``^``/``$``.
"""

from __future__ import annotations

import ast
import functools
import json
import posixpath
import re
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

from tests import _workflow_contexts as workflow_contexts
from tests._workflow_contexts import changes_arm_pattern, jobs_of

_ROOT = Path(__file__).resolve().parents[1]
_DOCKERFILE = _ROOT / "docker" / "Dockerfile"
#: The smoke image is built from the same context, the repo root, so the root .dockerignore filters
#: its COPY sources too (it has no ``Dockerfile.dockerignore`` of its own).
_SMOKE_DOCKERFILE = _ROOT / "docker" / "smoke" / "Dockerfile"
_DOCKERIGNORE = _ROOT / ".dockerignore"

#: The engine modules on the image's start path that the gate names. ci.yml's comment above the
#: regex says what each is in for. Move this set and that regex together.
START_PATH_MODULES = frozenset(
    {
        "messagefoundry/__init__.py",
        "messagefoundry/__main__.py",
        "messagefoundry/serviceenv.py",
        "messagefoundry/terminal_text.py",
        "messagefoundry/api/__init__.py",
        "messagefoundry/api/app.py",
        "messagefoundry/api/models.py",
        "messagefoundry/api/tls.py",
        "messagefoundry/auth/anchor_path.py",
        "messagefoundry/auth/passwords.py",
        "messagefoundry/auth/trust_anchors.py",
        "messagefoundry/config/anchor.py",
        "messagefoundry/config/retention_classification.py",
        "messagefoundry/config/settings.py",
        "messagefoundry/config/tls_policy.py",
        "messagefoundry/config/wiring.py",
        "messagefoundry/transports/egress.py",
        "messagefoundry/logging_setup.py",
        "messagefoundry/pki.py",
        "messagefoundry/remotedebug.py",
        "messagefoundry/startupcode.py",
    }
)

#: The smoke sender. It runs inside the image and reads the ACK through the engine's Peek, so the
#: engine modules its imports load (:func:`_sender_closure`) are on the smoke's path as much as the
#: start path is (BACKLOG #8269). The regex names them, and admits :data:`_SENDER_PACKAGE` whole, on
#: a line of their own.
_SENDER = _ROOT / "docker" / "smoke" / "send_adt.py"

#: The engine files engine PR 2284 (7ecc79ceac) changed. It also changed docs/SECURITY.md and two
#: tests, which trip no arm either.
PR_2284_ENGINE_FILES = (
    "messagefoundry/__main__.py",
    "messagefoundry/api/app.py",
    "messagefoundry/auth/trust_anchors.py",
)

#: A repo path a step runs: repo-relative, or under a root the steps reach the checkout by.
#: In-container paths such as /rig/rigadmin.py are not repo paths and are not matched.
_STEP_PATH = re.compile(
    r"(?:\$PWD/|\$\{PWD\}/|\$\(pwd\)/|\$GITHUB_WORKSPACE/|\$\{GITHUB_WORKSPACE\}/"
    r"|\$\{\{\s*github\.workspace\s*\}\}/|/repo/|\./|(?<![\w/.$-]))"
    r"((?:harness|scripts|tests)/[\w./-]+\.(?:py|sh|ps1))"
)
#: A repo module a step runs with ``python -m``.
_STEP_MODULE = re.compile(r"-m\s+((?:harness|scripts|tests)(?:\.\w+)+)")


@functools.cache
def _docker_pattern() -> re.Pattern[str]:
    """The pull-request arm's pattern for ``docker``, from ``.github/ci-paths/docker.txt``.

    Anchored on the LAST ``docker=true`` emission: the workflow_dispatch arm emits one first, with
    no matcher in front of it. The last ``paths_match`` before the emission is the arm that decides
    it.
    """
    return re.compile(changes_arm_pattern("docker", "dockerignore"))


def gate(changed: list[str]) -> bool:
    """Mirror of the shell decision: ``echo "$changed" | grep -qEf LIST`` over one path per line."""
    pattern = _docker_pattern()
    return any(pattern.search(path) for path in changed)


def _module_file(module: str, *, run: bool = False) -> str | None:
    """The repo path a dotted module name resolves to, or None.

    ``run`` is for ``python -m``, which runs a package's ``__main__.py``. An import runs its
    ``__init__.py`` instead, and ``tests`` has none, so a module there is only ever a ``.py``.
    """
    base = module.replace(".", "/")
    candidates = [f"{base}.py", f"{base}/__init__.py"]
    if run:
        candidates.insert(0, f"{base}/__main__.py")
    return next((c for c in candidates if (_ROOT / c).is_file()), None)


def _entrypoint_modules() -> set[str]:
    """The repo path of the module each exec-form ENTRYPOINT in the image runs with ``-m``."""
    found: set[str] = set()
    for line in _DOCKERFILE.read_text(encoding="utf-8").splitlines():
        if line.startswith("ENTRYPOINT "):
            try:
                argv = json.loads(line.removeprefix("ENTRYPOINT "))
                module = str(argv[argv.index("-m") + 1])
            except (ValueError, IndexError):
                pytest.fail(
                    f"an ENTRYPOINT is not a one-line exec form running `python -m <module>`, so "
                    f"this test cannot name the module the gate must admit: {line}"
                )
            path = _module_file(module, run=True)
            assert path, f"an ENTRYPOINT runs `-m {module}`, which names no file in the tree"
            found.add(path)
    return found


_REPO_ROOTS = frozenset({"harness", "scripts", "tests"})


def _repo_imports(source: str, roots: frozenset[str] = _REPO_ROOTS) -> set[str]:
    """The modules under ``roots`` (by default ``harness``/``scripts``/``tests``) that ``source``
    imports, wherever the import sits, as repo paths.

    ``from pkg import name`` may name a submodule or an attribute, so the submodule is tried first.
    """
    found: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.ImportFrom) and node.module:
            tries = [[f"{node.module}.{alias.name}", node.module] for alias in node.names]
        elif isinstance(node, ast.Import):
            tries = [[alias.name] for alias in node.names]
        else:
            continue
        for names in tries:
            if names[0].split(".")[0] in roots:
                resolved = next((r for n in names if (r := _module_file(n))), None)
                if resolved:
                    found.add(resolved)
    return found


_ENGINE_ROOT = frozenset({"messagefoundry"})


#: The engine package the gate admits whole, as BACKLOG #8269 asks: importing ``parsing.peek`` runs
#: ``parsing/__init__.py``, which imports nearly every module in the package.
_SENDER_PACKAGE = "messagefoundry/parsing/"

#: Run in a fresh interpreter: import each module named after the repo root, then print the file of
#: every engine module that loaded. Measured, not read from the source, since an import also runs
#: each enclosing package's ``__init__`` and whatever that imports.
_LOADED = (
    "import importlib, sys\n"
    "sys.path.insert(0, sys.argv[1])\n"
    "for name in sys.argv[2:]:\n"
    "    importlib.import_module(name)\n"
    "for name, module in sorted(sys.modules.items()):\n"
    "    path = getattr(module, '__file__', None)\n"
    "    if name.split('.')[0] == 'messagefoundry' and path:\n"
    "        print(path)\n"
)


@functools.cache
def _sender_closure() -> frozenset[str]:
    """The engine module files importing the smoke sender's engine imports loads, as repo paths.

    The sender's imports are read out of its source; what they load is measured in a fresh,
    isolated interpreter, so a package ``__init__`` on the way counts, as it does in the image."""
    paths = _repo_imports(_SENDER.read_text(encoding="utf-8"), _ENGINE_ROOT)
    names = [p.removesuffix(".py").removesuffix("/__init__").replace("/", ".") for p in paths]
    proc = subprocess.run(  # noqa: S603  # nosec B603 - this interpreter, fixed argv
        [sys.executable, "-I", "-c", _LOADED, str(_ROOT), *names],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    loaded = {Path(line).resolve() for line in proc.stdout.splitlines() if line}
    outside = sorted(str(p) for p in loaded if not p.is_relative_to(_ROOT))
    assert not outside, f"the sender's engine imports loaded from outside the checkout: {outside}"
    return frozenset(p.relative_to(_ROOT).as_posix() for p in loaded)


def _scripts_run_by_docker_smoke() -> set[str]:
    """Repo files the ``docker-smoke`` steps run, and the repo helpers those files import."""
    run: set[str] = set()
    for step in jobs_of("ci.yml")["docker-smoke"]["steps"]:
        executable = "\n".join(
            line
            for line in str(step.get("run", "")).splitlines()
            if not line.lstrip().startswith("#")
        )
        run.update(_STEP_PATH.findall(executable))
        run.update(p for m in _STEP_MODULE.findall(executable) if (p := _module_file(m, run=True)))
    # The import closure, to a fixed point, so a helper's own helper is reached too.
    todo = list(run)
    while todo:
        path = todo.pop()
        if path.endswith(".py"):
            new = _repo_imports((_ROOT / path).read_text(encoding="utf-8")) - run
            run |= new
            todo.extend(new)
    return run


def test_every_entrypoint_module_trips_the_gate() -> None:
    entries = _entrypoint_modules()
    assert entries, "docker/Dockerfile has no exec-form ENTRYPOINT line; this test has drifted"
    assert len(entries) == 1, f"the image's ENTRYPOINT lines run different modules: {entries}"
    missed = sorted(path for path in entries if not gate([path]))
    assert not missed, f"editing the image's ENTRYPOINT module does not run the smoke: {missed}"


def test_the_pr_2284_engine_files_trip_the_gate() -> None:
    """Each file alone, so dropping any one of the three arms reds here."""
    assert len(PR_2284_ENGINE_FILES) >= 3, (
        f"PR 2284 changed three engine files: {PR_2284_ENGINE_FILES}"
    )
    missed = [path for path in PR_2284_ENGINE_FILES if not gate([path])]
    assert not missed, f"these PR 2284 files no longer run the docker smoke: {missed}"


def test_every_script_the_smoke_steps_run_trips_the_gate() -> None:
    run = _scripts_run_by_docker_smoke()
    assert run, "no repo file was read from the docker-smoke steps"
    floor = {
        "harness/load/rigadmin.py",
        "scripts/ci/make_syslog_ca_crl.py",
        "tests/_phi_gate_provisions.py",
    }
    assert floor <= run, (
        f"the step parsing in _scripts_run_by_docker_smoke has drifted; it found {sorted(run)}"
    )
    missed = sorted(path for path in run if not gate([path]))
    assert not missed, (
        f"the docker-smoke steps run these files, and editing one does not run the job: {missed}"
    )


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ('python3 ./scripts/ci/check-image.py "$x"', "scripts/ci/check-image.py"),
        ("bash $GITHUB_WORKSPACE/scripts/ci/probe.sh", "scripts/ci/probe.sh"),
        ('-v "$PWD/harness/load/rigadmin.py:/rig/rigadmin.py:ro"', "harness/load/rigadmin.py"),
        ("python /repo/scripts/ci/make_syslog_ca_crl.py /out", "scripts/ci/make_syslog_ca_crl.py"),
        ('python3 "${PWD}/scripts/ci/x.py"', "scripts/ci/x.py"),
        ("python ${{ github.workspace }}/scripts/ci/y.py", "scripts/ci/y.py"),
        ("python $(pwd)/scripts/ci/z.py", "scripts/ci/z.py"),
    ],
)
def test_the_step_path_reader_on_planted_lines(line: str, expected: str) -> None:
    """The shapes a new smoke step may use, so a new script cannot slip past the reader."""
    assert _STEP_PATH.findall(line) == [expected]


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("from tests._phi_gate_provisions import make", {"tests/_phi_gate_provisions.py"}),
        ("from tests import _phi_gate_provisions", {"tests/_phi_gate_provisions.py"}),
        ("import harness.load.rigadmin", {"harness/load/rigadmin.py"}),
        ("from harness.load import rigadmin", {"harness/load/rigadmin.py"}),
        ("import json\nfrom messagefoundry import pki", set()),
    ],
)
def test_the_import_reader_on_planted_sources(source: str, expected: set[str]) -> None:
    """A submodule named in ``from pkg import name`` resolves to its own file, not the package."""
    assert _repo_imports(source) == expected


def test_the_step_path_reader_skips_in_container_paths() -> None:
    assert _STEP_PATH.findall("docker exec mefor python /smoke/send_adt.py /rig/rigadmin.py") == []


def test_every_engine_module_the_smoke_sender_runs_trips_the_gate() -> None:
    """BACKLOG #8269: the sender reads the ACK through Peek, so the modules it runs are on the
    smoke's path as much as the start path is."""
    closure = _sender_closure()
    # parsing/__init__.py is the control for review round 1: an import runs its package's
    # __init__, which a reader of the sender's own source alone never sees.
    expected = {
        "messagefoundry/mllpcodec.py",
        "messagefoundry/parsing/peek.py",
        "messagefoundry/parsing/__init__.py",
    }
    assert expected <= closure, (
        f"the sender's import reader has drifted; it found {sorted(closure)}"
    )
    assert len(closure) >= 3, closure  # the walk below has a population
    missed = sorted(path for path in closure if not gate([path]))
    assert not missed, (
        f"the smoke sender runs these, and editing one does not run the job: {missed}"
    )


def test_the_gate_admits_no_other_engine_source() -> None:
    """The regex and START_PATH_MODULES are one list in two places, held equal over the tree.

    A widening shows as "only in the regex". A named module that was renamed or removed, or that
    the regex stopped admitting, shows as "only in the list", because only existing files are
    walked.
    """
    engine = {p.relative_to(_ROOT).as_posix() for p in (_ROOT / "messagefoundry").rglob("*.py")}
    assert len(engine) > len(START_PATH_MODULES), "found too few engine sources; the rglob drifted"
    admitted = {path for path in engine if gate([path])}
    package = {path for path in engine if path.startswith(_SENDER_PACKAGE)}
    named = START_PATH_MODULES | _sender_closure() | package
    assert admitted == named, (
        "the docker arm admits a different engine set from START_PATH_MODULES, the smoke "
        f"sender's engine imports and {_SENDER_PACKAGE}. "
        f"Only in the regex: {sorted(admitted - named)}. "
        f"Only in the lists: {sorted(named - admitted)}. A module only in a list "
        "may have been renamed: name the one that took over its start-time work, in both places."
    )


@pytest.mark.parametrize(
    ("path", "why"),
    [
        ("CONTRIBUTING.md", "a root docs file the image never COPYs"),
        ("docs/BACKLOG.md", "the ledger stub"),
        ("tests/test_api_auth.py", "an engine test runs on the `test` legs, not in the image"),
        ("harness/load/corpus.py", "a harness file the smoke steps do not run"),
        ("messagefoundry/pipeline/engine.py", "an engine module outside the named set"),
        ("messagefoundry/auth/service.py", "left out on purpose; ci.yml's comment says why"),
        ("messagefoundry/api/application.py", "SHAPE: matches only if `app` loses its `\\.py$`"),
        ("messagefoundry/pki_extra.py", "SHAPE: matches only if `pki` loses its `\\.py$`"),
    ],
)
def test_the_gate_refuses(path: str, why: str) -> None:
    assert not gate([path]), f"the docker arm admits {path}: {why}"


@pytest.mark.parametrize(
    "path", ["docker/Dockerfile", ".dockerignore", "pyproject.toml", ".github/workflows/ci.yml"]
)
def test_the_existing_arms_still_trip_the_gate(path: str) -> None:
    """The control for the refusals above: the arms that were there before #3455 still fire."""
    assert gate([path]), f"the docker arm no longer admits {path}"


#: A COPY or ADD instruction, any case, after line continuations are joined: its leading
#: ``--flag`` options, then its arguments, the last of which is the destination.
_COPY = re.compile(
    r"^[ \t]*(?:COPY|ADD)[ \t]+(?P<flags>(?:--\S+[ \t]+)*)(?P<args>.+)$", re.M | re.I
)


#: The start of a heredoc on an instruction line: ``<<EOF``, ``<<-EOF`` or a quoted word. Not a
#: here-string (``<<<``), and not a shift such as ``1<<2``, whose word does not start with a letter.
_HEREDOC = re.compile(r"""(?<!<)<<-?["']?(?P<word>[A-Za-z_][\w-]*)["']?""")


def _checkout_sources_copied(dockerfile: str) -> list[str]:
    """Each source a COPY or ADD instruction reads from the build context, in file order.

    Reads the shell form and the JSON form, and an instruction continued over several lines with
    a trailing backslash, the default escape character. Comment lines go first, as Docker drops
    them before it joins continuations, and a heredoc body is skipped, so neither is read as an
    instruction. A leading ``./`` is dropped from a source. A ``--from`` copy reads another build
    stage, not the checkout, so it is skipped. Blank lines go too: Docker skips one inside a
    continuation. Not read, at least: a heredoc SOURCE, and a
    ``# escape=`` directive that changes the escape character.
    """
    kept: list[str] = []
    terminator: str | None = None
    for line in dockerfile.splitlines():
        if terminator is not None:
            if line.strip() == terminator:
                terminator = None
            continue
        if line.lstrip().startswith("#") or not line.strip():
            continue
        kept.append(line)
        heredoc = _HEREDOC.search(line)
        if heredoc:
            terminator = heredoc.group("word")
    joined = re.sub(r"\\[ \t]*\n", " ", "\n".join(kept))
    found: list[str] = []
    for match in _COPY.finditer(joined):
        if "--from" in match.group("flags"):
            continue
        args = match.group("args").strip()
        if args.startswith("["):
            try:
                tokens = [str(t) for t in json.loads(args)]
            except json.JSONDecodeError:
                pytest.fail(f"a JSON-form COPY does not parse, so its sources are unread: {args}")
        else:
            tokens = args.split()
        found += [token.removeprefix("./") for token in tokens[:-1]]
    return found


def _root_files_the_image_copies() -> set[str]:
    """Every repo-ROOT file a Dockerfile COPY line reads from the checkout (BACKLOG #5472).

    A root file only: a directory source (``messagefoundry``) is the start-path set above, and a
    nested source (``docker/locks/...``) sits under an arm of its own.
    """
    sources = _checkout_sources_copied(_DOCKERFILE.read_text(encoding="utf-8"))
    return {s for s in sources if "/" not in s and (_ROOT / s).is_file()}


@pytest.mark.parametrize(
    ("dockerfile", "expected"),
    [
        ("COPY pyproject.toml README.md ./\n", ["pyproject.toml", "README.md"]),
        ("COPY pyproject.toml \\\n    README.md \\\n    ./\n", ["pyproject.toml", "README.md"]),
        ('COPY ["LICENSE", "NOTICE", "./"]\n', ["LICENSE", "NOTICE"]),
        ('COPY --chown=0:0 ["LICENSE", "./"]\n', ["LICENSE"]),
        ("copy --chmod=644 NOTICE /src/\n", ["NOTICE"]),
        ("ADD README.md /src/\n", ["README.md"]),
        ("COPY --from=builder /opt/venv /opt/venv\n", []),
        ("RUN echo COPY LICENSE ./\n", []),
        (
            "COPY pyproject.toml \\\n# the readme\n    README.md ./\n",
            ["pyproject.toml", "README.md"],
        ),
        ("# see C:\\\nCOPY LICENSE ./\n", ["LICENSE"]),
        ("COPY ./README.md ./messagefoundry ./\n", ["README.md", "messagefoundry"]),
        ("RUN <<EOF\ncopy NOTICE /tmp/x\nEOF\nCOPY LICENSE ./\n", ["LICENSE"]),
        ("RUN <<END-OF-FILE\nadd x y\nEND-OF-FILE\nCOPY LICENSE ./\n", ["LICENSE"]),
        ("RUN echo $((1<<2))\nCOPY CHANGELOG.md ./\n", ["CHANGELOG.md"]),
        ("RUN cat <<<hello\nCOPY CHANGELOG.md ./\n", ["CHANGELOG.md"]),
        ("COPY README.md \\\n\n    CHANGELOG.md ./\n", ["README.md", "CHANGELOG.md"]),
    ],
)
def test_the_copy_reader_on_planted_dockerfiles(dockerfile: str, expected: list[str]) -> None:
    """The shapes a COPY may take, so a source spelled across lines or as JSON is not missed."""
    assert _checkout_sources_copied(dockerfile) == expected


def test_every_licence_and_readme_the_image_build_reads_trips_the_gate() -> None:
    """The image builds the engine wheel, which reads pyproject's ``readme`` and every
    ``license-files`` entry by name, so a rename or a removal fails the image build. Each one the
    image COPYs, as a file or inside a copied directory, must run the smoke. Before #5472's fix the
    vendored defusedxml LICENSE, inside the copied ``messagefoundry`` tree, did not."""
    project = tomllib.loads((_ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    named = {project["readme"], *project["license-files"]}
    sources = _checkout_sources_copied(_DOCKERFILE.read_text(encoding="utf-8"))
    copied = sorted(
        path
        for path in named
        if any(path == s or path.startswith(s.rstrip("/") + "/") for s in sources)
    )
    assert copied, f"the readers found none of {sorted(named)} copied; they have gone blind"
    assert "messagefoundry/_vendor/defusedxml/LICENSE" in copied, (
        f"the readers found {copied} copied of {sorted(named)}; they have drifted"
    )
    missed = [path for path in copied if not gate([path])]
    assert not missed, f"the image's wheel build reads these, yet editing one skips it: {missed}"


def test_every_root_file_the_image_copies_trips_the_gate() -> None:
    """The builder stage COPYs README.md, LICENSE and NOTICE beside pyproject.toml, and the engine
    build reads them by name, so a rename or a removal fails the image build. Before BACKLOG #5472
    only pyproject.toml matched, so a PR touching only one of the other three skipped this job."""
    copied = _root_files_the_image_copies()
    assert len(copied) >= 4, f"the COPY reader found only {sorted(copied)}; it has gone blind"
    assert {"pyproject.toml", "README.md", "LICENSE", "NOTICE"} <= copied, (
        f"the Dockerfile COPY reader found {sorted(copied)}; it has drifted from the Dockerfile"
    )
    missed = sorted(path for path in copied if not gate([path]))
    assert not missed, (
        f"the image COPYs these root files, yet editing one skips the smoke: {missed}"
    )


@pytest.mark.parametrize(
    "path",
    [
        "README.md.orig",
        "LICENSE-3RD",
        "NOTICE.txt",
        "docs/README.md",
        "COMMERCIAL-LICENSE",
        "messagefoundry/_vendor/defusedxml/LICENSE.txt",
    ],
)
def test_the_root_file_arm_is_anchored(path: str) -> None:
    """SHAPE: each matches only if the root-file alternation loses its ``$`` or its ``^``."""
    assert not gate([path]), f"the docker arm admits {path}"


def test_the_arm_reader_follows_a_repointed_workflows_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A test that repoints ``WORKFLOWS`` must read the file it pointed at, not a cached pattern of
    the real ci.yml (BACKLOG #5472). The arm reader was memoised on its arguments alone. It is
    here, not in the tooling tier, because an edit to tests/_workflow_contexts.py alone trips no
    tooling arm."""
    real = changes_arm_pattern("docker", "dockerignore")
    planted = "^planted/dockerignore"
    workflows = tmp_path / "workflows"
    workflows.mkdir()
    step = 'if paths_match docker; then\necho "docker=true" >> "$GITHUB_OUTPUT"\n'
    (workflows / "ci.yml").write_text(step, encoding="utf-8")
    # The arm's list, beside the repointed workflows dir as .github/ci-paths/ is (BACKLOG #5472).
    (tmp_path / "ci-paths").mkdir()
    (tmp_path / "ci-paths" / "docker.txt").write_bytes(f"{planted}\n".encode())
    monkeypatch.setattr(workflow_contexts, "WORKFLOWS", workflows)
    assert changes_arm_pattern("docker", "dockerignore") == f"(?:{planted})" != real


def test_a_parsed_workflow_is_a_fresh_copy_each_call() -> None:
    """The parse is memoised, so each caller must get its own copy to mutate (BACKLOG #5472)."""
    first = workflow_contexts.load_workflow("ci.yml")
    second = workflow_contexts.load_workflow("ci.yml")
    assert first == second
    assert first is not second
    first["jobs"]["changes"]["steps"].append({"planted": True})
    again = workflow_contexts.load_workflow("ci.yml")
    assert again == second, "a mutation of one caller's parse reached the next caller's"


# ---- .dockerignore (BACKLOG #5996) ----------------------------------------------------------------
#
# THE RULE IMPLEMENTED, read from moby/patternmatcher, the matcher BuildKit and the classic builder
# read .dockerignore with, with no new dependency:
#   - a leading byte-order mark is dropped and the file split on newlines; a line starting with
#     ``#`` is skipped, then a line is trimmed and a blank one skipped; a leading ``!`` re-includes,
#     and a bare ``!`` fails the reader as the builder refuses it; the pattern is then cleaned (``posixpath.normpath`` standing in for Go's
#     ``filepath.Clean``) and one leading ``/`` dropped, so every pattern is anchored at the
#     build-context ROOT. Unlike .gitignore, a pattern with no slash does NOT match at any depth.
#   - ``**`` matches any number of path segments, zero included; ``*`` matches within one segment;
#     ``?`` matches one character other than ``/``; every other character is literal.
#   - a path is excluded when the LAST rule that matches it, or any of its parent directories, is
#     not a ``!`` rule, which is how an excluded directory takes its whole subtree with it.
# Limits, at least: a ``[...]`` character class, a ``\`` escape and a ``**`` that is not a whole
# path segment (``**.py``) are not implemented, so a file that uses one fails the reader rather
# than being misread; Go's ``filepath.Clean`` and
# ``normpath`` differ on a leading ``//``; and the builder's own walk, which may skip an excluded
# directory without reading a ``!`` rule beneath it, is modelled only by its outcome per file.


#: One .dockerignore rule: whether it excludes (``False`` for a ``!`` rule), and its compiled form.
_Rule = tuple[bool, re.Pattern[str]]
#: The UTF-8 byte-order mark the builder trims from line 1. Built by ``chr``, not written as a
#: literal, because tests/test_ci_path_lists.py greps this module's str literals as path text.
_BOM = chr(0xFEFF)


def _glob_regex(pattern: str) -> str:
    """The anchored regex for one cleaned .dockerignore pattern, per the rule above."""
    regex, i = "", 0
    while i < len(pattern):
        if pattern.startswith("**", i):
            # Only a `**` that is a whole segment is modelled; the builder treats a partial one,
            # such as a leading `**.py`, as a bare suffix match this reader does not implement.
            if (i > 0 and pattern[i - 1] != "/") or pattern[i + 2 : i + 3] not in ("", "/"):
                pytest.fail(f"this reader models only a whole-segment `**`: {pattern!r}")
            i += 2
            if pattern.startswith("/", i):
                i += 1
            regex += ".*" if i == len(pattern) else "(?:.*/)?"
            continue
        char = pattern[i]
        regex += "[^/]*" if char == "*" else "[^/]" if char == "?" else re.escape(char)
        i += 1
    return f"^{regex}$"


def _dockerignore_rules(text: str) -> tuple[_Rule, ...]:
    """Each rule of a .dockerignore, in file order."""
    rules: list[_Rule] = []
    # Go's line scanner splits on "\n" alone; str.splitlines would also split on form feeds and
    # other separators. A trailing "\r" goes with the strip below.
    for raw in text.removeprefix(_BOM).split("\n"):
        if raw.startswith("#"):
            continue
        line = raw.strip()
        if not line:
            continue
        excludes = not line.startswith("!")
        if not excludes:
            line = line[1:].strip()
            if not line:
                pytest.fail("a bare `!` line, which the builder refuses as an illegal pattern")
        if "[" in line or "\\" in line:
            pytest.fail(f"this reader implements no `[...]` class or `\\` escape: {raw!r}")
        pattern = posixpath.normpath(line).removeprefix("/")
        rules.append((excludes, re.compile(_glob_regex(pattern))))
    return tuple(rules)


def _excluded(path: str, rules: tuple[_Rule, ...]) -> bool:
    """Whether the rules keep ``path``, relative to the context root, out of the build context."""
    parts = path.split("/")
    candidates = ["/".join(parts[: n + 1]) for n in range(len(parts))]
    verdict = False
    for excludes, compiled in rules:
        # fullmatch, as Go's `$` matches only at the end of text, not before a final newline.
        if any(compiled.fullmatch(candidate) for candidate in candidates):
            verdict = excludes
    return verdict


@functools.cache
def _repo_rules() -> tuple[_Rule, ...]:
    # Bytes, decoded without newline translation, so a lone "\r" stays inside its line as it does
    # for the builder, rather than splitting one rule into two that each look valid.
    rules = _dockerignore_rules(_DOCKERIGNORE.read_bytes().decode("utf-8"))
    assert rules, ".dockerignore read as no rules; the reader has gone blind"
    return rules


@pytest.mark.parametrize(
    ("ignore", "path", "expected"),
    [
        ("*.db", "x.db", True),
        ("*.db", "a/x.db", False),
        ("**/*.db", "x.db", True),
        ("**/*.db", "a/b/x.db", True),
        ("/docs/", "docs/a/b.md", True),
        ("docs", "a/docs/b.md", False),
        ("x/**/y", "x/y", True),
        ("x/**/y", "x/a/b/y", True),
        ("docs/**", "docs/a/b.md", True),
        ("a?c", "abc", True),
        ("a?c", "a/c", False),
        ("**/.env.*", ".env.local", True),
        ("**/.env.*", "x/my.env.local", False),
        ("**/.git", ".git", True),
        ("**/.git", "a/b/.git/config", True),
        ("**/.git", "a/foo.git", False),
        (_BOM + "*.db", "x.db", True),
        ("*.env\n!keep.env", "keep.env", False),
        ("!keep.env\n*.env", "keep.env", True),
        ("# *.env\n", "a.env", False),
    ],
)
def test_the_dockerignore_reader_on_planted_rules(ignore: str, path: str, expected: bool) -> None:
    """The control for the reader: the rules stated above, each on a planted file."""
    assert _excluded(path, _dockerignore_rules(ignore)) is expected


def test_the_dockerignore_reader_anchors_at_the_end_of_text() -> None:
    """Go's ``$`` does not match before a final newline, so neither may the reader's."""
    assert not _excluded("x.db" + chr(10), _dockerignore_rules("*.db"))


@pytest.mark.parametrize("ignore", ["**.py", "a**/b", "a/**b", "!"])
def test_the_dockerignore_reader_refuses_what_it_does_not_model(ignore: str) -> None:
    with pytest.raises(pytest.fail.Exception):
        _dockerignore_rules(ignore)


@pytest.mark.parametrize(
    "path",
    [
        "docker/secrets.env",
        "x.db",
        "some/dir/x.db",
        "some/dir/x.db-wal",
        "some/dir/x.db-shm",
        "var/log/engine.log",
        ".env",
        "x/.env",
        "x/app.env",
        ".env.production",
        "x/.env.local",
        "key.pfx",
        "a/b/key.pfx",
        "a/b/key.p12",
        "a/b/key.pem",
        "a/b/key.key",
        "tls/key.pem.renewing",
        "tls/key.pem.prior",
        "tls/key.pem.replaced",
        "tls/api.key.renewing",
        "tls/api.key.prior",
        "tls/api.key.replaced",
        "bootstrap-admin.txt",
        "x/bootstrap-admin.txt",
        "docker/secrets.env.bak",
        "x/store.db-journal",
        "docker/messagefoundry.db.bak",
        "logs/engine.log.1",
        "logs/engine.log.broken-20261130T000000Z-1",
        "logs/engine.log.gz",
        "logs/app.txt.gz",
        "backups/mefor-backup-dev-20261130T000000Z.mfbak",
        "backups/mefor-backup-dev-20261130T000000Z.mfbak.part",
        "backups/mefor-backup-dev-20261130T000000Z.mfbak.plain",
        "backups/mefor-backup-dev-20261130T000000Z.mfbak.plain.part",
        "backups/mefor-backup-dev-20261130T000000Z.mfbak.failed",
        "backups/mefor-backup-dev-20261130T000000Z.mfbak.plain.failed",
        "data/mefor-backup-abc/archive.tar",
        "data/mefor-verify-abc/archive.tar",
        "data/mefor-restore-abc/archive.tar",
        "backups/.mefor-staging/archive.tar",
        "docker/secrets/MEFOR_API_TLS_KEY_PASSWORD",
        "config/secrets/MEFOR_API_TLS_KEY_PASSWORD",
        "docker/tls/api.crt",
        "docker/pg-tls/server.crt",
        "harness_io/received.hl7",
        "docker/harness_io/in/a.hl7",
        "docker/out/x.hl7",
        "_verify_feed/fixture.hl7",
    ],
)
def test_dockerignore_keeps_secrets_and_stores_out_at_any_depth(path: str) -> None:
    """With only root-only patterns such as ``*.db``, a build from the repo root by a client that
    sends the whole context, nested files included, would send a store, a key bundle or
    ``docker/secrets.env`` one directory down to the daemon (BACKLOG #5996)."""
    assert _excluded(path, _repo_rules()), f".dockerignore sends {path} into the build context"


@functools.cache
def _copied_tracked_files() -> tuple[str, ...]:
    """Every tracked file under a COPY source of either Dockerfile, or a skip naming why git could
    not list the tracked files. A skip raises, so it is never cached."""
    try:
        proc = subprocess.run(
            ["git", "-C", str(_ROOT), "ls-files", "-z"],
            capture_output=True,
            timeout=120,
            check=False,
        )
    except FileNotFoundError as exc:
        pytest.skip(f"git is not on PATH, so the tracked files cannot be listed: {exc}")
    except subprocess.TimeoutExpired:
        pytest.fail("git ls-files ran past 120 s, so the tracked files were not listed")
    # Git present but failing fails, not skips, so a refused checkout cannot hide the guard.
    stderr = proc.stderr.decode("utf-8", "backslashreplace").strip()
    assert proc.returncode == 0, f"git ls-files failed ({proc.returncode}): {stderr}"
    # Split the bytes, not a str: tests/test_ci_path_lists.py greps every str literal in this
    # module, and a NUL among them makes grep read its corpus as a binary file.
    tracked = [p.decode("utf-8") for p in proc.stdout.split(b"\0") if p]
    assert tracked, "git ls-files listed nothing; the guard below would be vacuous"
    sources = {
        source
        for dockerfile in (_DOCKERFILE, _SMOKE_DOCKERFILE)
        for source in _checkout_sources_copied(dockerfile.read_text(encoding="utf-8"))
    }
    assert {"messagefoundry", "docker/smoke/config"} <= sources, (
        f"the COPY reader found {sorted(sources)}; it has drifted from the Dockerfiles"
    )
    copied: list[str] = []
    for source in sorted(sources):
        under = [t for t in tracked if t == source or t.startswith(source.rstrip("/") + "/")]
        assert under, f"a COPY source names no tracked file, so nothing was checked: {source}"
        copied += under
    return tuple(copied)


def _copied_files_excluded(rules: tuple[_Rule, ...]) -> list[str]:
    """Each tracked file the images COPY that ``rules`` exclude."""
    return [path for path in _copied_tracked_files() if _excluded(path, rules)]


@pytest.mark.parametrize("dockerfile", [_DOCKERFILE, _SMOKE_DOCKERFILE])
def test_no_per_dockerfile_ignore_file_replaces_the_root_one(dockerfile: Path) -> None:
    """BuildKit reads ``<Dockerfile>.dockerignore`` beside a Dockerfile IN PLACE OF the root
    .dockerignore, so one would silently void every rule the tests above check."""
    beside = dockerfile.with_name(dockerfile.name + ".dockerignore")
    assert not beside.exists(), f"{beside} replaces the root .dockerignore for that build"


def test_dockerignore_excludes_no_tracked_file_the_images_copy() -> None:
    """An exclusion that matches a file the image COPYs drops it from the build, silently when the
    COPY names a directory, so a broad pattern could ship an engine missing a module. The control
    below names at least two such patterns and what each would drop."""
    excluded = _copied_files_excluded(_repo_rules())
    assert not excluded, f".dockerignore drops these files the images COPY: {excluded}"


@pytest.mark.parametrize(
    ("broad", "caught"),
    [
        ("**/*secret*", "messagefoundry/engine_secrets.py"),
        ("**/tls*", "messagefoundry/api/tls.py"),
        ("**/*.lock", "ci/locks/release-tools.lock"),
        ("**/send_adt.py", "docker/smoke/send_adt.py"),
    ],
)
def test_the_copied_file_guard_catches_a_broad_pattern(broad: str, caught: str) -> None:
    """The control for the guard above: a planted broad rule drops a file the images need."""
    rules = (*_repo_rules(), *_dockerignore_rules(broad))
    assert caught in _copied_files_excluded(rules)
