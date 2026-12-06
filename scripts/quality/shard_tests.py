# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Print the test files one test shard runs, one path per line.

quality-advisory.yml's `coverage-shard` matrix runs the suite in N jobs and the `coverage` job
combines their data. Each shard calls this with its own `--shard`, so the split must be a pure
function of the tree: every shard computes the same partition without talking to the others.

IN THE COVERAGE SPLIT A FILE GOES TO SHARD `crc32(path) mod N`; the other suites salt the hash.
The whole file, never part of one, so `--dist loadfile` inside a shard keeps its meaning: a
module's tests and its module-scoped fixtures stay together.
A new file lands on a shard without anyone editing a list, and no file moves when another is
added. The balance this buys is measured, not assumed; the workflow's `coverage-shard` header has
the numbers.

The file set is pytest's own: `testpaths` from pyproject.toml, its default `test_*.py` and
`*_test.py` patterns, and its default `norecursedirs`. tests/test_quality_shard_tests.py holds
the partition to that set, so a file pytest collects can never fall between two shards.

TOOLING FILES ARE LEFT OUT, by every suite but `--suite tooling`. The coverage step deselects them
with `-m 'not tooling'`, so a shard that held one would import and collect it for nothing, and the
balance would count files that do not run. The list is tests/tooling_manifest.txt, read through its
own parser.

`--suite engine` IS ci.yml's ENGINE `Tests (pytest)` STEP, split across the `test` job and the
`test-shards` job's matrix (BACKLOG #5247). It differs from the coverage split in these ways, each
a constant below. It leaves out the web console package, which that step subtracts with
`--ignore-glob` because the `webconsole` job runs it (BACKLOG #1027), so a shard naming one of its files would run
it twice. It holds the connscale smoke in test shard 1, because scripts/connscale_harvest.py joins
the smoke's readings to the `test (...)` jobs, and the herd floor is armed only there. And every
other file goes by a salted hash (`ENGINE_SALT`), because the unsalted one left test shard 3 the
merge queue's long pole.

`--suite tooling` IS ci.yml's `tooling` JOB, THE REPO HARNESS TIER, split across its legs, the
same 3 test shards on each OS (windows-2025 by owner ruling 2026-11-24).
It is the complement of the other two: exactly the files
tests/tooling_manifest.txt names, and nothing else. Its hash is SALTED, `crc32("<salt>:<path>")`,
because the unsalted hash split the measured tier badly; `TOOLING_SALT` below holds the
measurement, how the salt was chosen and when to choose again.

Either salt is still a pure function of the path, so it keeps the two properties this docstring
opens with: every test shard computes the same split alone, and no file moves when another is added.

`--check-collection` IS THE PARTITION GUARD, and it reads pytest's own collection rather than this
file's re-implementation of it. The arguments after `--` are the step's selection. It runs
`pytest --collect-only -q` with them, and fails if a file pytest collects is in no shard or a file
is in two. A listed file the suite collects nothing from is collected again BY NAME, as its shard
names it. Nothing there is right for marker deselection or a module-level skip, and is printed. Any
test there means a collection-time ignore (`collect_ignore`, an ignore hook, `--ignore-glob`), which
pytest skips for a named path, so its shard would run a file the suite ignores: that is a fault.
"""

from __future__ import annotations

import argparse
import fnmatch
import importlib.util
import re
import subprocess
import sys
import tomllib
import zlib
from collections.abc import Callable
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]

# pytest's defaults, as of pytest 9. pyproject.toml sets neither key, so these are what it collects.
_PYTHON_FILES = ("test_*.py", "*_test.py")
_NORECURSE = ("*.egg", ".*", "_darcs", "build", "CVS", "dist", "node_modules", "venv", "{arch}")

#: The engine step's `--ignore-glob`, matched against the same relative path.
ENGINE_EXCLUDE_GLOB = "*messagefoundry-webconsole*"
#: Held in shard 1 of the engine suite whatever their hash. The module docstring says why.
ENGINE_SUITE_SHARD_ONE = frozenset({"tests/test_connscale_smoke.py"})

#: The `--suite engine` salt, BACKLOG #5296 item 2. Measured on the 26 Windows engine junits
#: (windows-2022 and windows-2025) of all 13 green merge_group runs of 2026-12-05, 47451802621 to
#: 47553618227, 1722 files, the largest about 3.2 percent of the suite's test time. Unsalted, test
#: shard 3 was the slowest of the three on 22 of the 26, and a junit's worst test shard sat a
#: median 20 percent off the mean (5 to 35); on mean per-file times the split was 4113 / 3640 /
#: 4984 seconds against 4246, test shard 3 17 percent over. A Windows test shard 3 job was the
#: longest of all a run's jobs in 11 of the 13. This is the smallest non-negative integer that puts
#: every test shard within 5 percent of the mean on every one of the 26: at most 4.5 percent off,
#: and 4118 / 4327 / 4291 on mean per-file times. Junit time sets job time there: the 52
#: `test-shards` jobs fit 1.5 min + 5.84 min per 1000 junit seconds, and the 26 `test` jobs sat a
#: median 0.3 min over that fit; on Windows most of that job's extra steps are Linux-only and
#: skipped, and the ubuntu `test` job was not measured. The fit puts test shard 3 near 30.6 min
#: before and the slowest near 26.8 after. Ubuntu shares the split and did not choose the salt;
#: salted, the ubuntu junits of the last two runs read at most 3.2 percent off, against 21
#: unsalted. RE-PICK IT when a Windows engine test shard's junit test-time sum is observed more than
#: 15 percent off the mean of its leg's three on two merge_group runs, by the same search over every
#: Windows junit of at least three fresh runs. Drift is as TOOLING_SALT's. A re-pick, like this
#: salt, moves about two thirds of the files (this one 1140), so it also reshuffles which files
#: share a `--dist loadfile` worker: read the first reds after one against that.
ENGINE_SALT = "86"

#: The `--suite tooling` salt. On the windows-2025 tooling junit of CI run 45415735678 (job
#: 138521635567), 263 files, the largest about 6 percent of the tier's test time, the unsalted hash
#: split the 3 shards 3997 / 6900 / 4517 seconds, one 34 percent over the mean. This is the smallest
#: non-negative integer that puts every shard within 5 percent of the mean there: 4883 / 5208 / 5323
#: against 5138. About a quarter of salts land within 15 percent on that junit, so the unsalted
#: split was not unlucky, only ordinary. A file added later lands by its own hash and moves nothing, so the balance drifts
#: as the tier grows rather than jumping. RE-PICK IT when a windows-2025 test shard's
#: junit test-time sum is observed more than 15 percent off the mean of that OS's three (ubuntu
#: uses the same split, and its balance was not what chose the salt), by the same search over a fresh junit; a re-pick
#: moves files between shards, which costs nothing but a cold read of the next run's balance.
TOOLING_SALT = "9"

#: A node id's file, as `pytest --collect-only -q` prints it. A warnings-summary line is either
#: indented or reads `path:line`, so neither matches.
_NODE_FILE = re.compile(r"^([^\s:][^:]*\.py)::")


def collected_files(root: Path = _ROOT) -> list[str]:
    """Every file pytest would collect under `testpaths`, as sorted POSIX paths relative to root."""
    config = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    testpaths = config["tool"]["pytest"]["ini_options"]["testpaths"]
    found: set[str] = set()
    for testpath in testpaths:
        base = root / testpath
        for path in base.rglob("*.py"):
            rel_dirs = path.relative_to(base).parts[:-1]
            if any(fnmatch.fnmatch(part, pat) for part in rel_dirs for pat in _NORECURSE):
                continue
            if any(fnmatch.fnmatch(path.name, pat) for pat in _PYTHON_FILES):
                found.add(path.relative_to(root).as_posix())
    return sorted(found)


def tooling_files(root: Path = _ROOT) -> set[str]:
    """The tooling-tier entries, as tests/_tooling_manifest.py parses them."""
    spec = importlib.util.spec_from_file_location(
        "_tooling_manifest", root / "tests" / "_tooling_manifest.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return set(module.entries())


def shard_of(path: str, shards: int, salt: str = "") -> int:
    """The 1-based test shard a test file belongs to, hashing `<salt>:<path>` when a salt is given.

    CRC-32, not Python's `hash()`, which is salted per process and would give every runner a
    different split. Not a cryptographic hash either: nothing here is secret or adversarial, and the
    crypto-inventory gate rightly asks for an entry for every one."""
    key = f"{salt}:{path}" if salt else path
    return zlib.crc32(key.encode("utf-8")) % shards + 1


def assign(path: str, shards: int, suite: str) -> int | None:
    """The shard `suite` would put `path` in, or `None` when the suite excludes it by path.

    Tooling membership is not decided here, so a number is no claim that the suite runs the file:
    `partition` gives the tooling suite only manifest files and every other suite none of them."""
    if suite == "tooling":
        return shard_of(path, shards, TOOLING_SALT)
    if suite == "engine":
        if fnmatch.fnmatch(path, ENGINE_EXCLUDE_GLOB):
            return None
        if path in ENGINE_SUITE_SHARD_ONE:
            return 1
        return shard_of(path, shards, ENGINE_SALT)
    return shard_of(path, shards)


def partition(shards: int, suite: str, root: Path = _ROOT) -> dict[int, list[str]]:
    """Every shard's files, keyed 1..shards: only the tooling files for `--suite tooling`, and the
    tooling files left out for every other suite."""
    tooling = tooling_files(root)
    split: dict[int, list[str]] = {n: [] for n in range(1, shards + 1)}
    for path in collected_files(root):
        runs = (path in tooling) == (suite == "tooling")
        shard = assign(path, shards, suite) if runs else None
        if shard is not None:
            split[shard].append(path)
    return split


def collected_by_pytest(output: str) -> set[str]:
    """The files `pytest --collect-only -q` printed at least one node id for."""
    found: set[str] = set()
    for line in output.splitlines():
        match = _NODE_FILE.match(line)
        if match:
            found.add(match.group(1).replace("\\", "/"))
    return found


def partition_faults(split: dict[int, list[str]], collected: set[str]) -> list[str]:
    """What is wrong with `split` against the files pytest itself `collected`. Empty means it holds."""
    if not collected:
        return ["pytest collected no test files, so there is nothing to compare the shards with"]
    owners: dict[str, list[int]] = {}
    for shard, files in split.items():
        for path in files:
            owners.setdefault(path, []).append(shard)
    faults = [
        f"{path} is in shards {nums}" for path, nums in sorted(owners.items()) if len(nums) > 1
    ]
    faults += [
        f"{path} is collected by pytest and in no shard" for path in sorted(collected - set(owners))
    ]
    return faults


#: `pytest` exits 5 when it collected nothing, which the re-collection of named files expects.
_NO_TESTS_COLLECTED = 5


def _collect(
    run: Callable[..., subprocess.CompletedProcess[str]], pytest_args: list[str]
) -> tuple[int, set[str]]:
    """`pytest --collect-only -q` under these arguments: its exit code and the files it collected."""
    # The argv is this interpreter's pytest plus the workflow's own selection, with no shell.
    done = run(  # noqa: S603  # nosec B603
        [
            sys.executable,
            "-m",
            "pytest",
            "--collect-only",
            "-q",
            "-p",
            "no:cacheprovider",
            *pytest_args,
        ],
        cwd=_ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if done.returncode not in (0, _NO_TESTS_COLLECTED):
        sys.stdout.write(done.stdout[-4000:])
        sys.stderr.write(done.stderr[-4000:])
    return done.returncode, collected_by_pytest(done.stdout)


def check_collection(
    shards: int,
    suite: str,
    pytest_args: list[str],
    run: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> int:
    """Exit 0 when the shards partition pytest's collection, 1 when they do not, 2 when unmeasured.

    `run` is the seam a test replaces, so a stub never reaches the process-wide `subprocess.run`."""
    split = partition(shards, suite)
    code, collected = _collect(run, pytest_args)
    if code != 0:
        print(f"pytest --collect-only exited {code}; nothing was compared", file=sys.stderr)
        return 2
    listed = {path for files in split.values() for path in files}
    sizes = ", ".join(f"shard {n} {len(files)}" for n, files in split.items())
    print(
        f"pytest collected tests from {len(collected)} files; the shards list {len(listed)} ({sizes})"
    )
    faults = partition_faults(split, collected)
    # A listed file the suite collected nothing from must collect nothing when NAMED either, the way
    # a shard names it. One that does was dropped by a collection-time ignore, which a named path
    # bypasses, so its shard would run a file the suite does not.
    quiet = sorted(listed - collected)
    if quiet:
        code, named = _collect(run, [*pytest_args, *quiet])
        if code not in (0, _NO_TESTS_COLLECTED):
            print(f"pytest --collect-only of the quiet files exited {code}", file=sys.stderr)
            return 2
        faults += [
            f"{path} is ignored by the suite but runs when a shard names it"
            for path in sorted(named)
        ]
        for path in sorted(set(quiet) - named):
            print(f"listed, and collects nothing named or not under this selection: {path}")
    for fault in faults:
        print(f"PARTITION BROKEN: {fault}", file=sys.stderr)
    return 1 if faults else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--shard", type=int, help="1-based shard index")
    parser.add_argument("--of", type=int, required=True, dest="shards", help="shard count")
    parser.add_argument("--suite", choices=("coverage", "engine", "tooling"), default="coverage")
    parser.add_argument(
        "--check-collection",
        action="store_true",
        help="compare every shard with pytest's own collection; pass the selection after --",
    )
    parser.add_argument("pytest_args", nargs="*", help="with --check-collection, the selection")
    args = parser.parse_args(argv)
    if args.shards < 1:
        parser.error(f"--of must be at least 1, got {args.shards}")
    if args.check_collection:
        if args.shard is not None:
            parser.error("--check-collection checks every shard, so it takes no --shard")
        return check_collection(args.shards, args.suite, args.pytest_args)
    if args.pytest_args:
        parser.error("only --check-collection reads pytest arguments")
    if args.shard is None or not 1 <= args.shard <= args.shards:
        parser.error(f"--shard must be between 1 and --of ({args.shards}), got {args.shard}")
    files = partition(args.shards, args.suite)[args.shard]
    if not files:
        # An empty shard would run pytest with no paths, which collects ALL of testpaths.
        print(f"shard {args.shard} of {args.shards} holds no test files", file=sys.stderr)
        return 1
    sys.stdout.write("".join(f"{path}\n" for path in files))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
