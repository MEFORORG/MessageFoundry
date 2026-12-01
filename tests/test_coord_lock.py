# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Tests for the cross-session operation mutex (``scripts/coord/lock.ps1``).

``git worktree add -b <name> <base>`` writes ``.git/config``, so two sessions creating worktrees at
once race ``.git/config.lock`` -- reproduced on Windows as "could not lock config file", leaving
orphaned branches behind. ``new.ps1`` now serializes that call through this lock.

The load-bearing test is ``test_eight_concurrent_claimants_never_hold_it_at_once``: it launches eight
real processes at once and asserts that no two are ever inside the critical section together, via a
CreateNew sentinel taken under the lock. Counting winners instead would test the scheduler -- a
straggler that arrives after the winner released wins legitimately, which is what made the earlier
form fail under CI load. Anything less than genuine concurrency would pass against a lock that does
not lock at all -- which is the failure mode this file exists to exclude.
The number is not arbitrary: a read-modify-write in this same codebase was measured silently losing 4
of 8 concurrent PowerShell writes, so eight is the shape already known to break the naive approach.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

import pytest

from tests._spawn_lock import spawn_burst

LOCK = Path(__file__).resolve().parents[1] / "scripts" / "coord" / "lock.ps1"

pytestmark = pytest.mark.skipif(
    shutil.which("pwsh") is None or os.name != "nt",
    reason="lock.ps1 needs pwsh on Windows",
)


def _git(cwd: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(cwd), *args], check=True, capture_output=True, text=True)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    r = tmp_path / "repo"
    r.mkdir()
    _git(r, "init", "-q")
    _git(r, "config", "user.email", "t@example.invalid")
    _git(r, "config", "user.name", "t")
    (r / "f.txt").write_text("x", encoding="utf-8")
    _git(r, "add", "f.txt")
    _git(r, "commit", "-qm", "init")
    return r


def _pwsh(
    script: str,
    timeout: int = 120,
    shell: str = "pwsh",
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [shell, "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
        env=env,
    )


@pytest.fixture(params=["pwsh", "powershell.exe"])
def shell(request: pytest.FixtureRequest) -> str:
    """Both editions, because Windows PowerShell 5.1 treats native stderr differently."""
    name: str = request.param
    if shutil.which(name) is None:
        pytest.skip(f"{name} is not on this host")
    return name


def _lock_file(repo: Path, name: str = "t") -> Path:
    common = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "--path-format=absolute", "--git-common-dir"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    lock_dir = Path(common) / "mefor-coord" / "locks"
    lock_dir.mkdir(parents=True, exist_ok=True)
    return lock_dir / f"{name}.lock"


def acquire(
    repo: Path,
    *,
    name: str = "t",
    timeout: int = 2,
    hold_ms: int = 0,
    barrier: Path | None = None,
    witness: Path | None = None,
    prove_owned: bool = False,
    attempted: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    """Take the lock, optionally hold it, release. Prints ACQUIRED on success.

    ``barrier`` makes concurrency REAL rather than assumed. Without it a claimant races for the lock
    the moment *its own* ``pwsh`` has booted, and cold-start times vary by far more than any
    reasonable hold: a straggler that arrives after the winner has already released then wins
    legitimately, and the caller sees two winners against a lock that never misbehaved. With it, the
    claimant signals readiness *after* start-up and waits for the go file, so pwsh cold-start time is
    excluded from the race. It does NOT cover Enter-CoordLock's own prologue: the ``git rev-parse``
    spawn runs after the gate and before the function starts its timeout clock, and under CPU load
    that alone spread the cohort's start by 645-2134 ms. ``witness`` is what makes the test sound
    despite that -- see the test below.
    """
    gate = ""
    if barrier is not None:
        gate = (
            f"[IO.File]::WriteAllText((Join-Path '{barrier}' \"ready-$PID\"), ''); "
            f"$bd = (Get-Date).AddSeconds(120); "
            f"while (-not (Test-Path (Join-Path '{barrier}' 'go'))) {{ "
            f"if ((Get-Date) -gt $bd) {{ throw 'barrier timeout' }}; "
            f"Start-Sleep -Milliseconds 10 }}; "
        )
    if attempted is not None:
        # Marks the SECOND real denial, so the function has already chosen to retry a pending file, then
        # blocks inside the create until the name clears. The wait is outside the function's 5 s window,
        # so a slow holder cannot turn this into a denial.
        gate += (
            "$realOpen = ${function:Open-CoordLockFile}; $script:denials = 0; "
            "function Open-CoordLockFile([string]$Path) { "
            "try { & $realOpen $Path } catch [UnauthorizedAccessException] { "
            "$script:denials++; if ($script:denials -ge 2) { "
            f"[IO.File]::WriteAllText('{attempted}', ''); "
            "$bd = (Get-Date).AddSeconds(90); "
            "while ((Test-Path -LiteralPath $Path) -and (Get-Date) -lt $bd) "
            "{ Start-Sleep -Milliseconds 20 } }; throw } }; "
        )
    enter = leave = ""
    if witness is not None:
        # Asserts the invariant the mutex actually PROMISES -- that two claimants are never inside the
        # critical section at once -- with no reference to a clock. CreateNew is the same atomic
        # test-and-set the lock itself uses, so a second simultaneous holder throws. NB: at this
        # hold/timeout ratio no second LEGITIMATE acquirer exists within a round, so "sentinel already
        # exists" can only mean overlap; lowering hold_ms re-arms a false positive in this bare catch.
        enter = (
            f"try {{ $w = [IO.File]::Open('{witness}', 'CreateNew', 'Write', 'None') }} "
            f"catch {{ Write-Error 'MUTEX-VIOLATED'; exit 9 }}; "
        )
        leave = f"$w.Dispose(); Remove-Item -LiteralPath '{witness}' -Force; "
    if prove_owned:
        # A returned path is not proof: the lock file must name THIS process.
        enter += (
            'try { if ((Get-Content -LiteralPath $l -Raw -EA Stop) -match "pid=$PID ") '
            "{ Write-Output 'OWNED' } } catch { }; "
        )
    script = (
        f". '{LOCK}'; "
        f"{gate}"
        f"$l = Enter-CoordLock -Name '{name}' -TimeoutSeconds {timeout} -Repo '{repo}'; "
        f"{enter}"
        f"Write-Output 'ACQUIRED'; "
        f"Start-Sleep -Milliseconds {hold_ms}; "
        f"{leave}"
        f"Exit-CoordLock $l"
    )
    return _pwsh(script, timeout=180)


def test_lock_can_be_taken_and_released(repo: Path) -> None:
    first = acquire(repo)
    assert "ACQUIRED" in first.stdout, first.stderr
    # Released, so an immediate second attempt must succeed -- a lock that never frees is a wedge.
    second = acquire(repo)
    assert "ACQUIRED" in second.stdout, second.stderr


def test_eight_concurrent_claimants_never_hold_it_at_once(repo: Path, tmp_path: Path) -> None:
    """Eight real processes, one lock, all reaching for it at the same instant.

    Asserts OCCUPANCY, not winner count. The barrier releases the cohort together, but each process
    then runs Enter-CoordLock's own prologue (a ``git rev-parse`` spawn) before its timeout clock
    starts, and nothing synchronizes that. A winner-count assertion tolerates only
    (hold - timeout) of that skew; under CPU load the skew was measured at 645-2134 ms, so counting
    winners tests the scheduler, not the mutex. Measured directly: in five multi-winner rounds the hold
    intervals were strictly DISJOINT -- the extra winners acquired legitimately, after release.

    The witness sentinel is what makes this sound. hold_ms is sized so that a lock which did not lock
    would put all eight inside the critical section together and trip it; the margin over the measured
    skew is (hold - timeout) = 7 s, ~3.3x. Validated both ways per the project's make-it-fail-first
    rule: with Enter-CoordLock stubbed to a no-op it FAILS 3/3 (7 violations each); against the real
    lock it PASSES 8/8 at 40 CPU burners -- the exact load at which the old assertion failed 8/12.
    Cost: the winner now holds for 8 s, so this test's floor wall-time is ~8-9 s on every run.
    """
    barrier = tmp_path / "barrier"
    barrier.mkdir()

    # Eight concurrent pwsh, and the winner holds for 8 s -- the same shape as the storm BACKLOG #1304
    # is about, found by sweeping the tier rather than by CI evidence. Nothing about the claimants
    # changes; the lock only keeps single-launch tests off these vCPUs while they run.
    with (
        spawn_burst("coord_lock.mutex_under_load x8"),
        ThreadPoolExecutor(max_workers=8) as pool,
    ):
        claims = [
            pool.submit(
                acquire,
                repo,
                timeout=1,
                hold_ms=8000,
                barrier=barrier,
                witness=tmp_path / "holder.sentinel",
            )
            for _ in range(8)
        ]
        deadline = time.monotonic() + 120
        while len(list(barrier.glob("ready-*"))) < 8:
            assert time.monotonic() < deadline, (
                f"only {len(list(barrier.glob('ready-*')))} of 8 claimants reached the barrier"
            )
            time.sleep(0.02)
        (barrier / "go").write_text("", encoding="utf-8")
        results = [c.result() for c in claims]

    violations = [r for r in results if "MUTEX-VIOLATED" in r.stderr]
    assert not violations, f"{len(violations)} claimants held the lock simultaneously"
    winners = [r for r in results if "ACQUIRED" in r.stdout]
    assert winners, "nobody acquired -- the lock is wedged"
    # Everyone else must FAIL, not silently proceed. Silent success is the bug.
    assert all(
        "Timed out" in r.stderr
        for r in results
        if "ACQUIRED" not in r.stdout and "MUTEX-VIOLATED" not in r.stderr
    )


def test_timeout_refuses_to_steal_and_names_the_holder(repo: Path) -> None:
    """On timeout it must fail loudly with the holder's identity -- never break the lock."""
    held = _lock_file(repo)
    held.write_text("pid=999999 host=OTHERBOX at=2026-07-29T00:00:00.0000000Z", encoding="utf-8")

    proc = acquire(repo, timeout=1)
    assert "ACQUIRED" not in proc.stdout
    assert "Timed out" in proc.stderr
    assert "pid=999999" in proc.stderr  # names the holder
    assert "NOT stealing" in proc.stderr
    # Its content, not just its name: a holder's file replaced by this call would still exist.
    assert "pid=999999" in held.read_text(encoding="utf-8"), "stealing re-opens the race"


def test_distinct_names_do_not_block_each_other(repo: Path) -> None:
    """One mutex per operation: an unrelated lock must not serialize against this one."""
    _lock_file(repo, "other").write_text("pid=1", encoding="utf-8")

    proc = acquire(repo, name="t", timeout=2)
    assert "ACQUIRED" in proc.stdout, proc.stderr


# A real FileStream that creates the file, then fails where a full disk would. FileStream buffers, so
# the failure can arrive at Write or only at Dispose. The finalizer path must not throw.
_FAILING_STREAM = r"""
Add-Type -TypeDefinition @'
using System.IO;
public class B4FailingStream : FileStream {
    private readonly bool onWrite; private bool thrown;
    public B4FailingStream(string p, bool onWrite)
        : base(p, FileMode.CreateNew, FileAccess.Write, FileShare.None) { this.onWrite = onWrite; }
    public override void Write(byte[] b, int o, int c) {
        if (onWrite) throw new IOException("simulated disk full on write");
        base.Write(b, o, c);
    }
    protected override void Dispose(bool disposing) {
        base.Dispose(disposing);
        if (disposing && !onWrite && !thrown) { thrown = true; throw new IOException("simulated disk full on close"); }
    }
}
'@
"""


@pytest.mark.parametrize(
    ("on_write", "message"),
    [(True, "simulated disk full on write"), (False, "simulated disk full on close")],
)
def test_a_failed_holder_write_removes_only_its_own_file_and_does_not_wedge(
    repo: Path, shell: str, on_write: bool, message: str
) -> None:
    """The failure must surface at once, and the file this call made must not block the next one.

    The caller's SilentlyContinue is what would let a failed write run on if the function's own Stop
    were lost.
    """
    flag = "$true" if on_write else "$false"
    script = (
        f". '{LOCK}'; {_FAILING_STREAM}\n"
        "$ErrorActionPreference = 'SilentlyContinue'\n"
        f"function Open-CoordLockFile([string]$Path) {{ New-Object B4FailingStream $Path, {flag} }}\n"
        f"$l = Enter-CoordLock -Name 't' -TimeoutSeconds 2 -Repo '{repo}'; Write-Output 'ACQUIRED'"
    )
    proc = _pwsh(script, shell=shell)
    assert "ACQUIRED" not in proc.stdout, proc.stdout
    assert message in proc.stderr, proc.stderr
    assert "Timed out" not in proc.stderr, proc.stderr
    assert not _lock_file(repo).exists(), "the orphaned lock would wedge every later caller"
    following = acquire(repo)
    assert "ACQUIRED" in following.stdout, following.stderr


def test_an_unexpected_create_failure_throws_and_leaves_the_holders_file(repo: Path) -> None:
    """A method failure of another type must stop here, not fall through to the cleanup."""
    held = _lock_file(repo)
    held.write_text("pid=999999 host=OTHERBOX at=2026-07-29T00:00:00.0000000Z", encoding="utf-8")
    script = (
        f". '{LOCK}'\n"
        "function Open-CoordLockFile([string]$Path) { [System.IO.File]::Open('', 'CreateNew') }\n"
        f"$l = Enter-CoordLock -Name 't' -TimeoutSeconds 1 -Repo '{repo}'; Write-Output 'ACQUIRED'"
    )
    proc = _pwsh(script, timeout=60)
    assert "ACQUIRED" not in proc.stdout, proc.stdout
    assert "pid=999999" in held.read_text(encoding="utf-8")


# Puts a real lock file into the NTFS delete-pending state. An ordinary File.Delete does not on this
# OS, because it uses POSIX semantics and frees the name at once, so this sets the legacy disposition
# with a second handle open. Measured: CreateNew then raises UnauthorizedAccessException, not IOException.
_DELETE_PENDING_HOLDER = r"""
Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices; using Microsoft.Win32.SafeHandles;
public static class B4Native {
  [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
  public static extern SafeFileHandle CreateFileW(string n, uint a, uint s, IntPtr sa, uint d, uint f, IntPtr t);
  [StructLayout(LayoutKind.Sequential)] public struct FDI { [MarshalAs(UnmanagedType.U1)] public bool DeleteFile; }
  [DllImport("kernel32.dll", SetLastError=true)]
  public static extern bool SetFileInformationByHandle(SafeFileHandle h, int c, ref FDI i, uint z);
}
'@
$r = [IO.File]::Open($env:B4_LOCK, 'Open', 'Read', [IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete)
$h = [B4Native]::CreateFileW($env:B4_LOCK, 0x00010000, 7, [IntPtr]::Zero, 3, 0, [IntPtr]::Zero)
$i = New-Object B4Native+FDI; $i.DeleteFile = $true
if (-not [B4Native]::SetFileInformationByHandle($h, 4, [ref]$i, 1)) { throw 'disposition not set' }
[Console]::Out.WriteLine('PENDING'); [Console]::Out.Flush()
$bound = (Get-Date).AddSeconds(90)
while (-not (Test-Path -LiteralPath $env:B4_RELEASE) -and (Get-Date) -lt $bound) { Start-Sleep -Milliseconds 20 }
$h.Dispose(); $r.Dispose()
"""


@contextmanager
def _delete_pending(lock: Path, release: Path) -> Iterator[None]:
    """Hold ``lock`` in delete-pending until ``release`` exists or the block ends."""
    lock.write_text("pid=1 host=DELETING at=2026-07-29T00:00:00.0000000Z", encoding="utf-8")
    holder = subprocess.Popen(
        ["pwsh", "-NoProfile", "-NonInteractive", "-Command", _DELETE_PENDING_HOLDER],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        env={**os.environ, "B4_LOCK": str(lock), "B4_RELEASE": str(release)},
    )
    try:
        assert holder.stdout is not None
        assert "PENDING" in holder.stdout.readline()
        yield
    finally:
        release.write_text("", encoding="utf-8")
        try:
            holder.wait(timeout=60)
        except subprocess.TimeoutExpired:
            holder.kill()
            holder.wait(timeout=10)
        if holder.stdout is not None:
            holder.stdout.close()


def test_a_delete_pending_lock_is_waited_out(repo: Path, tmp_path: Path) -> None:
    """The name clears when the last handle closes, so this is a wait and not a failure.

    The name is released only after the claimant's create has been denied twice with the file still
    there, so this cannot pass without the delete-pending branch choosing to retry. The claimant waits
    for the release inside its create, so no process's speed counts against the 5 s window.
    """
    barrier = tmp_path / "barrier"
    barrier.mkdir()
    release = tmp_path / "release"
    attempted = tmp_path / "attempted"
    with _delete_pending(_lock_file(repo), release), ThreadPoolExecutor(max_workers=1) as pool:
        claim = pool.submit(
            acquire, repo, timeout=30, barrier=barrier, prove_owned=True, attempted=attempted
        )
        deadline = time.monotonic() + 90
        while not list(barrier.glob("ready-*")):
            assert time.monotonic() < deadline, "the claimant never reached the barrier"
            time.sleep(0.02)
        (barrier / "go").write_text("", encoding="utf-8")
        while not attempted.exists():
            assert time.monotonic() < deadline, "the claimant was never denied"
            time.sleep(0.02)
        release.write_text("", encoding="utf-8")
        proc = claim.result()
    assert "OWNED" in proc.stdout, f"returned without holding the lock: {proc.stdout}{proc.stderr}"


def test_a_delete_pending_lock_that_outlasts_the_wait_names_no_false_holder(
    repo: Path, tmp_path: Path
) -> None:
    """The file's text belongs to a deleted lock, so printing it as the holder would be false."""
    release = tmp_path / "release"
    with _delete_pending(_lock_file(repo), release):
        proc = acquire(repo, timeout=1)
    assert "ACQUIRED" not in proc.stdout
    assert "access denied" in proc.stderr.lower(), proc.stderr
    assert "pending deletion" in proc.stderr, proc.stderr
    assert "held by" not in proc.stderr, proc.stderr


def test_a_genuine_denial_fails_at_once_and_names_no_holder(repo: Path) -> None:
    """A directory at the lock path raises the same exception as delete-pending and never clears."""
    _lock_file(repo).mkdir()
    counter = repo / "open-attempts.txt"
    script = (
        f". '{LOCK}'\n"
        "$realOpen = ${function:Open-CoordLockFile}\n"
        "function Open-CoordLockFile([string]$Path) { "
        f"[IO.File]::AppendAllText('{counter}', 'x'); & $realOpen $Path }}\n"
        f"$l = Enter-CoordLock -Name 't' -TimeoutSeconds 45 -Repo '{repo}'; Write-Output 'ACQUIRED'"
    )
    proc = _pwsh(script)
    assert "ACQUIRED" not in proc.stdout
    assert "access" in proc.stderr.lower(), proc.stderr
    assert "held by" not in proc.stderr, proc.stderr
    assert "Timed out" not in proc.stderr, proc.stderr
    assert counter.read_text(encoding="utf-8") == "x", "retried a denial that cannot clear"
    assert "directory" in proc.stderr.lower(), proc.stderr


def test_a_name_that_clears_after_the_first_second_is_acquired(repo: Path) -> None:
    """A pending file that goes away late must be retried, not reported as a denial on a free name.

    The stub's clock starts at the first denial, so a slow git prologue cannot use up the late-clearing
    delay before the function has seen the file. Its last denial lands after the file is gone, which
    is the read order that used to throw.
    """
    lock = _lock_file(repo)
    lock.write_text("pid=1 host=DELETING at=2026-07-29T00:00:00.0000000Z", encoding="utf-8")
    script = (
        f". '{LOCK}'\n"
        "$realOpen = ${function:Open-CoordLockFile}\n"
        "$script:sw = $null\n"
        "function Open-CoordLockFile([string]$Path) {\n"
        "  if ($null -eq $script:sw) { $script:sw = [Diagnostics.Stopwatch]::StartNew() }\n"
        "  if ($script:sw.Elapsed.TotalSeconds -lt 1.3) "
        "{ throw [UnauthorizedAccessException]::new('simulated pending') }\n"
        "  if (Test-Path -LiteralPath $Path) { [IO.File]::Delete($Path); "
        "throw [UnauthorizedAccessException]::new('simulated pending') }\n"
        "  & $realOpen $Path }\n"
        f"$l = Enter-CoordLock -Name 't' -TimeoutSeconds 30 -Repo '{repo}'\n"
        "if ((Get-Content -LiteralPath $l -Raw) -match \"pid=$PID \") { Write-Output 'OWNED' }\n"
        "Exit-CoordLock $l"
    )
    proc = _pwsh(script)
    assert "OWNED" in proc.stdout, f"{proc.stdout}{proc.stderr}"


def test_a_denial_with_no_file_stops_quickly_and_does_not_claim_a_pending_delete(
    repo: Path,
) -> None:
    """Nothing at the path means no delete is pending, so the advice must not say one is.

    Counts attempts rather than timing the call. Each retry sleeps 50 ms, so the 1 s bound allows at
    most about 21, a slow machine only makes fewer, and spinning to the 5 s window would make about 100.
    """
    script = (
        f". '{LOCK}'\n"
        "$script:attempts = 0\n"
        "function Open-CoordLockFile([string]$Path) { $script:attempts++; "
        "throw [UnauthorizedAccessException]::new('simulated denial') }\n"
        f"try {{ Enter-CoordLock -Name 't' -TimeoutSeconds 30 -Repo '{repo}' }}\n"
        "catch { Write-Output $_.Exception.Message }\n"
        'Write-Output "ATTEMPTS=$script:attempts"'
    )
    proc = _pwsh(script)
    assert "access denied" in proc.stdout.lower(), f"{proc.stdout}{proc.stderr}"
    assert "pending deletion" not in proc.stdout, proc.stdout
    assert "no file" in proc.stdout.lower(), proc.stdout
    attempts = int(proc.stdout.split("ATTEMPTS=")[1].split()[0])
    assert 2 <= attempts <= 25, f"a denial with no file was tried {attempts} times"


def test_a_name_seen_empty_gets_one_more_try_even_past_the_timeout(repo: Path) -> None:
    """A zero timeout has already expired at the first denial, and the name is free by then."""
    script = (
        f". '{LOCK}'\n"
        "$realOpen = ${function:Open-CoordLockFile}\n"
        "$script:attempts = 0\n"
        "function Open-CoordLockFile([string]$Path) { $script:attempts++\n"
        "  if ($script:attempts -eq 1) { throw [UnauthorizedAccessException]::new('simulated') }\n"
        "  & $realOpen $Path }\n"
        f"$l = Enter-CoordLock -Name 't' -TimeoutSeconds 0 -Repo '{repo}'\n"
        "if ((Get-Content -LiteralPath $l -Raw) -match \"pid=$PID \") { Write-Output 'OWNED' }\n"
        "Exit-CoordLock $l"
    )
    proc = _pwsh(script)
    assert "OWNED" in proc.stdout, f"{proc.stdout}{proc.stderr}"


@pytest.mark.parametrize("code", [0x21, 0xB7])
def test_a_lock_violation_or_an_existing_name_on_create_is_waited_out(
    repo: Path, code: int
) -> None:
    """BACKLOG #5873: ERROR_LOCK_VIOLATION (0x21) and ERROR_ALREADY_EXISTS (0xB7) are contention.

    Both say the name is in someone's hands, like FILE_EXISTS and SHARING_VIOLATION, so the create is
    retried rather than the wait aborted. The stub plays a holder: twice it leaves a file at the lock
    path and raises the code, then removes the file and lets the real create run, so this can pass only
    if the function retried.
    """
    script = (
        f". '{LOCK}'\n"
        "$realOpen = ${function:Open-CoordLockFile}\n"
        "$script:attempts = 0\n"
        "function Open-CoordLockFile([string]$Path) { $script:attempts++\n"
        "  if ($script:attempts -le 2) { [IO.File]::WriteAllText($Path, 'pid=1 host=HOLDER'); "
        f"throw [IO.IOException]::new('simulated', {code}) }}\n"
        "  [IO.File]::Delete($Path); & $realOpen $Path }\n"
        f"$l = Enter-CoordLock -Name 't' -TimeoutSeconds 30 -Repo '{repo}'\n"
        "if ((Get-Content -LiteralPath $l -Raw) -match \"pid=$PID \") { Write-Output 'OWNED' }\n"
        "Exit-CoordLock $l"
    )
    proc = _pwsh(script)
    assert "OWNED" in proc.stdout, f"{proc.stdout}{proc.stderr}"


@pytest.mark.parametrize(
    ("code", "message", "attempts"),
    [
        (0x70, "simulated disk full", 1),
        (0x21, "simulated lock violation, no file", 2),
        (0xB7, "simulated already exists, no file", 2),
    ],
)
def test_an_io_failure_that_is_not_contention_still_stops_at_once(
    repo: Path, code: int, message: str, attempts: int
) -> None:
    """The controls for the test above.

    A full disk (0x70) is never contention. A lock violation with no file at the lock path names no
    holder, so waiting it out would end by blaming one that does not exist; it gets exactly one more
    try, in case the holder released between the create and the look.
    """
    script = (
        f". '{LOCK}'\n"
        "$script:attempts = 0\n"
        "function Open-CoordLockFile([string]$Path) { $script:attempts++; "
        f"throw [IO.IOException]::new('{message}', {code}) }}\n"
        f"try {{ Enter-CoordLock -Name 't' -TimeoutSeconds 30 -Repo '{repo}' }}\n"
        "catch { Write-Output $_.Exception.Message }\n"
        'Write-Output "ATTEMPTS=$script:attempts"'
    )
    proc = _pwsh(script)
    assert message in proc.stdout, f"{proc.stdout}{proc.stderr}"
    assert f"ATTEMPTS={attempts}" in proc.stdout, proc.stdout
    if code != 0x70:
        assert "no holder has it" in proc.stdout, proc.stdout


def test_a_normal_wait_between_two_empty_names_gives_the_second_its_own_try(repo: Path) -> None:
    """Hold item 5: a normal contention wait resets the empty-name retry.

    The first empty 0x21 uses the one more try, a real holder is then waited out (0x50 with a file
    there), and a second empty 0x21 must get its own try rather than throw.
    """
    script = (
        f". '{LOCK}'\n"
        "$realOpen = ${function:Open-CoordLockFile}\n"
        "$script:attempts = 0\n"
        "function Open-CoordLockFile([string]$Path) { $script:attempts++\n"
        "  if ($script:attempts -eq 1) { throw [IO.IOException]::new('simulated', 0x21) }\n"
        "  if ($script:attempts -eq 2) { [IO.File]::WriteAllText($Path, 'pid=1 host=HOLDER'); "
        "throw [IO.IOException]::new('simulated', 0x50) }\n"
        "  if ($script:attempts -eq 3) { [IO.File]::Delete($Path); "
        "throw [IO.IOException]::new('simulated', 0x21) }\n"
        "  & $realOpen $Path }\n"
        f"$l = Enter-CoordLock -Name 't' -TimeoutSeconds 30 -Repo '{repo}'\n"
        "if ((Get-Content -LiteralPath $l -Raw) -match \"pid=$PID \") { Write-Output 'OWNED' }\n"
        "Exit-CoordLock $l"
    )
    proc = _pwsh(script)
    assert "OWNED" in proc.stdout, f"{proc.stdout}{proc.stderr}"


def test_a_holder_that_releases_between_the_create_and_the_look_is_not_an_error(
    repo: Path,
) -> None:
    """A 0x21 whose holder's file is gone by the time the function looks gets its one more try."""
    script = (
        f". '{LOCK}'\n"
        "$realOpen = ${function:Open-CoordLockFile}\n"
        "$script:attempts = 0\n"
        "function Open-CoordLockFile([string]$Path) { $script:attempts++\n"
        "  if ($script:attempts -eq 1) { throw [IO.IOException]::new('simulated', 0x21) }\n"
        "  & $realOpen $Path }\n"
        f"$l = Enter-CoordLock -Name 't' -TimeoutSeconds 30 -Repo '{repo}'\n"
        "if ((Get-Content -LiteralPath $l -Raw) -match \"pid=$PID \") { Write-Output 'OWNED' }\n"
        "Exit-CoordLock $l"
    )
    proc = _pwsh(script)
    assert "OWNED" in proc.stdout, f"{proc.stdout}{proc.stderr}"


# RELEASE TESTS (hold on PR 3521). Each takes a real lock in the temporary repository, so this call
# has a saved record of the text it wrote, then drives the release through the test hooks lock.ps1
# offers: Invoke-CoordLockDelete, Read-CoordLockText, Get-CoordLockPathState and
# Get-CoordLockOwnership. Only temporary test repositories are touched.
#
# What a warning must say, checked by keyword rather than wording: a lock this session still owns
# says "by hand"; a file whose owner is unclear says "could not confirm" and never "by hand"; no
# warning at all once the lock is confirmed gone.
OTHER = "pid=2 host=OTHERSESSION at=2026-07-29T00:00:00.0000000Z"

# Wraps the real delete so a hook can fail some attempts and let the rest through. On a lock.ps1
# with no hook, the wrapper falls back to the plain .NET delete.
_HOOKS = (
    "$script:realDelete = ${function:Invoke-CoordLockDelete}\n"
    "if (-not $script:realDelete) { $script:realDelete = { param($p) [IO.File]::Delete($p) } }\n"
    "$script:deletes = 0\n"
)


def _fail_first_delete(before_throw: str = "") -> str:
    """A delete hook whose first attempt fails, after ``before_throw`` runs, and the rest go through."""
    first = f"{before_throw}; " if before_throw else ""
    return (
        "function Invoke-CoordLockDelete([string]$Path) { $script:deletes++\n"
        f"  if ($script:deletes -eq 1) {{ {first}"
        "throw [IO.IOException]::new('simulated held delete') }\n"
        "  & $script:realDelete $Path }\n"
    )


def _release(repo: Path, body: str, *, enter: bool = True) -> subprocess.CompletedProcess[str]:
    """Take the lock (or only name it), run ``body``, release it, and print RETURNED."""
    take = (
        f"$l = Enter-CoordLock -Name 't' -TimeoutSeconds 5 -Repo '{repo}'\n"
        if enter
        else f"$l = '{_lock_file(repo)}'\n"
    )
    script = f". '{LOCK}'\n{take}{_HOOKS}{body}\nExit-CoordLock $l 3>&1\nWrite-Output 'RETURNED'"
    return _pwsh(script)


def _write_other(lock_var: str = "$l") -> str:
    return f"[IO.File]::WriteAllText({lock_var}, '{OTHER}')"


def test_a_delete_error_after_which_the_lock_is_gone_counts_as_released(repo: Path) -> None:
    """Hold item 1: a delete that reports an error but took effect is a release, not a wedge."""
    proc = _release(
        repo,
        "function Invoke-CoordLockDelete([string]$Path) { $script:deletes++\n"
        "  & $script:realDelete $Path; throw [IO.IOException]::new('simulated late error') }\n",
    )
    assert "RETURNED" in proc.stdout, f"{proc.stdout}{proc.stderr}"
    assert "by hand" not in proc.stdout, proc.stdout
    assert "could not confirm" not in proc.stdout, proc.stdout
    assert not _lock_file(repo).exists()


def test_a_failed_check_does_not_prove_the_lock_gone(repo: Path) -> None:
    """Hold item 1: a check that fails says ownership is unclear, and never calls the file safe."""
    proc = _release(
        repo,
        "function Invoke-CoordLockDelete([string]$Path) { $script:deletes++\n"
        "  throw [IO.DirectoryNotFoundException]::new('simulated path error') }\n"
        "function Get-CoordLockPathState([string]$Path) { 'unknown' }\n",
    )
    assert "RETURNED" in proc.stdout, f"{proc.stdout}{proc.stderr}"
    assert "could not confirm" in proc.stdout, proc.stdout
    assert "by hand" not in proc.stdout, proc.stdout
    assert _lock_file(repo).exists()


def test_an_unclear_owner_warning_does_not_say_the_lock_remains(repo: Path) -> None:
    """Hold 2 item 3: the delete may have worked and still reported an error.

    So the warning says the delete reported an error or could not be confirmed, never that the lock
    could not be removed or is still there, and it still says the file may be another session's.
    """
    proc = _release(
        repo,
        "function Invoke-CoordLockDelete([string]$Path) { $script:deletes++\n"
        "  throw [IO.IOException]::new('simulated delete error') }\n"
        "function Get-CoordLockPathState([string]$Path) { 'unknown' }\n",
    )
    out = proc.stdout.lower()
    assert "returned" in out, f"{proc.stdout}{proc.stderr}"
    assert "could not confirm" in out, proc.stdout
    assert "another session" in out, proc.stdout
    assert "could not remove" not in out, proc.stdout
    assert "still holds" not in out, proc.stdout
    assert "by hand" not in out, proc.stdout


# A child script that inherits the lock functions from its caller but not the caller's record, which
# lives in the caller's script scope. ``preference`` is set inside the child before anything runs.
def _child_script(tmp_path: Path, repo: Path, preference: str, body: str) -> Path:
    child = tmp_path / "child.ps1"
    child.write_text(
        f"{preference}\n"
        f"$l = Enter-CoordLock -Name 't' -TimeoutSeconds 5 -Repo '{repo}'\n"
        "Write-Output 'ACQUIRED'\n"
        f"{body}\n",
        encoding="utf-8",
    )
    return child


def test_a_child_script_without_the_record_releases_and_keeps_the_callers_error(
    repo: Path, tmp_path: Path
) -> None:
    """Hold 2 item 2: with no usable record, Exit-CoordLock must not throw over the caller's error.

    The child stops on errors and fails inside its critical section; the release runs in its
    finally block. The caller must see that original error, and the lock must be gone.
    """
    child = _child_script(
        tmp_path,
        repo,
        "$ErrorActionPreference = 'Stop'",
        "try { throw 'the original error' } finally { Exit-CoordLock $l }",
    )
    proc = _pwsh(
        f". '{LOCK}'\n"
        f"try {{ & '{child}' }} catch {{ Write-Output \"CAUGHT: $($_.Exception.Message)\" }}"
    )
    assert "ACQUIRED" in proc.stdout, f"{proc.stdout}{proc.stderr}"
    assert "CAUGHT: the original error" in proc.stdout, f"{proc.stdout}{proc.stderr}"
    assert not _lock_file(repo).exists(), proc.stdout


def test_a_failed_record_save_with_verbose_stopping_neither_throws_nor_leaves_the_lock(
    repo: Path, tmp_path: Path
) -> None:
    """Hold 2 item 2: a record that cannot be saved, and a release with none, under a stopping
    verbose preference: the acquire returns and the release removes the lock."""
    child = _child_script(
        tmp_path,
        repo,
        "$VerbosePreference = 'Stop'",
        "Exit-CoordLock $l\nWrite-Output 'RELEASED'",
    )
    proc = _pwsh(
        f". '{LOCK}'\n"
        f"try {{ & '{child}' }} catch {{ Write-Output \"CAUGHT: $($_.Exception.Message)\" }}"
    )
    assert "ACQUIRED" in proc.stdout, f"{proc.stdout}{proc.stderr}"
    assert "RELEASED" in proc.stdout, f"{proc.stdout}{proc.stderr}"
    assert "CAUGHT" not in proc.stdout, proc.stdout
    assert not _lock_file(repo).exists(), proc.stdout


def test_a_directory_not_found_error_alone_is_not_a_release(repo: Path) -> None:
    """Hold item 1: the file is still there and still this session's, so the warning names it."""
    proc = _release(
        repo,
        "function Invoke-CoordLockDelete([string]$Path) { $script:deletes++\n"
        "  throw [IO.DirectoryNotFoundException]::new('simulated path error') }\n",
    )
    assert "RETURNED" in proc.stdout, f"{proc.stdout}{proc.stderr}"
    assert "by hand" in proc.stdout, proc.stdout
    assert str(_lock_file(repo)) in proc.stdout, proc.stdout


@pytest.mark.parametrize(
    "case",
    ["later read fails", "first text is another session's", "no saved record"],
)
def test_a_retry_never_deletes_another_sessions_lock(repo: Path, case: str) -> None:
    """Hold item 2: the first delete fails and the file is another session's; it survives every retry.

    ``later read fails``: the file changes hands at the first attempt, and every read fails after.
    ``first text is another session's``: the file changed hands before the release began.
    ``no saved record``: the release has no record of what it wrote, so it may try only once.
    """
    if case == "later read fails":
        body = _fail_first_delete(_write_other("$Path")) + (
            "function Read-CoordLockText([string]$Path) { throw [IO.IOException]::new('simulated read') }\n"
        )
        proc = _release(repo, body)
    elif case == "first text is another session's":
        proc = _release(repo, _write_other() + "\n" + _fail_first_delete())
    else:
        lock = _lock_file(repo)
        lock.write_text("pid=1 host=EARLIER at=2026-07-29T00:00:00.0000000Z", encoding="utf-8")
        proc = _release(repo, _fail_first_delete(_write_other("$Path")), enter=False)
    lock = _lock_file(repo)
    assert "RETURNED" in proc.stdout, f"{proc.stdout}{proc.stderr}"
    assert lock.exists(), f"a retry deleted another session's lock: {proc.stdout}"
    assert lock.read_text(encoding="utf-8") == OTHER
    assert "by hand" not in proc.stdout, proc.stdout
    assert "could not confirm" in proc.stdout, proc.stdout


def test_a_change_of_owner_just_before_the_final_warning_is_seen(repo: Path) -> None:
    """Hold item 1: the last ownership check runs right before the warning, and it decides it."""
    body = (
        "function Invoke-CoordLockDelete([string]$Path) { $script:deletes++\n"
        "  throw [IO.IOException]::new('simulated held delete') }\n"
        "$script:realOwnership = ${function:Get-CoordLockOwnership}\n"
        "function Get-CoordLockOwnership { param([string]$Path, [string]$Expected, [switch]$Final)\n"
        f"  if ($Final) {{ {_write_other('$Path')} }}\n"
        "  & $script:realOwnership -Path $Path -Expected $Expected -Final:$Final }\n"
    )
    proc = _release(repo, body)
    lock = _lock_file(repo)
    assert "RETURNED" in proc.stdout, f"{proc.stdout}{proc.stderr}"
    assert lock.read_text(encoding="utf-8") == OTHER
    assert "by hand" not in proc.stdout, proc.stdout
    assert "could not confirm" in proc.stdout, proc.stdout


def test_a_release_whose_delete_keeps_failing_says_so_and_does_not_throw(repo: Path) -> None:
    """A lock this session still owns must be named, never left silently, and never throw.

    The caller silences warnings, which must not silence this one, and a caller's Stop must not turn
    it into a throw either.
    """
    for preference in ("SilentlyContinue", "Stop"):
        proc = _release(
            repo,
            f"$WarningPreference = '{preference}'\n"
            "function Invoke-CoordLockDelete([string]$Path) { $script:deletes++\n"
            "  throw [IO.IOException]::new('simulated held delete') }\n",
        )
        assert "RETURNED" in proc.stdout, f"{preference}: {proc.stdout}{proc.stderr}"
        assert str(_lock_file(repo)) in proc.stdout, f"{preference}: {proc.stdout}"
        assert "by hand" in proc.stdout, f"{preference}: {proc.stdout}"
        _lock_file(repo).unlink()


def test_a_release_call_that_throws_keeps_the_record_and_warns(repo: Path) -> None:
    """If the release call itself throws, the lock may still exist, so the record must survive.

    Without it a later release of the same lock has no saved text and gets no checked retry. The
    failure must be visible, whether the caller silences warnings or stops on them, must not throw,
    and, since the file may already be another session's, must not tell anyone to remove it.
    """
    for preference in ("SilentlyContinue", "Stop"):
        script = (
            f". '{LOCK}'\n"
            f"$l = Enter-CoordLock -Name 't' -TimeoutSeconds 5 -Repo '{repo}'\n"
            f"$WarningPreference = '{preference}'\n"
            "function Remove-CoordLockFile { throw 'simulated release failure' }\n"
            "Exit-CoordLock $l 3>&1\n"
            "Write-Output 'RETURNED'\n"
            "if ($script:CoordLockHeldText.ContainsKey((ConvertTo-CoordLockKey $l))) "
            "{ Write-Output 'RECORD-KEPT' }\n"
        )
        proc = _pwsh(script)
        out = f"{preference}: {proc.stdout}{proc.stderr}"
        assert "RETURNED" in proc.stdout, out
        assert "RECORD-KEPT" in proc.stdout, out
        assert "simulated release failure" in proc.stdout, out
        assert "could not confirm" in proc.stdout, out
        assert "by hand" not in proc.stdout, out
        _lock_file(repo).unlink()


def test_a_release_whose_delete_fails_for_a_moment_still_frees_the_lock(
    repo: Path, tmp_path: Path
) -> None:
    """BACKLOG #5873: a release that fails once must not leave the lock to wedge every later caller.

    A real handle opened without delete sharing, as a virus scanner may hold one, makes the first
    delete fail. The test closes it only on the release's own signal that the first attempt failed,
    so this passes only if the release tried again.
    """
    acquired, go, failed = tmp_path / "acquired", tmp_path / "go", tmp_path / "failed"
    script = (
        f". '{LOCK}'\n"
        f"$l = Enter-CoordLock -Name 't' -TimeoutSeconds 5 -Repo '{repo}'\n"
        f"{_HOOKS}"
        "function Invoke-CoordLockDelete([string]$Path) { $script:deletes++\n"
        "  try { & $script:realDelete $Path } catch {\n"
        f"    if ($script:deletes -eq 1) {{ [IO.File]::WriteAllText('{failed}', '') }}; throw }} }}\n"
        f"[IO.File]::WriteAllText('{acquired}', '')\n"
        f"while (-not (Test-Path -LiteralPath '{go}')) {{ Start-Sleep -Milliseconds 10 }}\n"
        "Exit-CoordLock $l 3>&1\nWrite-Output 'RETURNED'"
    )
    proc = subprocess.Popen(
        ["pwsh", "-NoProfile", "-NonInteractive", "-Command", script],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    held = None
    try:
        deadline = time.monotonic() + 30
        while not acquired.exists():
            assert time.monotonic() < deadline, "the lock was never taken"
            time.sleep(0.02)
        held = _lock_file(repo).open("rb")
        go.write_text("", encoding="utf-8")
        while not failed.exists():
            assert time.monotonic() < deadline, "the first delete never reported its failure"
            time.sleep(0.01)
        held.close()
        out, err = proc.communicate(timeout=60)
    finally:
        if held is not None:
            held.close()
        if proc.poll() is None:
            proc.kill()
            proc.communicate(timeout=10)
    assert "RETURNED" in out, f"{out}{err}"
    assert "by hand" not in out, out
    assert not _lock_file(repo).exists(), (
        f"the release gave up on its first failed delete: {out}{err}"
    )


def test_a_release_removes_its_own_read_only_lock(repo: Path) -> None:
    """Remove-Item -Force removed a read-only lock file, and the release still does for its own."""
    proc = _release(repo, "(Get-Item -LiteralPath $l).IsReadOnly = $true\n")
    assert "RETURNED" in proc.stdout, f"{proc.stdout}{proc.stderr}"
    assert not _lock_file(repo).exists(), proc.stdout


# A stream that writes only the first half of what it is given, then fails as a full disk would.
_PARTIAL_STREAM = r"""
Add-Type -TypeDefinition @'
using System.IO;
public class B5PartialStream : FileStream {
    public B5PartialStream(string p) : base(p, FileMode.CreateNew, FileAccess.Write, FileShare.Read) { }
    public override void Write(byte[] b, int o, int c) {
        base.Write(b, o, c / 2); base.Flush();
        throw new IOException("simulated disk full mid-write");
    }
}
'@
"""


def test_a_partial_file_from_a_failed_write_is_tried_once_and_named(repo: Path) -> None:
    """Hold item 2: a partial file cannot prove ownership, so the cleanup tries once and leaves it.

    The first delete fails; with no full holder text to match, no retry may follow.
    """
    script = (
        f". '{LOCK}'; {_PARTIAL_STREAM}\n"
        f"{_HOOKS}"
        "function Open-CoordLockFile([string]$Path) { New-Object B5PartialStream $Path }\n"
        f"{_fail_first_delete()}"
        f"try {{ Enter-CoordLock -Name 't' -TimeoutSeconds 2 -Repo '{repo}' 3>&1 }}\n"
        "catch { Write-Output $_.Exception.Message }\n"
        'Write-Output "DELETES=$script:deletes"'
    )
    proc = _pwsh(script)
    assert "simulated disk full mid-write" in proc.stdout, f"{proc.stdout}{proc.stderr}"
    assert _lock_file(repo).exists(), proc.stdout
    assert "DELETES=1" in proc.stdout, proc.stdout
    assert "could not confirm" in proc.stdout, proc.stdout
    assert "by hand" not in proc.stdout, proc.stdout


def test_a_full_file_from_a_failed_close_is_retried_and_removed(repo: Path) -> None:
    """Hold item 2: the file holds exactly what this call meant to write, so a retry may remove it."""
    script = (
        f". '{LOCK}'; {_FAILING_STREAM}\n"
        f"{_HOOKS}"
        "function Open-CoordLockFile([string]$Path) { New-Object B4FailingStream $Path, $false }\n"
        f"{_fail_first_delete()}"
        f"try {{ Enter-CoordLock -Name 't' -TimeoutSeconds 2 -Repo '{repo}' 3>&1 }}\n"
        "catch { Write-Output $_.Exception.Message }\n"
    )
    proc = _pwsh(script)
    assert "simulated disk full on close" in proc.stdout, f"{proc.stdout}{proc.stderr}"
    assert not _lock_file(repo).exists(), proc.stdout
    assert "by hand" not in proc.stdout, proc.stdout


def test_a_release_that_cannot_clear_warns_without_waiting(repo: Path) -> None:
    """A directory at the lock path never clears, so the release names it rather than retrying.

    Timed inside the process, so start-up is excluded: retrying would take the whole 2 s bound.
    """
    lock = _lock_file(repo)
    lock.mkdir()
    proc = _pwsh(
        f". '{LOCK}'\n$sw = [Diagnostics.Stopwatch]::StartNew()\n"
        f"Exit-CoordLock '{lock}' 3>&1\n"
        'Write-Output "ELAPSED=$($sw.Elapsed.TotalSeconds)"'
    )
    assert "by hand" in proc.stdout, f"{proc.stdout}{proc.stderr}"
    elapsed = float(proc.stdout.split("ELAPSED=")[1].split()[0])
    assert elapsed < 1.5, f"the release waited {elapsed} s on a failure that cannot clear"
    assert lock.is_dir()


def test_a_successful_git_call_that_writes_stderr_is_not_fatal(repo: Path, shell: str) -> None:
    """GIT_TRACE makes a succeeding git write to stderr, which Stop makes fatal under 5.1."""
    script = (
        f". '{LOCK}'\n"
        "$ErrorActionPreference = 'Stop'\n"
        f"$l = Enter-CoordLock -Name 't' -TimeoutSeconds 2 -Repo '{repo}'\n"
        "Write-Output 'ACQUIRED'; Exit-CoordLock $l"
    )
    proc = _pwsh(script, shell=shell, env={**os.environ, "GIT_TRACE": "1"})
    assert "ACQUIRED" in proc.stdout, proc.stderr


def test_a_failing_git_call_keeps_the_functions_own_error(repo: Path, tmp_path: Path) -> None:
    """A caller's native-command preference must not replace the message with a raw git failure."""
    outside = tmp_path / "not-a-repo"
    outside.mkdir()
    script = (
        f". '{LOCK}'\n"
        "$PSNativeCommandUseErrorActionPreference = $true\n"
        f"try {{ Enter-CoordLock -Name 't' -Repo '{outside}' }} "
        "catch { Write-Output $_.Exception.Message }"
    )
    proc = _pwsh(script)
    assert "not inside a git repository" in proc.stdout, f"{proc.stdout}{proc.stderr}"


def test_lock_is_shared_between_the_primary_and_its_worktrees(repo: Path, tmp_path: Path) -> None:
    """A lock only helps if every worktree resolves to the SAME file as the primary checkout.

    This is what makes it usable for `git worktree add`, whose damage is to the one shared .git.
    """
    wt = tmp_path / "wt"
    _git(repo, "worktree", "add", "-q", "-b", "wt-branch", str(wt))

    hold_script = (
        f". '{LOCK}'; $l = Enter-CoordLock -Name 'shared' -TimeoutSeconds 5 -Repo '{repo}'; "
        f"Write-Output 'ACQUIRED'; Start-Sleep -Milliseconds 2500; Exit-CoordLock $l"
    )
    holder = subprocess.Popen(  # take it from the primary and hold
        ["pwsh", "-NoProfile", "-NonInteractive", "-Command", hold_script],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert holder.stdout is not None
        assert "ACQUIRED" in holder.stdout.readline()  # only proceed once it truly holds the lock
        contender = acquire(wt, name="shared", timeout=1)  # from the WORKTREE
        assert "ACQUIRED" not in contender.stdout, "worktree resolved to a different lock file"
        assert "Timed out" in contender.stderr
    finally:
        holder.wait(timeout=60)
