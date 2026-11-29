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
    # The pool first, so it exits last: a failed assertion releases the pending name before the pool
    # waits on a claimant that is waiting on that name.
    with ThreadPoolExecutor(max_workers=1) as pool, _delete_pending(_lock_file(repo), release):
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


# --------------------------------------------------------------------------------------------------
# BACKLOG #5873 remainder (#8307 items 1 and 10): contention codes, a missing stream, other
# platforms, and a release or cleanup delete that fails once
# --------------------------------------------------------------------------------------------------

_HOLDER = "pid=999999 host=OTHERBOX at=2026-07-29T00:00:00.0000000Z"


def _signed(hresult: int) -> int:
    """An HRESULT as the signed Int32 .NET carries."""
    return hresult - (1 << 32) if hresult >= 1 << 31 else hresult


@pytest.mark.parametrize(
    ("hresult", "contention"),
    [(0x80070021, True), (0x800700B7, True), (0x80070070, False)],
    ids=["lock-violation", "already-exists", "disk-full"],
)
def test_a_taken_name_code_waits_and_any_other_code_fails_at_once(
    repo: Path, hresult: int, contention: bool
) -> None:
    """LOCK_VIOLATION and ALREADY_EXISTS mean a taken name, as coord-root.ps1 and coord-race.ps1
    read them, so they wait for the holder. DISK_FULL is the control: it must not wait."""
    held = _lock_file(repo)
    held.write_text(_HOLDER, encoding="utf-8")
    script = (
        f". '{LOCK}'\n"
        "function Open-CoordLockFile([string]$Path) { "
        f"throw [IO.IOException]::new('simulated create failure', [int]{_signed(hresult)}) }}\n"
        f"$l = Enter-CoordLock -Name 't' -TimeoutSeconds 1 -Repo '{repo}'; Write-Output 'ACQUIRED'"
    )
    proc = _pwsh(script, timeout=60)
    assert "ACQUIRED" not in proc.stdout, proc.stdout
    if contention:
        assert "Timed out" in proc.stderr, proc.stderr
        assert "pid=999999" in proc.stderr, proc.stderr
    else:
        assert "Timed out" not in proc.stderr, proc.stderr
        assert "simulated create failure" in proc.stderr, proc.stderr
    assert held.read_text(encoding="utf-8") == _HOLDER


def test_a_create_that_returns_no_stream_leaves_the_holders_file(repo: Path) -> None:
    """No stream is no proof this call made the file, so the cleanup must not delete it."""
    held = _lock_file(repo)
    held.write_text(_HOLDER, encoding="utf-8")
    script = (
        f". '{LOCK}'\n"
        "function Open-CoordLockFile([string]$Path) { }\n"
        f"$l = Enter-CoordLock -Name 't' -TimeoutSeconds 1 -Repo '{repo}'; Write-Output 'ACQUIRED'"
    )
    proc = _pwsh(script, timeout=60)
    assert "ACQUIRED" not in proc.stdout, proc.stdout
    assert "returned no stream" in proc.stderr, proc.stderr
    assert held.exists(), "the cleanup deleted another holder's lock"
    assert held.read_text(encoding="utf-8") == _HOLDER


@pytest.mark.parametrize(
    ("platform", "error"),
    [
        ("Linux", "[IO.IOException]::new('simulated disk full')"),
        ("Windows_NT", f"[IO.IOException]::new('simulated disk full', [int]{_signed(0x80070021)})"),
    ],
    ids=["off-windows", "windows-lock-violation"],
)
def test_a_taken_name_code_with_no_file_waits_until_the_timeout(
    repo: Path, platform: str, error: str
) -> None:
    """With nothing at the path, the wait ends at the timeout and never earlier.

    Off Windows the code is an errno, and $env:OS stands in for the platform, so every IOException
    waits there, as on main. On Windows a taken-name code waits whether or not a file is at the path;
    main threw 0x21 and 0xB7 at once (#8307 item 1). The timeout carries the last real error and,
    with no file at the path, names no holder.
    """
    script = (
        f". '{LOCK}'\n"
        f"$env:OS = '{platform}'\n"
        f"function Open-CoordLockFile([string]$Path) {{ throw {error} }}\n"
        f"try {{ Enter-CoordLock -Name 't' -TimeoutSeconds 2 -Repo '{repo}' }}\n"
        "catch { Write-Output $_.Exception.Message }"
    )
    proc = _pwsh(script, timeout=60)
    assert "Timed out after 2s" in proc.stdout, f"{proc.stdout}{proc.stderr}"
    assert "last error: simulated disk full" in proc.stdout, proc.stdout
    assert "No file is at the lock path, so no holder is named" in proc.stdout, proc.stdout
    assert "held by" not in proc.stdout, proc.stdout


def test_the_holder_line_names_the_machine_not_an_overwritten_variable(repo: Path) -> None:
    """CLAUDE.md section 5: the host comes from [Environment]::MachineName, not $env:COMPUTERNAME."""
    script = (
        f". '{LOCK}'\n"
        "$env:COMPUTERNAME = 'SPOOFED'\n"
        f"$l = Enter-CoordLock -Name 't' -TimeoutSeconds 2 -Repo '{repo}'\n"
        "$line = Get-Content -LiteralPath $l -Raw\n"
        'if ($line -cmatch "^pid=$PID host=$([regex]::Escape([Environment]::MachineName)) at=") '
        "{ Write-Output 'MACHINE' }\n"
        "Exit-CoordLock $l\n"
        "if (-not (Test-Path -LiteralPath $l)) { Write-Output 'RELEASED' }"
    )
    proc = _pwsh(script, timeout=60)
    assert "MACHINE" in proc.stdout, f"{proc.stdout}{proc.stderr}"
    assert "RELEASED" in proc.stdout, f"{proc.stdout}{proc.stderr}"


def test_a_release_says_a_line_that_names_no_holder_was_read_but_did_not_match(
    repo: Path,
) -> None:
    """The file was read; only the match failed, so the warning must not say it was unreadable."""
    held = _lock_file(repo)
    held.write_text("not a holder line", encoding="utf-8")
    script = f". '{LOCK}'\nExit-CoordLock '{held}'\nWrite-Output 'RETURNED'"
    proc = _pwsh(script, timeout=60)
    out = proc.stdout + proc.stderr
    assert "RETURNED" in proc.stdout, out
    assert "read but did not match" in out, out
    assert "could not be read" not in out, out
    assert held.read_text(encoding="utf-8") == "not a holder line"


def test_a_timeout_on_a_file_with_no_holder_line_names_no_holder(repo: Path) -> None:
    """An empty file at the path is contention, but it names nobody, so the timeout must not. It
    still prints main's confirm-first override, so the leftover file can be cleared."""
    lock = _lock_file(repo)
    lock.write_text("", encoding="utf-8")
    script = (
        f". '{LOCK}'\n"
        f"try {{ Enter-CoordLock -Name 't' -TimeoutSeconds 1 -Repo '{repo}' }}\n"
        "catch { Write-Output $_.Exception.Message }"
    )
    proc = _pwsh(script, timeout=60)
    assert "Timed out after 1s" in proc.stdout, f"{proc.stdout}{proc.stderr}"
    assert "no holder line could be read" in proc.stdout, proc.stdout
    assert "last error:" in proc.stdout, proc.stdout
    assert "held by" not in proc.stdout, proc.stdout
    assert "NOT stealing it" in proc.stdout, proc.stdout
    assert "is dead, delete it by hand" in proc.stdout, proc.stdout
    assert f"Remove-Item -LiteralPath '{lock}'" in proc.stdout, proc.stdout
    assert lock.exists(), "the timeout must not remove the file itself"


def test_a_machine_name_that_throws_still_records_a_host_and_cleans_up(repo: Path) -> None:
    """[Environment]::MachineName can throw. The owner line falls back to $env:COMPUTERNAME, then
    to a fixed placeholder, and a failed write still deletes the file it made."""
    script = (
        f". '{LOCK}'; {_FAILING_STREAM}\n"
        "function Get-CoordMachineName { throw [InvalidOperationException]::new('simulated') }\n"
        "$env:COMPUTERNAME = 'FALLBACK'\n"
        f"$l = Enter-CoordLock -Name 't' -TimeoutSeconds 2 -Repo '{repo}'\n"
        'if ((Get-Content -LiteralPath $l -Raw) -cmatch "^pid=$PID host=FALLBACK at=") '
        "{ Write-Output 'FALLBACK-HOST' }\n"
        "Exit-CoordLock $l\n"
        "$env:COMPUTERNAME = $null\n"
        f"$l = Enter-CoordLock -Name 't' -TimeoutSeconds 2 -Repo '{repo}'\n"
        'if ((Get-Content -LiteralPath $l -Raw) -cmatch "^pid=$PID host=unknown-host at=") '
        "{ Write-Output 'PLACEHOLDER-HOST' }\n"
        "Exit-CoordLock $l\n"
        "function Open-CoordLockFile([string]$Path) { New-Object B4FailingStream $Path, $true }\n"
        f"try {{ Enter-CoordLock -Name 't' -TimeoutSeconds 2 -Repo '{repo}' }} "
        "catch { Write-Output $_.Exception.Message }"
    )
    proc = _pwsh(script, timeout=60)
    out = proc.stdout + proc.stderr
    assert "FALLBACK-HOST" in proc.stdout, out
    assert "PLACEHOLDER-HOST" in proc.stdout, out
    assert "simulated disk full on write" in proc.stdout, out
    assert "Could not remove" not in out, out
    assert not _lock_file(repo).exists(), "the failed write left its lock behind"


def test_a_name_that_vanishes_and_reappears_within_the_timeout_is_acquired(repo: Path) -> None:
    """Taken-name codes while the file comes and goes, then a free name: the call must keep trying
    at the normal interval and acquire, never throw early on a name it saw empty."""
    lock = _lock_file(repo)
    script = (
        f". '{LOCK}'\n"
        "$realOpen = ${function:Open-CoordLockFile}\n"
        "$script:attempts = 0\n"
        "function Open-CoordLockFile([string]$Path) { $script:attempts++\n"
        f"  if ($script:attempts -eq 3) {{ [IO.File]::WriteAllText($Path, '{_HOLDER}') }}\n"
        "  if ($script:attempts -eq 4) { [IO.File]::Delete($Path) }\n"
        "  if ($script:attempts -lt 9) "
        f"{{ throw [IO.IOException]::new('simulated taken', [int]{_signed(0x80070050)}) }}\n"
        "  & $realOpen $Path }\n"
        f"$l = Enter-CoordLock -Name 't' -TimeoutSeconds 20 -Repo '{repo}'\n"
        "if ((Get-Content -LiteralPath $l -Raw) -match \"pid=$PID \") { Write-Output 'OWNED' }\n"
        'Write-Output "ATTEMPTS=$script:attempts"\n'
        "Exit-CoordLock $l"
    )
    proc = _pwsh(script, timeout=90)
    assert "OWNED" in proc.stdout, f"{proc.stdout}{proc.stderr}"
    assert "ATTEMPTS=9" in proc.stdout, proc.stdout
    assert not lock.exists()


def test_off_windows_a_taken_name_still_waits_and_names_the_holder(repo: Path) -> None:
    """The control for the test above: a file at the path is contention there too."""
    held = _lock_file(repo)
    held.write_text(_HOLDER, encoding="utf-8")
    script = (
        f". '{LOCK}'\n"
        "$env:OS = 'Linux'\n"
        f"$l = Enter-CoordLock -Name 't' -TimeoutSeconds 1 -Repo '{repo}'; Write-Output 'ACQUIRED'"
    )
    proc = _pwsh(script, timeout=60)
    assert "ACQUIRED" not in proc.stdout, proc.stdout
    assert "Timed out" in proc.stderr, proc.stderr
    assert "pid=999999" in proc.stderr, proc.stderr
    assert held.read_text(encoding="utf-8") == _HOLDER


def test_a_failed_holder_record_does_not_spin_on_its_own_file(repo: Path) -> None:
    """The row's own claim, reached without the Open-CoordLockFile seam.

    The holder line's timestamp is the step that fails: Get-Date throws an IOException once, while
    the file this call made is there and still empty. The failure must surface, and the file must go.
    """
    lock = _lock_file(repo)
    script = (
        f". '{LOCK}'\n"
        "$script:thrown = $false\n"
        "function Get-Date { "
        f"if (-not $script:thrown -and (Test-Path -LiteralPath '{lock}') -and "
        f"(Get-Item -LiteralPath '{lock}').Length -eq 0) {{ "
        "$script:thrown = $true; throw [IO.IOException]::new('simulated record failure') }; "
        "Microsoft.PowerShell.Utility\\Get-Date @args }\n"
        f"$l = Enter-CoordLock -Name 't' -TimeoutSeconds 3 -Repo '{repo}'; Write-Output 'ACQUIRED'"
    )
    proc = _pwsh(script, timeout=60)
    assert "ACQUIRED" not in proc.stdout, proc.stdout
    assert "Timed out" not in proc.stderr, proc.stderr
    assert "simulated record failure" in proc.stderr, proc.stderr
    assert not lock.exists(), "the file this call made would wedge every later caller"


# Opens a file for reading WITHOUT delete sharing, the way a waiter reading the holder line or a
# scanner can, and closes it on another thread after a delay. A delete fails while it is open.
_READER = r"""
Add-Type -TypeDefinition @'
using System.IO; using System.Threading;
public static class B5Reader {
    public static void Hold(string p, int ms) {
        var fs = new FileStream(p, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        var t = new Thread(() => { Thread.Sleep(ms); fs.Dispose(); });
        t.IsBackground = false; t.Start();
    }
}
public class B5SharedFailingStream : FileStream {
    public B5SharedFailingStream(string p)
        : base(p, FileMode.CreateNew, FileAccess.Write, FileShare.ReadWrite) { }
    public override void Write(byte[] b, int o, int c) { throw new IOException("simulated disk full on write"); }
}
'@
"""


def test_a_release_that_is_blocked_for_a_moment_still_frees_the_lock(repo: Path) -> None:
    """One failed delete left the lock behind for good, silently, naming a holder that had let go."""
    script = (
        f". '{LOCK}'; {_READER}\n"
        f"$l = Enter-CoordLock -Name 't' -TimeoutSeconds 2 -Repo '{repo}'\n"
        "[B5Reader]::Hold($l, 600)\n"
        "Exit-CoordLock $l\n"
        "if (Test-Path -LiteralPath $l) { Write-Output 'LEFT' } else { Write-Output 'RELEASED' }"
    )
    proc = _pwsh(script, timeout=60)
    assert "RELEASED" in proc.stdout, f"{proc.stdout}{proc.stderr}"
    following = acquire(repo)
    assert "ACQUIRED" in following.stdout, following.stderr


def test_a_release_that_stays_blocked_warns_and_does_not_throw(repo: Path) -> None:
    """A lock it could not remove wedges every later caller, so the release must say so."""
    script = (
        f". '{LOCK}'; {_READER}\n"
        f"$l = Enter-CoordLock -Name 't' -TimeoutSeconds 2 -Repo '{repo}'\n"
        "[B5Reader]::Hold($l, 8000)\n"
        "Exit-CoordLock $l\n"
        "Write-Output 'RETURNED'"
    )
    proc = _pwsh(script, timeout=60)
    out = proc.stdout + proc.stderr
    assert "RETURNED" in proc.stdout, out
    assert "could not remove the lock" in out, out
    assert "Remove-Item -LiteralPath" in out, out


def test_a_release_leaves_another_holders_lock_alone_and_says_so(repo: Path) -> None:
    """A release reads the file before it deletes, and the read is not blocked by a reader that
    blocks the delete. A file that names another process is left, and the release warns."""
    held = _lock_file(repo)
    held.write_text(_HOLDER, encoding="utf-8")
    script = (
        f". '{LOCK}'; {_READER}\n"
        f"[B5Reader]::Hold('{held}', 600)\n"
        f"Exit-CoordLock '{held}'\n"
        "Write-Output 'RETURNED'"
    )
    proc = _pwsh(script, timeout=60)
    out = proc.stdout + proc.stderr
    assert "RETURNED" in proc.stdout, out
    assert "left the lock" in out, out
    assert "pid 999999 on host OTHERBOX" in out, out
    assert "only after confirming that pid 999999 is no longer running on host OTHERBOX" in out, out
    assert "remove it by hand" not in out, out
    assert held.exists(), "the release deleted a lock that names another process"
    assert held.read_text(encoding="utf-8") == _HOLDER


def test_a_lock_taken_and_released_from_a_child_script_under_strict_mode(
    repo: Path, tmp_path: Path
) -> None:
    """$script: names the child script's scope there, where lock.ps1 kept no record. Neither the
    take nor the release may throw on that, and the release must still free the lock."""
    child = tmp_path / "child.ps1"
    child.write_text(
        "Set-StrictMode -Version Latest\n"
        f"$l = Enter-CoordLock -Name 't' -TimeoutSeconds 2 -Repo '{repo}'\n"
        "Write-Output 'ACQUIRED'\n"
        "Exit-CoordLock $l\n"
        "Write-Output 'EXITED'\n",
        encoding="utf-8",
    )
    script = (
        f". '{LOCK}'\n"
        f"& '{child}'\n"
        f"if (Test-Path -LiteralPath '{_lock_file(repo)}') {{ 'LEFT' }} else {{ 'RELEASED' }}"
    )
    proc = _pwsh(script, timeout=60)
    assert "EXITED" in proc.stdout, f"{proc.stdout}{proc.stderr}"
    assert "RELEASED" in proc.stdout, f"{proc.stdout}{proc.stderr}"


def test_a_release_never_deletes_a_lock_that_took_its_place(repo: Path) -> None:
    """Removed by hand while its holder was slow, then taken by another session: the slow holder's
    release must leave the new lock alone, on its first attempt too."""
    script = (
        f". '{LOCK}'\n"
        f"$l = Enter-CoordLock -Name 't' -TimeoutSeconds 2 -Repo '{repo}'\n"
        "Remove-Item -LiteralPath $l\n"
        f"[IO.File]::WriteAllText($l, '{_HOLDER}')\n"
        "Exit-CoordLock $l\n"
        "Write-Output 'RETURNED'"
    )
    proc = _pwsh(script, timeout=60)
    assert "RETURNED" in proc.stdout, f"{proc.stdout}{proc.stderr}"
    held = _lock_file(repo)
    assert held.exists(), "the release deleted the lock another session took"
    assert held.read_text(encoding="utf-8") == _HOLDER


def test_a_release_removes_a_read_only_lock_and_resolves_a_relative_path(repo: Path) -> None:
    """Remove-Item -Force did both: it cleared read-only, and it read a relative path against
    PowerShell's location, which the process's own directory does not follow."""
    script = (
        f". '{LOCK}'\n"
        f"$l = Enter-CoordLock -Name 't' -TimeoutSeconds 2 -Repo '{repo}'\n"
        "Set-ItemProperty -LiteralPath $l -Name IsReadOnly -Value $true\n"
        "Set-Location -LiteralPath (Split-Path -Parent $l)\n"
        "Exit-CoordLock (Split-Path -Leaf $l)\n"
        "if (Test-Path -LiteralPath $l) { Write-Output 'LEFT' } else { Write-Output 'RELEASED' }"
    )
    proc = _pwsh(script, timeout=60)
    assert "RELEASED" in proc.stdout, f"{proc.stdout}{proc.stderr}"


def test_a_cleanup_delete_that_is_blocked_for_a_moment_still_removes_its_own_file(
    repo: Path,
) -> None:
    """The failed-write cleanup had one attempt too, and its miss wedged the lock the same way."""
    script = (
        f". '{LOCK}'; {_READER}\n"
        "function Open-CoordLockFile([string]$Path) { "
        "$s = New-Object B5SharedFailingStream $Path; [B5Reader]::Hold($Path, 600); $s }\n"
        f"$l = Enter-CoordLock -Name 't' -TimeoutSeconds 2 -Repo '{repo}'; Write-Output 'ACQUIRED'"
    )
    proc = _pwsh(script, timeout=60)
    assert "ACQUIRED" not in proc.stdout, proc.stdout
    assert "simulated disk full on write" in proc.stderr, proc.stderr
    assert "Could not remove" not in proc.stdout + proc.stderr, proc.stdout + proc.stderr
    assert not _lock_file(repo).exists(), "the orphaned lock would wedge every later caller"


# --------------------------------------------------------------------------------------------------
# A release frees a lock this process owns, and never another process's
# --------------------------------------------------------------------------------------------------

# A machine-name lookup that fails, with no variable to fall back to.
_NO_HOST = (
    "function Get-CoordMachineName { throw [InvalidOperationException]::new('simulated') }\n"
    "$env:COMPUTERNAME = $null\n"
)


def _flat(proc: subprocess.CompletedProcess[str]) -> str:
    """All output on one line, because the host wraps a long warning."""
    return " ".join((proc.stdout + proc.stderr).split())


def _take_change_release(repo: Path, change: str) -> subprocess.CompletedProcess[str]:
    """Take the lock as ``$l``, run ``change``, release it, and print whether the file is left."""
    return _pwsh(
        f". '{LOCK}'\n"
        f"$l = Enter-CoordLock -Name 't' -TimeoutSeconds 2 -Repo '{repo}'\n"
        f"{change}\n"
        "Exit-CoordLock $l\n"
        "if (Test-Path -LiteralPath $l) { Write-Output 'LEFT' } else { Write-Output 'RELEASED' }",
        timeout=60,
    )


def test_a_release_frees_a_lock_this_process_took_again_in_another_scope(
    repo: Path, tmp_path: Path
) -> None:
    """The child releases and retakes the lock, so the parent's record is for a file long gone."""
    child = tmp_path / "child.ps1"
    child.write_text(
        "param($Lock)\n"
        "Exit-CoordLock $Lock\n"
        f"$null = Enter-CoordLock -Name 't' -TimeoutSeconds 2 -Repo '{repo}'\n"
        "Write-Output 'RETAKEN'\n",
        encoding="utf-8",
    )
    proc = _take_change_release(repo, f"& '{child}' $l")
    out = _flat(proc)
    assert "RETAKEN" in proc.stdout, out
    assert "RELEASED" in proc.stdout, out


@pytest.mark.parametrize(
    "owner",
    [
        "pid=${PID}9 host=$machine",
        "pid=999999 host=$machine",
        "pid=$PID host=${machine}9",
    ],
    ids=["pid-prefix", "pid-differs", "host-differs"],
)
def test_a_release_whose_record_is_stale_keeps_a_lock_whose_pid_or_host_differs(
    repo: Path, owner: str
) -> None:
    """The control: the pid and host must both match in full, so pid=12 is not pid=123."""
    proc = _take_change_release(
        repo,
        "$machine = [Environment]::MachineName\n"
        f'[IO.File]::WriteAllText($l, "{owner} at=2026-07-29T00:00:00.0000000Z")',
    )
    out = _flat(proc)
    assert "LEFT" in proc.stdout, out
    assert "left the lock" in out, out
    assert "only after confirming that pid" in out, out
    assert "and that nothing on any machine" in out, out
    assert "a pid or host you cannot check" in out, out
    assert "Remove-Item" not in out, out
    assert _lock_file(repo).read_text(encoding="utf-8").endswith("at=2026-07-29T00:00:00.0000000Z")


def test_an_unproven_lock_that_names_this_process_is_never_called_another_holders(
    repo: Path,
) -> None:
    """No record and no host name to match on, so the file stays, but it names this process."""
    proc = _take_change_release(
        repo, f'$script:CoordLockWrote = @{{}}\n{_NO_HOST}Write-Output "PID=$PID"'
    )
    out = _flat(proc)
    pid = proc.stdout.split("PID=")[1].split()[0]
    assert "LEFT" in proc.stdout, out
    assert "another holder" not in out, out
    assert f"it names pid {pid} on host" in out, out
    assert "could not be confirmed as the lock being released" in out, out
    assert f"only after confirming that pid {pid} is no longer running" in out, out


def test_a_release_matches_its_record_when_the_machine_name_is_lost(repo: Path) -> None:
    """The control for the test above: the recorded text still proves the lock is this caller's."""
    proc = _take_change_release(repo, _NO_HOST)
    assert "RELEASED" in proc.stdout, _flat(proc)


@pytest.mark.parametrize("change", ["", "$script:CoordLockWrote = @{}\n"], ids=["record", "none"])
def test_a_release_of_an_emptied_lock_says_how_to_clear_it(repo: Path, change: str) -> None:
    """An empty file never names a holder, so waiting for one is no remedy. A missing record must
    not match the empty text."""
    proc = _take_change_release(repo, f"{change}[IO.File]::WriteAllText($l, '')")
    out = _flat(proc)
    assert "LEFT" in proc.stdout, out
    assert "read but did not match" in out, out
    assert "only after confirming that nothing on any machine" in out, out
    assert "docs/WORKTREES.md" in out, out
    assert "Remove-Item" not in out, out
    assert "another holder" not in out, out


def test_the_recorded_text_must_match_the_file_exactly(repo: Path) -> None:
    """PowerShell's -ceq ignores NUL, so it would match a NUL-padded file. The second file is the
    control: the same text with no padding is deleted."""
    lock = _lock_file(repo)
    script = (
        f". '{LOCK}'\n"
        f"[IO.File]::WriteAllText('{lock}', '{_HOLDER}' + [char]0)\n"
        f"Write-Output \"PADDED=$(Remove-CoordLockFile '{lock}' -Wrote '{_HOLDER}')\"\n"
        f"[IO.File]::WriteAllText('{lock}', '{_HOLDER}')\n"
        f"Write-Output \"EXACT=$(Remove-CoordLockFile '{lock}' -Wrote '{_HOLDER}')\""
    )
    proc = _pwsh(script, timeout=60)
    assert "PADDED=other" in proc.stdout, _flat(proc)
    assert "EXACT=gone" in proc.stdout, _flat(proc)


# A read handle without delete sharing, so every delete fails until the test closes it.
_BLOCK_DELETE = "[IO.File]::Open({path}, 'Open', 'Read', 'ReadWrite')"


def test_a_release_retry_deletes_only_the_text_its_first_read_found(repo: Path) -> None:
    """The first delete is blocked, and then this process's other code takes the lock. The retry
    must leave that newer lock, as main's one attempt did."""
    proc = _take_change_release(
        repo,
        f"$block = {_BLOCK_DELETE.format(path='$l')}\n"
        '$newer = "$(Get-CoordLockOwner)at=newer"\n'
        "function Start-Sleep { [IO.File]::WriteAllText($l, $newer); $block.Dispose() }",
    )
    out = _flat(proc)
    assert "LEFT" in proc.stdout, out
    assert _lock_file(repo).read_text(encoding="utf-8").endswith("at=newer"), out
    assert "another holder" not in out, out


# Writes NUL bytes in place of the line, as when a file's length reached the disk and its data did
# not, and then fails.
_ZERO_FILLING_STREAM = r"""
Add-Type -TypeDefinition @'
using System.IO;
public class B6ZeroFillingStream : FileStream {
    public B6ZeroFillingStream(string p)
        : base(p, FileMode.CreateNew, FileAccess.Write, FileShare.ReadWrite) { }
    public override void Write(byte[] b, int o, int c) {
        base.Write(new byte[c], 0, c); base.Flush();
        throw new IOException("simulated zero-filled write");
    }
}
'@
"""


def test_a_failed_write_cleanup_removes_a_zero_filled_file(repo: Path, shell: str) -> None:
    """Its bytes are no prefix of the line, but this call made it, so it must not wedge the next."""
    script = (
        f". '{LOCK}'; {_ZERO_FILLING_STREAM}\n"
        "function Open-CoordLockFile([string]$Path) { New-Object B6ZeroFillingStream $Path }\n"
        f"$l = Enter-CoordLock -Name 't' -TimeoutSeconds 2 -Repo '{repo}'; Write-Output 'ACQUIRED'"
    )
    proc = _pwsh(script, shell=shell, timeout=60)
    assert "ACQUIRED" not in proc.stdout, proc.stdout
    assert "simulated zero-filled write" in proc.stderr, proc.stderr
    assert not _lock_file(repo).exists(), "the orphaned lock would wedge every later caller"
    following = acquire(repo)
    assert "ACQUIRED" in following.stdout, following.stderr


def test_a_failed_write_cleanup_deletes_before_any_check_can_fail(repo: Path) -> None:
    """Main deleted without looking first, so a failed look must not leave the file."""
    script = (
        f". '{LOCK}'; {_ZERO_FILLING_STREAM}\n"
        "function Open-CoordLockFile([string]$Path) { New-Object B6ZeroFillingStream $Path }\n"
        "function Test-Path { throw [UnauthorizedAccessException]::new('simulated') }\n"
        f"$l = Enter-CoordLock -Name 't' -TimeoutSeconds 2 -Repo '{repo}'; Write-Output 'ACQUIRED'"
    )
    proc = _pwsh(script, timeout=60)
    assert "ACQUIRED" not in proc.stdout, proc.stdout
    assert "simulated zero-filled write" in proc.stderr, proc.stderr
    assert not _lock_file(repo).exists(), "the orphaned lock would wedge every later caller"


def test_a_failed_write_cleanup_retry_keeps_a_lock_that_took_its_files_place(repo: Path) -> None:
    """The control: only the first attempt is unchecked. Its delete is blocked, another holder's
    line then replaces the text, and the retry must leave that lock alone."""
    lock = _lock_file(repo)
    script = (
        f". '{LOCK}'; {_ZERO_FILLING_STREAM}\n"
        "function Open-CoordLockFile([string]$Path) { "
        "$s = New-Object B6ZeroFillingStream $Path; "
        f"$script:block = {_BLOCK_DELETE.format(path='$Path')}; $s }}\n"
        "function Start-Sleep { "
        f"[IO.File]::WriteAllText('{lock}', '{_HOLDER}'); $script:block.Dispose() }}\n"
        f"$l = Enter-CoordLock -Name 't' -TimeoutSeconds 2 -Repo '{repo}'; Write-Output 'ACQUIRED'"
    )
    proc = _pwsh(script, timeout=60)
    out = _flat(proc)
    assert "ACQUIRED" not in proc.stdout, out
    assert "Left the 't' lock" in out, out
    assert lock.read_text(encoding="utf-8") == _HOLDER
