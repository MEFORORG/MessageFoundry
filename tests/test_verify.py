# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Tests for the wheel-only deployment verifier (`messagefoundry verify`).

These run in CI from the dev repo even though the tool ships in the wheel: they prove no host check
raises, the smoke/store paths behave, the report renders, and the CLI wires up + exits correctly.
"""

from __future__ import annotations

import ast
import asyncio
import errno
import importlib
import json
import socket
import ssl
import subprocess
import sys
import threading
from pathlib import Path
from typing import Final

import pytest

from messagefoundry.__main__ import main
from messagefoundry.config.settings import SchemaManagement, StoreBackend, StoreSettings
from messagefoundry.store.base import open_store
from messagefoundry.store.store import MessageStatus
from messagefoundry.verify import checks, cipher_policy, smoke
from messagefoundry.verify.model import CheckResult, Status
from messagefoundry.verify.report import exit_code, render_console, render_json, render_markdown
from messagefoundry.verify.runner import ALL_SECTIONS, run_verify

# ---- host checks ------------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _no_host_cipher_probe(monkeypatch: pytest.MonkeyPatch) -> None:
    """Where pyodbc imports, ``host.ciphers`` reads the real host TLS policy (BACKLOG #3277), so the
    exit-code and no-ERROR assertions below would depend on the box. Its own tests stub the probes
    in tests/test_verify_cipher_policy.py; here the row is a fixed SKIP."""
    skip = CheckResult("host.ciphers", "Host cipher policy (ODBC hops)", Status.SKIP, "stubbed")
    monkeypatch.setattr(cipher_policy, "read_host_cipher_policy", lambda platform=None: skip)


def test_run_host_checks_never_errors(tmp_path: Path) -> None:
    results = checks.run_host_checks(
        ports={"MLLP": 2575},
        writable_dir=tmp_path,
        odbc_hops=checks.OdbcHops,
        driver_hops=checks.OdbcHops,
    )
    assert results, "no host checks produced"
    for r in results:
        assert isinstance(r, CheckResult)
        assert isinstance(r.status, Status)
        assert r.detail
        assert r.status is not Status.ERROR, f"{r.id} errored: {r.detail}"


def test_python_runtime_passes() -> None:
    r = checks.check_python_runtime()
    assert r.status is Status.PASS
    assert "messagefoundry" in r.detail


def test_writable_dir_pass_and_fail(tmp_path: Path) -> None:
    ok = checks.check_writable_dir(tmp_path)
    assert ok.status is Status.MANUAL  # writable -> MANUAL (ACLs still need a human)
    # A path under a file can't be created -> FAIL, not a crash.
    afile = tmp_path / "afile"
    afile.write_text("x", encoding="utf-8")
    bad = checks.check_writable_dir(afile / "subdir")
    assert bad.status is Status.FAIL


def test_writable_dir_never_creates_the_dir_it_checks(tmp_path: Path) -> None:
    """#1708: the check used to ``mkdir(parents=True)`` first, so it could not fail for the reason
    its title names — and it runs before ``store.connect``, so the tree it made was the one the store
    then filled. An absent directory must FAIL and leave nothing behind."""
    missing = tmp_path / "no" / "such" / "tree"
    r = checks.check_writable_dir(missing)
    assert r.status is Status.FAIL
    assert str(missing) in r.detail
    assert not missing.exists()
    assert not (tmp_path / "no").exists()  # not even the first level


def test_writable_dir_leaves_no_probe_file_behind(tmp_path: Path) -> None:
    before = sorted(p.name for p in tmp_path.iterdir())
    assert checks.check_writable_dir(tmp_path).status is Status.MANUAL
    assert sorted(p.name for p in tmp_path.iterdir()) == before


def _pool_with_hook(*, connect: object = None, **kw: object) -> object:
    """asyncpg 0.30+'s create_pool shape: it takes ``connect=``."""
    return None


def _pool_without_hook(**kw: object) -> object:
    """asyncpg 0.29's create_pool shape: no ``connect=``, so the keyword lands in ``**kw``."""
    return None


@pytest.mark.parametrize(
    ("create_pool", "status"),
    [
        pytest.param(_pool_without_hook, Status.FAIL, id="no-hook"),
        pytest.param(_pool_with_hook, Status.PASS, id="hook"),
    ],
)
def test_postgres_driver_fails_without_the_connect_hook(
    monkeypatch: pytest.MonkeyPatch, create_pool: object, status: Status
) -> None:
    """The store passes asyncpg's create_pool ``connect=`` hook, added in 0.30 (BACKLOG #300). On
    0.29 every store open fails with a keyword error, so verify must FAIL there rather than PASS.
    The check asks the importable module, not the version metadata, which a vendored copy may lack:
    the version here reads ``?`` and the verdict still follows the signature."""
    import types

    fake = types.ModuleType("asyncpg")
    fake.create_pool = create_pool  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "asyncpg", fake)
    monkeypatch.setattr(checks, "_can_import", lambda name: True)

    def _no_metadata(name: str) -> str:
        raise importlib.metadata.PackageNotFoundError(name)

    monkeypatch.setattr(importlib.metadata, "version", _no_metadata)
    result = checks.check_postgres_driver()
    assert result.status is status
    assert "asyncpg ?" in result.detail


def test_listener_ports_is_manual_with_evidence() -> None:
    r = checks.check_listener_ports({"MLLP": 2575, "API": 8765})
    assert r.status is Status.MANUAL
    assert "MLLP" in r.evidence and "API" in r.evidence


def _listen(family: socket.AddressFamily, address: str, v6only: int | None = None) -> socket.socket:
    """Hold an ephemeral port with a plain socket: no SO_EXCLUSIVEADDRUSE, no SO_REUSEADDR.

    It listens, except on a wildcard off Linux, where a wildcard listen can raise a firewall prompt
    (as tests/test_api_listener_ipv6_only.py notes). A bound socket holds the port against the probe
    there just as a listener does: measured on Windows 11, a bound dual-stack ``::`` socket let an
    IPv4 and an IPv6-only exclusive bind succeed and refused a dual-stack one, as a listener does."""
    s = socket.socket(family, socket.SOCK_STREAM)
    try:
        if v6only is not None:
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, v6only)
        s.bind((address, 0))
        if address not in ("0.0.0.0", "::") or sys.platform.startswith("linux"):
            s.listen()
    except OSError:
        s.close()
        raise
    return s


def _ipv6_available() -> bool:
    if not socket.has_ipv6:
        return False
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s:
            s.bind(("::1", 0))
    except OSError:
        return False
    return True


def _evidence_for(port: object) -> str:
    """The evidence the listener-ports row prints for one port, without its name."""
    return checks.check_listener_ports({"P": port}).evidence.removeprefix(f"P {port}: ")


@pytest.mark.parametrize("address", ["127.0.0.1", "0.0.0.0"])
def test_listener_ports_reads_an_ipv4_listener_as_in_use(address: str) -> None:
    # BACKLOG #5389: on Windows a 0.0.0.0 listener read free, as the old probe bound 127.0.0.1 only.
    with _listen(socket.AF_INET, address) as held:
        assert _evidence_for(held.getsockname()[1]) == "in use/bound"


@pytest.mark.skipif(not _ipv6_available(), reason="IPv6 is not available on this host")
@pytest.mark.parametrize(
    ("address", "v6only"), [("::1", 1), ("::", 1), ("::", 0)], ids=["loopback", "v6only", "dual"]
)
def test_listener_ports_reads_an_ipv6_listener_as_in_use(address: str, v6only: int) -> None:
    # The old probe bound IPv4 only. A dual-stack listener on Windows refuses only a dual-stack
    # probe, so the "dual" case is what pins the probe's IPV6_V6ONLY setting.
    with _listen(socket.AF_INET6, address, v6only) as held:
        assert _evidence_for(held.getsockname()[1]) == "in use/bound"


@pytest.mark.skipif(sys.platform != "win32", reason="SO_REUSEADDR port sharing is Windows-only")
def test_listener_ports_reads_a_non_exclusive_windows_listener_as_in_use() -> None:
    # On Windows the old probe's SO_REUSEADDR let it bind beside a listener that did not set
    # SO_EXCLUSIVEADDRUSE, so a held port read free. A listener that set SO_REUSEADDR itself is the
    # shape most willing to share.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as held:
        held.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        held.bind(("127.0.0.1", 0))
        held.listen()
        assert _evidence_for(held.getsockname()[1]) == "in use/bound"


def test_listener_ports_reads_a_released_port_as_free() -> None:
    # Positive control: without it, a probe that reads every port as in use passes the tests above.
    with _listen(socket.AF_INET, "127.0.0.1") as held:
        port = held.getsockname()[1]
    assert _evidence_for(port) == "free"


class _RefusingSocket:
    """A socket stand-in whose bind() raises ``exc`` for ``family``; other families bind."""

    def __init__(self, family: int, refuse: int, exc: OSError) -> None:
        self._refuse = family == refuse
        self._exc = exc

    def setsockopt(self, *args: object) -> None:
        pass

    def bind(self, address: object) -> None:
        if self._refuse:
            raise self._exc

    def close(self) -> None:
        pass


def _refuse_bind(
    monkeypatch: pytest.MonkeyPatch, family: socket.AddressFamily, exc: OSError
) -> None:
    def _factory(fam: int, kind: int = 0) -> _RefusingSocket:
        return _RefusingSocket(fam, family, exc)

    monkeypatch.setattr(socket, "socket", _factory)


def test_listener_ports_skips_ipv6_when_its_family_is_not_enabled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _refuse_bind(monkeypatch, socket.AF_INET6, OSError(errno.EADDRNOTAVAIL, "not available"))
    assert _evidence_for(2575) == "free"


def test_listener_ports_does_not_skip_ipv4_on_a_family_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Not skipped, so not free; and not a held port either, so not "in use" (BACKLOG #5389 item 2).
    _refuse_bind(monkeypatch, socket.AF_INET, OSError(errno.EADDRNOTAVAIL, "not available"))
    assert _evidence_for(2575) == "could not be probed (not available)"


@pytest.mark.parametrize("family", [socket.AF_INET, socket.AF_INET6], ids=["ipv4", "ipv6"])
def test_listener_ports_reads_only_address_in_use_as_in_use(
    monkeypatch: pytest.MonkeyPatch, family: socket.AddressFamily
) -> None:
    _refuse_bind(monkeypatch, family, OSError(errno.EADDRINUSE, "in use"))
    assert _evidence_for(2575) == "in use/bound"


@pytest.mark.parametrize("family", [socket.AF_INET, socket.AF_INET6], ids=["ipv4", "ipv6"])
def test_listener_ports_reads_another_bind_error_as_not_probed(
    monkeypatch: pytest.MonkeyPatch, family: socket.AddressFamily
) -> None:
    # BACKLOG #5389 item 2: any bind error but the family errnos used to read "in use/bound".
    _refuse_bind(monkeypatch, family, OSError(errno.EINVAL, "invalid argument"))
    assert _evidence_for(2575) == "could not be probed (invalid argument)"


def test_listener_ports_reads_a_failed_socket_call_as_not_probed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Out of descriptors used to skip both families and read every port free.
    def _no_sockets(*args: object) -> object:
        raise OSError(24, "Too many open files")

    monkeypatch.setattr(socket, "socket", _no_sockets)
    assert _evidence_for(2575).startswith("could not be probed")


def test_listener_ports_names_a_permission_refusal(monkeypatch: pytest.MonkeyPatch) -> None:
    _refuse_bind(monkeypatch, socket.AF_INET, PermissionError(13, "denied"))
    monkeypatch.setattr(sys, "platform", "linux")
    assert _evidence_for(104).startswith("not bindable by this user")
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(socket, "SO_EXCLUSIVEADDRUSE", 0, raising=False)
    assert _evidence_for(104) == "in use/bound or reserved"


@pytest.mark.parametrize("port", [0, -1, 65536, 70000, "2575", 25.75, True, None])
def test_listener_ports_reports_an_invalid_port_rather_than_raising(port: object) -> None:
    # The old probe raised OverflowError or TypeError on these, and read port 0 and True as free.
    r = checks.check_listener_ports({"P": port, "API": 8765})
    assert r.status is Status.MANUAL
    assert r.evidence.startswith(f"P {port}: invalid port")
    assert "API 8765:" in r.evidence


def test_console_no_window_detects_flag() -> None:
    # On Windows both sc.exe spawners must carry a non-zero _NO_WINDOW and pass creationflags=;
    # elsewhere the flag does not exist, so the honest answer is SKIP (#1713).
    r = checks.check_console_no_window()
    assert r.id == "host.noflash"
    assert r.status is (Status.MANUAL if sys.platform == "win32" else Status.SKIP)


def test_console_no_window_covers_both_sc_spawners() -> None:
    """#1713: ``service_status`` carries its own ``_NO_WINDOW`` and the check never read it, so a
    regression in the stdlib-only leaf was invisible. Pin that both modules are inspected."""
    assert checks._NO_WINDOW_MODULES == (
        "messagefoundry.service",
        "messagefoundry.service_status",
    )
    for name in checks._NO_WINDOW_MODULES:
        src = Path(importlib.import_module(name).__file__ or "").read_text(encoding="utf-8")
        assert checks._spawns_without_creationflags(src) == []


def test_console_no_window_is_not_satisfied_by_a_comment() -> None:
    """The old check passed on the substring ``CREATE_NO_WINDOW`` appearing anywhere in the file,
    which the module's own explanatory comment satisfies on its own — so it stayed MANUAL through
    exactly the regression its FAIL text names. The AST walk must see the call site, not the prose."""
    regressed = (
        "import subprocess\n"
        "# CREATE_NO_WINDOW suppresses the console window.\n"
        "_NO_WINDOW = getattr(subprocess, 'CREATE_NO_WINDOW', 0)\n"
        "def q(name):\n"
        "    return subprocess.run(['sc.exe', 'query', name], capture_output=True)\n"
    )
    assert "CREATE_NO_WINDOW" in regressed  # positive control: a grep would have passed this
    missing = checks._spawns_without_creationflags(regressed)
    assert missing and "subprocess.run" in missing[0]

    guarded = regressed.replace(
        "capture_output=True", "capture_output=True, creationflags=_NO_WINDOW"
    )
    assert checks._spawns_without_creationflags(guarded) == []


def test_host_console_row_is_gone(tmp_path: Path) -> None:
    """#1713: ``host.console`` reported PySide6 as "Console importable" and told a deploying operator
    to install a ``[console]`` extra that ``pyproject.toml`` has never had. The desktop console was
    retired and the operator console is served in-process at ``/ui``, so there is no host
    prerequisite left for it to check."""
    assert not hasattr(checks, "check_console_importable")
    results = checks.run_host_checks(
        ports={"MLLP": 2575},
        writable_dir=tmp_path,
        odbc_hops=checks.OdbcHops,
        driver_hops=checks.OdbcHops,
    )
    assert "host.console" not in {r.id for r in results}


def test_no_flash_targets_stay_wheel_only() -> None:
    """Replaces the ``httpx_absent`` pair this diff deletes (#1713).

    Those blocked ``httpx`` to simulate a missing ``[console]`` extra, but nothing on the host path
    imports ``httpx``, so both were vacuous — and off Windows the check now returns SKIP before
    importing anything at all. Their comments also described a ``[console]`` extra that
    ``pyproject.toml`` has never had, which is half of what #1713 is about.

    What genuinely needs pinning is the property those tests were reaching for: the no-flash check
    imports its targets for real, so a third-party dep creeping into either would turn a host row
    into a SKIP on a minimal install."""
    for name in checks._NO_WINDOW_MODULES:
        tree = ast.parse(Path(importlib.import_module(name).__file__ or "").read_text("utf-8"))
        roots = {
            (node.module or "").split(".")[0]
            if isinstance(node, ast.ImportFrom)
            else node.names[0].name.split(".")[0]
            for node in ast.walk(tree)
            if isinstance(node, ast.Import | ast.ImportFrom)
        }
        third_party = roots - set(sys.stdlib_module_names) - {"messagefoundry"}
        assert not third_party, (
            f"{name} grew a third-party import {third_party}; host checks must stay wheel-only"
        )


# ---- self smoke -------------------------------------------------------------------------------


def test_self_smoke_missing_config_skips() -> None:
    r = smoke.smoke_self("no/such/config/dir")
    assert r.status is Status.SKIP


def test_self_smoke_ambiguous_inbound_skips() -> None:
    # samples/config has several inbounds; with none chosen, the smoke skips and lists them. This is
    # the ONE inbound-selection failure that stays a SKIP: the operator has a choice to make, and
    # nothing is wrong with the deployment (BACKLOG #1707).
    r = smoke.smoke_self("samples/config")
    assert r.status is Status.SKIP, r.detail
    assert "choose one" in r.detail
    assert "IB_ACME_ADT" in r.detail
    assert "--inbound" in r.detail  # how to choose, not only that a choice is owed


def test_self_smoke_unknown_inbound_fails() -> None:
    """A typo in ``--inbound`` is a deployment defect, not a choice left open (BACKLOG #1707).

    The no-delivery FAIL tells an operator to re-point ``--inbound``, so a typo in that remedy must
    not read green.
    """
    r = smoke.smoke_self("samples/config", inbound="IB_TYPO")
    assert r.status is Status.FAIL, r.detail
    assert "'IB_TYPO'" in r.detail  # names the name that was not found
    assert "IB_ACME_ADT" in r.detail  # and the names that were, so the fix is one read away


@pytest.mark.parametrize("inbound", [None, "IB_ANY"], ids=["unnamed", "named"])
def test_self_smoke_zero_inbounds_fails(tmp_path: Path, inbound: str | None) -> None:
    """A config that loads with no inbound connection FAILs (BACKLOG #1707).

    The fixture declares one outbound and nothing else. A directory with no connection at all never
    reaches ``select_inbound`` now, because the loader refuses it first (BACKLOG #1648). An
    outbound-only config still loads, which ``tests/test_wiring.py`` pins, so it is the shape that
    reaches the selection step with nothing to pick. With a name given, the empty config is still
    the reported cause: the missing name is only its symptom.
    """
    from messagefoundry.config.wiring import load_config

    cfg = tmp_path / "config"
    cfg.mkdir()
    (cfg / "OB_ONLY.py").write_text(
        "from messagefoundry import MLLP, outbound\n"
        'outbound("OB_ONLY", MLLP(host="127.0.0.1", port=2602))\n',
        encoding="utf-8",
    )
    # Positive control: the fixture LOADS and has no inbound. Without it, a future loader rule that
    # refused this shape would red the assertions below while pointing at the smoke.
    reg = load_config(cfg)
    assert not reg.inbound and "OB_ONLY" in reg.outbound

    r = smoke.smoke_self(str(cfg), inbound=inbound)
    assert r.status is Status.FAIL, r.detail
    # NoInboundError's own words, which the loader's empty-graph refusal does not contain.
    assert "no inbound connection, so there is nothing to simulate" in r.detail


def test_self_smoke_routes_synthetic_adt() -> None:
    # The happy path, and it has to PROVE delivery rather than merely find the word. `deliveries=`
    # also matches `deliveries=0`, so the original substring passed on the exact outcome BACKLOG
    # #1707 exists to fail -- an assertion that cannot go red is the same defect as the gate it
    # covers.
    r = smoke.smoke_self("samples/config", inbound="IB_ACME_ADT")
    assert r.status is Status.PASS, r.detail
    assert f"disposition={MessageStatus.RECEIVED.value}" in r.detail
    assert "deliveries=1" in r.detail


# ---- self smoke: PASS requires a DELIVERING outcome (BACKLOG #1707) ----------------------------
#
# `dry_run` sets `DryRunResult.error` for a parse failure, a strict-validation failure or a
# Router/Handler raise -- and for NOTHING else. UNROUTED and FILTERED carry `error=None`, so gating
# on the error alone answered "did dry_run return?" when the question is "would a message land?".


def _write_smoke_config(tmp_path: Path, *, route: str, handle: str) -> str:
    """A one-module config dir whose Router returns ``route`` and whose Handler body is ``handle``."""
    cfg = tmp_path / "config"
    cfg.mkdir()
    (cfg / "IB_SMOKE.py").write_text(
        f"""\
# SPDX-License-Identifier: AGPL-3.0-or-later
from messagefoundry import MLLP, Send, handler, inbound, outbound, router

inbound("IB_SMOKE", MLLP(port=2601), router="r")
outbound("OB_SMOKE", MLLP(host="127.0.0.1", port=2602))


@router("r")
def route(msg):
    return {route}


@handler("h")
def handle(msg):
    {handle}
""",
        encoding="utf-8",
    )
    return str(cfg)


# The two shapes a deploying site actually hits, and they go wrong at DIFFERENT stages. Unrouted:
# the Router matched nothing, so no Handler ever ran. Filtered: the Router DID select a handler and
# the transform DID run, so every stage reports having worked -- it is the delivery count that is
# zero, which is the whole question the check exists to answer.
@pytest.mark.parametrize(
    ("route", "handle", "disposition", "handlers", "reason"),
    [
        ("[]", 'return Send("OB_SMOKE", msg)', MessageStatus.UNROUTED, 0, "no handler"),
        ('["h"]', "return None", MessageStatus.FILTERED, 1, "no delivery"),
    ],
    ids=["unrouted", "filtered"],
)
def test_self_smoke_fails_without_a_delivery(
    tmp_path: Path,
    route: str,
    handle: str,
    disposition: MessageStatus,
    handlers: int,
    reason: str,
) -> None:
    """A run that delivers nowhere must not read green.

    It proves the config LOADS and proves nothing about routing, because nothing reached a
    destination. A deploying site would otherwise read a green acceptance report off a message the
    engine would have dropped.
    """
    cfg = _write_smoke_config(tmp_path, route=route, handle=handle)
    r = smoke.smoke_self(cfg, inbound="IB_SMOKE")
    assert r.status is Status.FAIL, r.detail
    assert f"disposition={disposition.value}" in r.detail
    assert f"handlers={handlers}" in r.detail
    # Kept even though the disposition implies it: this pins that the row REPORTS the count, which
    # is a property of the summary string rather than of `disposition_for`.
    assert "deliveries=0" in r.detail
    assert reason in r.detail  # the FAIL text names why, not just the verdict


# ---- self smoke: a FAIL detail is written to disk, so it is redacted (BACKLOG #1779) -----------
#
# `verify --report-md` / `--report-json` write each row's `detail` to a file, and a verify report is
# pasted into tickets. The smoke's input is the synthetic message, but the text in an error is
# whatever a Router/Handler chose to put there, and quoting a field is the commonest way to debug.


def test_self_smoke_redacts_a_handler_error_before_it_reaches_a_report(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A Handler's ``raise`` quoting whole PID-5 and PID-3 fields must not reach either report file.

    ``dryrun``, ``dryrun --trace`` and ``check`` already pass ``DryRunResult.error`` through
    ``safe_error`` (BACKLOG #1668). The smoke was the fourth consumer, and it writes report files
    that are made to be pasted into tickets.

    Whole fields only. A single component such as ``msg["PID-3.1"]`` is one token with no HL7
    delimiter, which is the residual ``messagefoundry/redaction.py`` documents, so it passes through.
    This test does not claim otherwise.
    """
    # Concatenation, not an f-string, as tests/test_cli.py PHI_RAISER_CONFIG does: the advisory
    # `raise-fstring` check would otherwise flag the probe it exists to model.
    raise_phi = 'raise ValueError("bad patient " + str(msg["PID-5"]) + " mrn " + str(msg["PID-3"]))'
    cfg = _write_smoke_config(tmp_path, route='["h"]', handle=raise_phi)
    # The synthetic message's own family name and MRN (smoke._SYNTHETIC_ADT_A01_SEGMENTS, PID-5/3).
    phi = ("ZZZTEST", "6824181")

    # Positive control: the error at the SOURCE carries both values. Without this, their absence
    # below could mean a Handler that never quoted them rather than a redaction that worked.
    from messagefoundry.config.wiring import load_config
    from messagefoundry.pipeline.dryrun import dry_run

    raw_error = dry_run(load_config(cfg), smoke.synthetic_message()).error
    assert raw_error is not None and all(v in raw_error for v in phi), raw_error

    md, js = tmp_path / "verify.md", tmp_path / "verify.json"
    argv = ["verify", "--section", "smoke", "--smoke", "self", "--config", str(cfg)]
    argv += ["--inbound", "IB_SMOKE", "--report-md", str(md), "--report-json", str(js)]
    # Still a FAIL: redaction decides what the row SAYS, never whether it fails. The exit code alone
    # would also be 1 if some OTHER row failed, so the smoke row's own status is read from the report.
    assert main(argv) == 1
    written = {
        "report-md": md.read_text(encoding="utf-8"),
        "report-json": js.read_text(encoding="utf-8"),
        "stdout": capsys.readouterr().out,
    }
    rows = {row["id"]: row for row in json.loads(written["report-json"])["results"]}
    assert rows["smoke.self"]["status"] == Status.FAIL.value, rows["smoke.self"]
    for where, text in written.items():
        for value in phi:
            assert value not in text, (where, value)
        # The diagnostic survives. The stage prefix and the author's own words are what an operator
        # ran the tool to read; only the HL7-shaped runs inside them are cut.
        assert "router/handler error: bad patient" in text, where


def test_self_smoke_redacts_an_unexpected_dry_run_exception(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An exception escaping ``dry_run`` is ERROR, keeps its type, and loses its HL7 content.

    Two properties in one run. The row is ERROR and not SKIP, because only the ambiguous-inbound
    case skips now and a stray ``ValueError`` used to land in the old catch-all SKIP. And the text is
    redacted, because an exception raised while a message is being processed can quote it.
    """
    import messagefoundry.pipeline.dryrun as dryrun_mod

    def _boom(*_args: object, **_kwargs: object) -> object:
        raise ValueError("bad segment PID|1||6824181^^^HOSP^MR||ZZZTEST^SYNTHETIC^C")

    monkeypatch.setattr(dryrun_mod, "dry_run", _boom)
    r = smoke.smoke_self("samples/config", inbound="IB_ACME_ADT")
    assert r.status is Status.ERROR, r.detail
    assert "ValueError" in r.detail
    assert "6824181" not in r.detail and "ZZZTEST" not in r.detail, r.detail


def test_classify_self_smoke() -> None:
    """The classifier itself, including the arm that must not exist: a silent PASS.

    Mirrors ``test_classify_disposition`` for the live smoke -- the same vocabulary reaching the same
    verdict on the same synthetic message, so the two halves of ``verify`` cannot answer one question
    two ways.
    """
    ok = smoke._classify_self_smoke(MessageStatus.RECEIVED, "SUMMARY")
    assert ok.id == "smoke.self"
    assert ok.status is Status.PASS
    assert ok.detail == "SUMMARY"  # a delivering run adds nothing to the summary

    for bad in (MessageStatus.UNROUTED, MessageStatus.FILTERED):
        r = smoke._classify_self_smoke(bad, "SUMMARY")
        assert r.status is Status.FAIL, bad
        assert r.detail.startswith("SUMMARY ")
        # An operator gets a next step, not just a red row: the synthetic message is a fixed ADT^A01
        # from MAINHOSP, so a Router keyed on another feed declines it legitimately.
        assert "--inbound" in r.detail, bad

    # NOT_DEPLOYED has its own arm now (BACKLOG #1714, packet 14 P14-09). It used to reach the
    # fail-closed arm below, which got the VERDICT right and left the operator no next step -- and
    # `disposition_for` returns it for real, for a routed run whose every Send addressed a
    # present-but-not-deployed destination (BACKLOG #1690).
    nd = smoke._classify_self_smoke(MessageStatus.NOT_DEPLOYED, "SUMMARY")
    assert nd.status is Status.FAIL
    assert nd.detail.startswith("SUMMARY ")
    # A remedy, and specifically NOT the unrouted/filtered one: the Router and the Handler both did
    # their job, so re-pointing `--inbound` would send the operator after a feed that was fine.
    assert "--inbound" not in nd.detail
    # Both spellings are chosen to DISCRIMINATE. A bare `"deploy" in detail.lower()` would not:
    # the fail-closed arm this replaced said "NOT_DEPLOYED is not a delivering outcome", which
    # contains the word and none of the advice.
    assert "deploy the outbound" in nd.detail
    assert "present-but-not-deployed" in nd.detail

    # FILTERED must no longer claim the outcome above as one of its own meanings -- naming it in
    # both places is what made a decline indistinguishable from an author's filter.
    filtered = smoke._classify_self_smoke(MessageStatus.FILTERED, "SUMMARY")
    assert "present-but-not-deployed" not in filtered.detail

    # FAIL CLOSED. Each of these must fail NAMING itself rather than fall through to the PASS arm --
    # that fall-through is the defect, so the fix must not leave a door in. These are the members
    # `disposition_for` does not return, so this arm has no usable remedy to offer and gives none.
    for unknown in (MessageStatus.ERROR, MessageStatus.ROUTED):
        r = smoke._classify_self_smoke(unknown, "SUMMARY")
        assert r.status is Status.FAIL, unknown
        assert unknown.value.upper() in r.detail, unknown
        # ...and WITHOUT the unrouted/filtered remedy. "Re-point --inbound" is advice that flag
        # cannot act on for these, and a confident wrong next step costs more than none.
        assert "--inbound" not in r.detail, unknown


def test_synthetic_message_is_hl7() -> None:
    msg = smoke.synthetic_message()
    assert msg.startswith("MSH|")
    assert msg.endswith("\r")  # segment-terminated, as the generator emitted it and MLLP expects


def test_synthetic_message_strict_validates() -> None:
    """The inlined literal (#1192) is still a conformant 2.5.1 ADT^A01.

    Nothing regenerates the message any more, so something has to keep it honest. This pins
    CONFORMANCE rather than byte-equality with ``messagefoundry_toolkit.generators``, deliberately: an
    equality test would go red the day the generators leave the engine distribution -- the end state
    this inlining exists to unblock -- and would churn on any unrelated generator edit while proving
    nothing extra, since a generator change does not make the existing literal non-conformant.
    Conformance is the property ``smoke_self`` and ``smoke_live`` actually depend on.
    """
    from messagefoundry.parsing.validate import validate

    result = validate(smoke.synthetic_message(), expected_version="2.5.1")
    assert result.ok, result.errors
    assert result.version == "2.5.1"


def test_synthetic_message_reads_as_a_probe_not_a_patient() -> None:
    """Synthetic only (CLAUDE.md section 9), and OBVIOUSLY so.

    ``smoke_live`` sends this message into a real engine, where it lands in the operator's own
    store. Every person name is the ZZZTEST family and MSH-10 carries the tool's own prefix, so an
    operator reading that row sees a probe rather than a patient.
    """
    from messagefoundry.parsing.message import Message

    msg = Message.parse(smoke.synthetic_message())
    assert msg.message_type == "ADT^A01^ADT_A01"
    control_id = msg.control_id
    assert control_id is not None and control_id.startswith("MEFOR"), control_id
    assert msg["PID-5.1"] == "ZZZTEST"
    for occurrence in range(1, msg.count_segments("NK1") + 1):
        assert msg.field("NK1-2.1", occurrence=occurrence) == "ZZZTEST"
    for occurrence in range(1, msg.count_segments("PV1") + 1):
        assert msg.field("PV1-7.2", occurrence=occurrence) == "ZZZTEST"
        assert msg.field("PV1-17.2", occurrence=occurrence) == "ZZZTEST"


# ---- the verifier must not carry the development generators (#1192 / ASVS 15.2.3) --------------

# Run in a FRESH interpreter: this pytest process has already imported the generators for other
# suites, so an in-process sys.modules read could never answer the question.
_GENERATORS_PROBE = """\
import sys

import messagefoundry.verify
from messagefoundry.verify import checks, federation, model, report, runner, smoke

smoke.synthetic_message()

found = sorted(m for m in sys.modules if m.startswith("messagefoundry_toolkit.generators"))
print("AFTER_VERIFY=" + ",".join(found))

# Positive control. Without it an empty line above is indistinguishable from a probe that cannot
# see a generators import at all.
import messagefoundry_toolkit.generators.all_types  # noqa: F401

found = sorted(m for m in sys.modules if m.startswith("messagefoundry_toolkit.generators"))
print("AFTER_CONTROL=" + ",".join(found))
"""


def test_verify_does_not_import_the_generators() -> None:
    """``messagefoundry.verify`` must not pull ``messagefoundry_toolkit.generators`` into its runtime.

    This is the guarantee the inlining buys. Without this test the import edge could come back on
    any later edit and nothing would report it.
    """
    repo_root = Path(__file__).resolve().parents[1]
    proc = subprocess.run(
        [sys.executable, "-c", _GENERATORS_PROBE],
        capture_output=True,
        text=True,
        timeout=300,
        cwd=repo_root,  # sys.path[0] for -c, so the probe reads THIS tree, not an editable install
    )
    assert proc.returncode == 0, proc.stderr
    lines = dict(
        line.split("=", 1) for line in proc.stdout.splitlines() if line.startswith("AFTER_")
    )
    assert lines["AFTER_VERIFY"] == "", (
        f"messagefoundry.verify imported the generators: {lines['AFTER_VERIFY']}"
    )
    assert "messagefoundry_toolkit.generators.all_types" in lines["AFTER_CONTROL"], (
        "positive control failed -- the probe cannot detect a generators import at all, so its "
        "clean answer above means nothing"
    )


def _generator_imports(source: str) -> list[str]:
    """Every way ``source`` could reach ``messagefoundry_toolkit.generators``, by symbol not by text.

    A plain substring scan cannot do this job: the prose in ``smoke.py`` names the package to
    explain why it is absent, and a scan would read that as the defect it documents. Walk the AST
    instead -- ``import``, ``from ... import``, and the string form an ``importlib.import_module``
    call takes.
    """
    hits: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            hits += [
                a.name for a in node.names if a.name.startswith("messagefoundry_toolkit.generators")
            ]
        elif (
            isinstance(node, ast.ImportFrom)
            and node.module is not None
            and node.module.startswith("messagefoundry_toolkit.generators")
        ):
            hits.append(node.module)
        elif (
            isinstance(node, ast.ImportFrom)
            and node.module == "messagefoundry_toolkit"
            and any(a.name == "generators" for a in node.names)
        ):
            hits.append("messagefoundry_toolkit.generators")
        elif (
            isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and node.value.startswith("messagefoundry_toolkit.generators")
        ):
            hits.append(node.value)
    return hits


def test_no_verify_source_imports_the_generators() -> None:
    """Source-level companion to the import probe.

    The probe only sees imports that actually execute; a lazy ``from messagefoundry_toolkit.generators
    import ...`` inside an un-taken branch, or a dotted path handed to ``importlib``, would slip
    past it.
    """
    verify_dir = Path(__file__).resolve().parents[1] / "messagefoundry" / "verify"
    sources = sorted(verify_dir.glob("*.py"))
    assert sources, f"no verify sources found under {verify_dir}"
    hits = {
        path.name: found
        for path in sources
        if (found := _generator_imports(path.read_text(encoding="utf-8")))
    }
    assert not hits, f"verify still imports the generators: {hits}"

    # Positive control on all four forms. Without it, the clean result above is indistinguishable
    # from a predicate that can never fire.
    control = (
        "import messagefoundry_toolkit.generators.all_types\n"
        "from messagefoundry_toolkit.generators import _core\n"
        "from messagefoundry_toolkit import generators\n"
        'importlib.import_module("messagefoundry_toolkit.generators.adt")\n'
    )
    assert len(_generator_imports(control)) == 4, _generator_imports(control)


# ---- self smoke: snapshot_on_send thread-through (#241 F3) -------------------------------------


def test_smoke_self_threads_snapshot_on_send(monkeypatch: pytest.MonkeyPatch) -> None:
    # smoke_self must pass its snapshot_on_send straight into dry_run (not silently drop to the
    # library default), so the self-smoke previews the engine's real copy-on-Send posture (ADR 0104).
    import messagefoundry.pipeline.dryrun as dryrun_mod
    from messagefoundry.pipeline.dryrun import DryRunResult

    real = dryrun_mod.dry_run
    seen: list[bool] = []

    def _spy(*args: object, **kwargs: object) -> DryRunResult:
        seen.append(bool(kwargs.get("snapshot_on_send")))
        return real(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(dryrun_mod, "dry_run", _spy)
    r = smoke.smoke_self("samples/config", inbound="IB_ACME_ADT", snapshot_on_send=True)
    assert r.status is Status.PASS, r.detail
    assert seen == [True]


def test_run_verify_self_smoke_threads_resolved_setting(monkeypatch: pytest.MonkeyPatch) -> None:
    # run_verify must feed smoke_self the RESOLVED [pipeline].snapshot_on_send — True on a default
    # engine (PipelineSettings default), the configured value otherwise — and the PipelineSettings
    # default (True) when no service settings load (#241 F3, #230 CLI parity, BACKLOG #5794).
    from messagefoundry.config.settings import PipelineSettings, ServiceSettings
    from messagefoundry.verify import runner as runner_mod

    seen: list[bool] = []

    def _spy_smoke_self(
        config_dir: str,
        *,
        inbound: str | None = None,
        snapshot_on_send: bool = True,
        graph: object = None,
        simulate_all_egress: bool = False,
    ) -> CheckResult:
        seen.append(snapshot_on_send)
        return CheckResult("smoke.self", "spy", Status.PASS, "spy")

    monkeypatch.setattr(runner_mod, "smoke_self", _spy_smoke_self)

    # settings present, snapshot ON (the default-engine posture) -> threaded True.
    monkeypatch.setattr(runner_mod, "_load_settings", lambda _c: (ServiceSettings(), None))
    run_verify(sections=["smoke"], smoke_mode="self")
    assert seen[-1] is True

    # settings present, snapshot OFF -> threaded False (proves it's the resolved value, not a constant).
    monkeypatch.setattr(
        runner_mod,
        "_load_settings",
        lambda _c: (ServiceSettings(pipeline=PipelineSettings(snapshot_on_send=False)), None),
    )
    run_verify(sections=["smoke"], smoke_mode="self")
    assert seen[-1] is False

    # no service settings -> the PipelineSettings default (True), what a default engine delivers.
    monkeypatch.setattr(runner_mod, "_load_settings", lambda _c: (None, "boom"))
    run_verify(sections=["smoke"], smoke_mode="self")
    assert seen[-1] is True


def test_smoke_self_threads_simulate_all_egress(monkeypatch: pytest.MonkeyPatch) -> None:
    # vault BACKLOG #2824: smoke_self passes [shadow].simulate_all_egress into dry_run, whose frame
    # check reads it as live does.
    import messagefoundry.pipeline.dryrun as dryrun_mod
    from messagefoundry.pipeline.dryrun import DryRunResult

    real = dryrun_mod.dry_run
    seen: list[object] = []

    def _spy(*args: object, **kwargs: object) -> DryRunResult:
        seen.append(kwargs.get("simulate_all_egress"))
        return real(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(dryrun_mod, "dry_run", _spy)
    r = smoke.smoke_self("samples/config", inbound="IB_ACME_ADT", simulate_all_egress=True)
    assert r.status is Status.PASS, r.detail
    assert seen == [True]


def test_run_verify_self_smoke_threads_resolved_simulate_all_egress(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # run_verify feeds smoke_self the RESOLVED [shadow].simulate_all_egress, and the ShadowSettings
    # default (False) when no service settings load (vault BACKLOG #2824).
    from messagefoundry.config.settings import ServiceSettings, ShadowSettings
    from messagefoundry.verify import runner as runner_mod

    seen: list[bool] = []

    def _spy_smoke_self(
        config_dir: str,
        *,
        inbound: str | None = None,
        snapshot_on_send: bool = True,
        graph: object = None,
        simulate_all_egress: bool = False,
    ) -> CheckResult:
        seen.append(simulate_all_egress)
        return CheckResult("smoke.self", "spy", Status.PASS, "spy")

    monkeypatch.setattr(runner_mod, "smoke_self", _spy_smoke_self)
    monkeypatch.setattr(
        runner_mod,
        "_load_settings",
        lambda _c: (ServiceSettings(shadow=ShadowSettings(simulate_all_egress=True)), None),
    )
    run_verify(sections=["smoke"], smoke_mode="self")
    assert seen[-1] is True
    monkeypatch.setattr(runner_mod, "_load_settings", lambda _c: (ServiceSettings(), None))
    run_verify(sections=["smoke"], smoke_mode="self")
    assert seen[-1] is False
    monkeypatch.setattr(runner_mod, "_load_settings", lambda _c: (None, "boom"))
    run_verify(sections=["smoke"], smoke_mode="self")
    assert seen[-1] is False


# ---- live smoke (ACK parsing + a fake MLLP server) --------------------------------------------


def test_ack_code_parses_msa() -> None:
    aa = b"MSH|^~\\&|R|R|S|S|20260101||ACK|1|P|2.5.1\rMSA|AA|1\r"
    assert smoke._ack_code(aa) == "AA"
    ae = b"MSH|^~\\&|R|R|S|S|20260101||ACK|1|P|2.5.1\rMSA|AE|1|bad\r"
    assert smoke._ack_code(ae) == "AE"
    assert smoke._ack_code(b"not hl7") is None


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = int(s.getsockname()[1])
    s.close()
    return port


def _serve_one(ack: bytes) -> int:
    """Start a one-shot MLLP server that replies with `ack`; return its port."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = int(srv.getsockname()[1])

    def handle() -> None:
        try:
            conn, _ = srv.accept()
            with conn:
                conn.recv(65536)
                conn.sendall(b"\x0b" + ack + b"\x1c\x0d")
        except OSError:
            pass
        finally:
            srv.close()

    threading.Thread(target=handle, daemon=True).start()
    return port


def test_live_smoke_passes_on_aa() -> None:
    port = _serve_one(b"MSH|^~\\&|R|R|S|S|20260101||ACK|1|P|2.5.1\rMSA|AA|1\r")
    r = smoke.smoke_live(
        host="127.0.0.1", port=port, message=smoke.synthetic_message(), timeout=5.0
    )
    assert r.status is Status.PASS, r.detail


def test_live_smoke_passes_on_an_enhanced_mode_commit_accept() -> None:
    # BACKLOG #8269: an inbound in enhanced acknowledgment mode answers CA, which is a positive
    # ACK; the smoke read it as no parseable ACK and failed.
    port = _serve_one(b"MSH|^~\\&|R|R|S|S|20260101||ACK|1|P|2.5.1\rMSA|CA|1\r")
    r = smoke.smoke_live(
        host="127.0.0.1", port=port, message=smoke.synthetic_message(), timeout=5.0
    )
    assert r.status is Status.PASS, r.detail
    assert "returned CA" in r.detail


def test_live_smoke_fails_on_nak() -> None:
    port = _serve_one(b"MSH|^~\\&|R|R|S|S|20260101||ACK|1|P|2.5.1\rMSA|AR|1\r")
    r = smoke.smoke_live(
        host="127.0.0.1", port=port, message=smoke.synthetic_message(), timeout=5.0
    )
    assert r.status is Status.FAIL
    assert "AR" in r.detail


@pytest.mark.parametrize(("code", "meaning"), [("CE", "commit error"), ("CR", "commit reject")])
def test_live_smoke_reports_an_enhanced_mode_negative_commit_ack(code: str, meaning: str) -> None:
    # A CE or CR ACK parses; it is a negative acknowledgement, not an unparseable reply, and the
    # detail names the code.
    port = _serve_one(f"MSH|^~\\&|R|R|S|S|20260101||ACK|1|P|2.5.1\rMSA|{code}|1\r".encode())
    r = smoke.smoke_live(
        host="127.0.0.1", port=port, message=smoke.synthetic_message(), timeout=5.0
    )
    assert r.status is Status.FAIL
    assert f"MSA-1={code} ({meaning})" in r.detail
    assert "no parseable ACK" not in r.detail


def test_live_smoke_fails_when_unreachable() -> None:
    r = smoke.smoke_live(host="127.0.0.1", port=_free_port(), message="MSH|x", timeout=2.0)
    assert r.status is Status.FAIL


def test_live_smoke_frames_through_the_checked_framer_before_dialling() -> None:
    # ADR 0205 rule 1, as every other MLLP sender: a message holding a frame byte is refused with
    # the byte and its position, and no connection is opened. The clean case is the AA test above.
    with socket.create_server(("127.0.0.1", 0)) as srv:
        srv.settimeout(0.3)
        port = int(srv.getsockname()[1])
        r = smoke.smoke_live(host="127.0.0.1", port=port, message="MSH|^~\\&|A\x0bB\r")
        with pytest.raises(TimeoutError):
            srv.accept()
    assert r.status is Status.FAIL
    assert r.detail.startswith("not sent: MLLP: payload holds the frame start byte 0x0B")


# ---- live smoke over TLS (BACKLOG #1178, ASVS 12.3.1) -------------------------------------------
#
# The defect these cover, measured before the fix: smoke_live wrote a whole MLLP frame onto a bare
# socket regardless of the target inbound's TLS posture, so `verify --smoke live` against a
# `tls = true` inbound put a synthetic message BODY on the wire in the clear and then failed with
# an unexplained "0 bytes received".


def _self_signed(tmp_path: Path) -> tuple[str, str]:
    """A throwaway cert/key for a loopback TLS listener, SAN=localhost so hostname checking is real."""
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime(2020, 1, 1, tzinfo=datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now.replace(year=2040))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_file, key_file = tmp_path / "smoke-cert.pem", tmp_path / "smoke-key.pem"
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return str(cert_file), str(key_file)


def _serve_one_tls(ack: bytes, cert: str, key: str) -> int:
    """A one-shot MLLP-over-TLS listener that replies with ``ack``; returns its port."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = int(srv.getsockname()[1])

    def handle() -> None:
        try:
            conn, _ = srv.accept()
            with ctx.wrap_socket(conn, server_side=True) as tls:
                tls.recv(65536)
                tls.sendall(b"\x0b" + ack + b"\x1c\x0d")
        except OSError:
            pass
        finally:
            srv.close()

    threading.Thread(target=handle, daemon=True).start()
    return port


def _record_first_bytes() -> tuple[socket.socket, int, list[bytes]]:
    """A raw listener that records the first bytes of each connection. Yields (server, port, seen)."""
    seen: list[bytes] = []
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)

    def handle() -> None:
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            with conn:
                conn.settimeout(3.0)
                try:
                    seen.append(conn.recv(64))
                except OSError:
                    seen.append(b"")

    threading.Thread(target=handle, daemon=True).start()
    return srv, int(srv.getsockname()[1]), seen


def test_live_smoke_over_tls_passes_on_aa(tmp_path: Path) -> None:
    cert, key = _self_signed(tmp_path)
    port = _serve_one_tls(b"MSH|^~\\&|R|R|S|S|20260101||ACK|1|P|2.5.1\rMSA|AA|1\r", cert, key)
    r = smoke.smoke_live(
        host="127.0.0.1",
        port=port,
        message=smoke.synthetic_message(),
        timeout=5.0,
        ssl_context=smoke.live_smoke_ssl_context(ca_file=cert),
        server_hostname="localhost",
    )
    assert r.status is Status.PASS, r.detail


def test_live_smoke_over_tls_puts_no_plaintext_frame_on_the_wire(tmp_path: Path) -> None:
    """The whole point of #1178's smoke limb, with its own positive control in the same run.

    Both calls hit the SAME raw recorder, so the plaintext arm proves the recorder can see an MLLP
    frame at all — a TLS arm that observed nothing against a broken recorder would be reporting the
    instrument, not the fix.
    """
    srv, port, seen = _record_first_bytes()
    try:
        smoke.smoke_live(host="127.0.0.1", port=port, message="MSH|^~\\&|A", timeout=2.0)
        smoke.smoke_live(
            host="127.0.0.1",
            port=port,
            message="MSH|^~\\&|A",
            timeout=2.0,
            ssl_context=smoke.live_smoke_ssl_context(ca_file=_self_signed(tmp_path)[0]),
            server_hostname="localhost",
        )
    finally:
        srv.close()
    assert len(seen) == 2, f"the recorder saw {len(seen)} connection(s), expected 2"
    plaintext, over_tls = seen
    assert plaintext.startswith(b"\x0bMSH"), "positive control: the cleartext arm must be visible"
    assert over_tls[:2] == b"\x16\x03", f"expected a TLS ClientHello, saw {over_tls[:8]!r}"
    assert b"MSH" not in over_tls, "an application byte preceded or escaped the handshake"


def test_live_smoke_tls_handshake_failure_is_named_as_such(tmp_path: Path) -> None:
    """A cert problem must not read as an unreachable partner — that sends the operator to the
    firewall for what is a trust-anchor question."""
    cert, key = _self_signed(tmp_path)
    port = _serve_one_tls(b"MSH|x\rMSA|AA|1\r", cert, key)
    r = smoke.smoke_live(
        host="127.0.0.1",
        port=port,
        message="MSH|^~\\&|A",
        timeout=5.0,
        ssl_context=smoke.live_smoke_ssl_context(),  # system trust store: cannot anchor this cert
        server_hostname="localhost",
    )
    assert r.status is Status.FAIL
    assert "TLS handshake" in r.detail, r.detail


def test_plaintext_live_smoke_against_a_silent_listener_names_tls_as_a_cause() -> None:
    """Zero bytes back is what a TLS inbound does to a cleartext frame. Say so; never retry."""
    srv, port, _seen = _record_first_bytes()
    try:
        r = smoke.smoke_live(host="127.0.0.1", port=port, message="MSH|^~\\&|A", timeout=2.0)
    finally:
        srv.close()
    assert r.status is Status.FAIL
    assert "0 bytes received" in r.detail
    assert "--smoke-tls" in r.detail, r.detail
    assert "never retries" in r.detail, r.detail


def test_live_smoke_ssl_context_offers_no_verify_off_escape() -> None:
    ctx = smoke.live_smoke_ssl_context()
    assert ctx.verify_mode is ssl.CERT_REQUIRED
    assert ctx.check_hostname is True
    assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2


def test_live_smoke_ssl_context_asserts_forward_secrecy(monkeypatch: pytest.MonkeyPatch) -> None:
    """Reaching the shared assertion is observable only when it can fire, so make it fire.

    Mirrors ``tests/test_tls_cipher_assertion_sites.py``: the shipped suite list is entirely
    forward-secret, so a correctly-wired call site and a missing one look identical without this.
    """
    from messagefoundry.config import tls_policy

    monkeypatch.setattr(tls_policy, "_is_forward_secret", lambda cipher: False)
    with pytest.raises(ValueError, match="verify live smoke"):
        smoke.live_smoke_ssl_context()


# ---- store connectivity -----------------------------------------------------------------------


def _seed_store(path: Path) -> StoreSettings:
    """A StoreSettings pointing at a real, already-created SQLite store.

    #1708 rewrote the two tests below to seed first. Their PASS assertion was always correct; the
    fixture was what was wrong — it handed the check a path with no database on it, and the check
    passed by making one, so the tests certified the defect.
    """
    settings = StoreSettings(path=str(path))
    asyncio.run(_seed_message(settings, control_id="SEED", status=MessageStatus.PROCESSED))
    assert path.is_file()  # the seed, not the check, is what created it
    return settings


def test_store_connectivity_sqlite(tmp_path: Path) -> None:
    settings = _seed_store(tmp_path / "verify.db")
    r = smoke.check_store_connectivity(settings)
    assert r.status is Status.PASS, r.detail


def test_store_connectivity_never_creates_the_store_it_reports_on(tmp_path: Path) -> None:
    """#1708: ``open_store``'s schema-ensure creates whatever path it is handed, so this check
    returned PASS against a database it had just made and left it behind. A mistyped ``[store].path``
    therefore could not fail for the reason the row's title names."""
    missing = tmp_path / "nothing-here.db"
    r = smoke.check_store_connectivity(StoreSettings(path=str(missing)))
    assert r.status is Status.FAIL
    assert str(missing) in r.detail
    assert not missing.exists()
    assert sorted(p.name for p in tmp_path.iterdir()) == []  # no -wal/-shm sidecars either


def test_disposition_helpers_never_create_the_store(tmp_path: Path) -> None:
    """The same defect in the two read-only ``--check-disposition`` helpers. Read-only *intent* is
    not enough: both only ever read, and both created a database to do it."""
    missing = tmp_path / "absent.db"
    settings = StoreSettings(path=str(missing))

    assert smoke.newest_message_id(settings, "CID") is None
    r = smoke.check_smoke_disposition(settings, control_id="CID", baseline_id=None, timeout=3)
    assert r.status is Status.FAIL and str(missing) in r.detail
    assert sorted(p.name for p in tmp_path.iterdir()) == []


def test_missing_sqlite_store_gate_is_scoped_to_sqlite_on_disk() -> None:
    """The gate fires only where a *file* would be created. ``:memory:`` writes none, and the server
    backends are out of its reach. There the read-only open is what stops a build, as
    :func:`smoke.missing_sqlite_store` says."""
    assert smoke.missing_sqlite_store(StoreSettings(path=":memory:")) is None
    for backend in (StoreBackend.SQLSERVER, StoreBackend.POSTGRES):
        settings = StoreSettings(
            backend=backend,
            path="does-not-exist.db",
            server="db.example.invalid",
            database="mefor",
            username="mefor_svc",
        )
        assert smoke.missing_sqlite_store(settings) is None


#: Every function in ``messagefoundry/verify`` that opens a store. Both AST tests below check this
#: list as their positive control: an instrument that finds no open at all would pass vacuously.
_VERIFY_STORE_OPENERS: Final = [
    # ADR 0197 Amendment A, AC-A9: the lockable-account census, gated like the rest.
    "checks.py::check_lockable_accounts",
    "smoke.py::check_smoke_disposition",
    "smoke.py::check_store_connectivity",
    "smoke.py::newest_message_id",
]

#: The store openers a verify check must not call directly: ``open_store`` is the one seam, and a
#: backend's own ``open`` would skip both the gate and the read-only keyword.
_BACKEND_OPENERS: Final = frozenset({"MessageStore", "PostgresStore", "SqlServerStore"})


def _attribute_tail(node: ast.expr) -> str | None:
    """The last name of a bare name or an attribute chain (``a.b.open_store`` reads ``open_store``)."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def _callee(call: ast.Call) -> str | None:
    """The called name, bare or as an attribute (``base.open_store`` reads ``open_store``)."""
    return _attribute_tail(call.func)


def _verify_functions() -> list[tuple[str, ast.FunctionDef | ast.AsyncFunctionDef]]:
    """Each top-level function and each top-level class's method in ``messagefoundry/verify``,
    named ``file::function``. A nested function is walked inside its enclosing one."""
    found: list[tuple[str, ast.FunctionDef | ast.AsyncFunctionDef]] = []
    for source_file in sorted(Path(smoke.__file__).parent.glob("*.py")):
        tree = ast.parse(source_file.read_text(encoding="utf-8"))
        for node in tree.body:
            members = node.body if isinstance(node, ast.ClassDef) else [node]
            for member in members:
                if isinstance(member, ast.FunctionDef | ast.AsyncFunctionDef):
                    found.append((f"{source_file.name}::{member.name}", member))
    return found


def _open_store_calls_in_verify() -> list[tuple[str, ast.Call, set[str]]]:
    """Every ``open_store(...)`` call in ``messagefoundry/verify``, with its function's name and
    every name that function calls."""
    calls: list[tuple[str, ast.Call, set[str]]] = []
    for where, node in _verify_functions():
        subs = [sub for sub in ast.walk(node) if isinstance(sub, ast.Call)]
        called = {name for sub in subs if (name := _callee(sub)) is not None}
        calls += [(where, sub, called) for sub in subs if _callee(sub) == "open_store"]
    return calls


def test_verify_opens_a_store_only_through_open_store_by_its_own_name() -> None:
    """The two AST tests below find opens by the name ``open_store``. An import under another name,
    or a backend's own ``open``, would hide an open from both, so neither may appear."""
    # Floors first, so a walk that finds nothing fails here instead of passing every absence
    # assertion below on nothing: the source files and the function walk must each reach every
    # pinned opener. These floors do not widen what the walks see (``_verify_functions`` says which
    # functions that is). The ``len`` floor is the shape the vacuous-absence lint reads as a guard.
    sources = sorted(Path(smoke.__file__).parent.glob("*.py"))
    opener_files = {where.split("::")[0] for where in _VERIFY_STORE_OPENERS}
    assert opener_files <= {p.name for p in sources}, "the verify source glob is blind"
    functions = _verify_functions()
    assert len(functions) >= len(_VERIFY_STORE_OPENERS), "the verify function walk is blind"
    assert set(_VERIFY_STORE_OPENERS) <= {where for where, _ in functions}, (
        "the verify function walk misses a pinned opener"
    )
    renamed: list[str] = []
    for source_file in sources:
        for node in ast.walk(ast.parse(source_file.read_text(encoding="utf-8"))):
            if isinstance(node, ast.ImportFrom | ast.Import):
                renamed += [
                    f"{source_file.name}: {alias.name} as {alias.asname}"
                    for alias in node.names
                    if alias.name.rsplit(".", 1)[-1] == "open_store" and alias.asname
                ]
    direct = [
        where
        for where, node in functions
        for sub in ast.walk(node)
        if isinstance(sub, ast.Call)
        and isinstance(sub.func, ast.Attribute)
        and sub.func.attr == "open"
        and _attribute_tail(sub.func.value) in _BACKEND_OPENERS
    ]
    # ``open_store`` named anywhere but as a callee -- ``partial(open_store, ...)``, or bound to a
    # local and called by that name -- would hide the call's keywords from the tests below.
    passed_on: list[str] = []
    for source_file in sources:
        tree = ast.parse(source_file.read_text(encoding="utf-8"))
        called_at = {id(sub.func) for sub in ast.walk(tree) if isinstance(sub, ast.Call)}
        passed_on += [
            f"{source_file.name}:{sub.lineno}"
            for sub in ast.walk(tree)
            if isinstance(sub, ast.Name | ast.Attribute)
            and _attribute_tail(sub) == "open_store"
            and id(sub) not in called_at
        ]
    assert not renamed, f"{renamed} import open_store under another name (#1708)"
    assert not direct, f"{direct} open a backend directly, past open_store (#1708)"
    assert not passed_on, f"open_store is referenced, not called, at {passed_on} (#1708)"


def test_every_open_store_in_verify_goes_through_the_gate() -> None:
    """#1708's invariant, pinned structurally instead of asserted in a docstring.

    The call sites are correct today and one PR away from being false again, with nothing to
    notice — which is the same failure shape #1713 fixes in this very change: a check that stays
    green through the regression it names. An AST walk, in the pattern
    :func:`test_verify_does_not_import_the_generators` already uses on this package."""
    calls = _open_store_calls_in_verify()
    # The equality at the end also fails on an empty walk, but only after the absence assertion has
    # passed on nothing; this floor says it first, where the vacuous-absence lint reads a guard.
    assert len(calls) >= len(_VERIFY_STORE_OPENERS), "the open_store call walk is blind"
    ungated = sorted({where for where, _, called in calls if "missing_sqlite_store" not in called})
    assert not ungated, (
        f"{ungated} call open_store without missing_sqlite_store first, so verify would create the "
        "SQLite store it reports on (#1708)"
    )
    assert sorted({where for where, _, _ in calls}) == _VERIFY_STORE_OPENERS


#: The one verify open allowed a computed ``read_only`` (BACKLOG #1708, Manager decision
#: 2026-10-27), and the only call its value may be: ``store.connect`` keeps main's writable open on
#: a server backend under ``external`` schema management, as ``connect_opens_read_only`` decides.
_WRITABLE_EXCEPTION: Final = ("smoke.py::check_store_connectivity", "connect_opens_read_only")


def _read_only_keyword_allowed(where: str, kw: ast.keyword) -> bool:
    """``read_only=True`` literally, or, at the one exception, the helper's call written inline,
    so no local can be rebound or shadowed between the decision and the open."""
    if kw.arg != "read_only":
        return False
    if isinstance(kw.value, ast.Constant) and kw.value.value is True:
        return True
    return isinstance(kw.value, ast.Call) and (where, _callee(kw.value)) == _WRITABLE_EXCEPTION


def test_every_open_store_in_verify_is_read_only_but_the_one_exception() -> None:
    """#1708's second half: the gate above stops verify CREATING a store, and a writable open of a
    store that does exist still ran the schema-ensure and migrations as the calling user. Every
    verify open passes the literal ``read_only=True``, as the support bundle's census open does,
    with ONE exception: ``_WRITABLE_EXCEPTION``, whose value must be the helper's call inline. Any
    other computed value would let a later change pass ``False`` through a variable."""
    calls = _open_store_calls_in_verify()
    # The same floor as the gate test above, for the same reason.
    assert len(calls) >= len(_VERIFY_STORE_OPENERS), "the open_store call walk is blind"
    refused = [
        where
        for where, call, _ in calls
        if not any(_read_only_keyword_allowed(where, kw) for kw in call.keywords)
    ]
    assert not refused, (
        f"{refused} open the store neither with read_only=True nor through the one allowed "
        "exception, so verify could schema-ensure and migrate the store it reports on (#1708)"
    )
    assert sorted({where for where, _, _ in calls}) == _VERIFY_STORE_OPENERS


def test_the_writable_exception_pin_takes_only_the_inline_helper_call() -> None:
    """Positive controls: the shipped shape passes, and a local, a constant ``False``, another call,
    or the helper at another site each fail."""

    def keyword(source: str) -> ast.keyword:
        call = ast.parse(source).body[0]
        assert isinstance(call, ast.Expr) and isinstance(call.value, ast.Call)
        return call.value.keywords[0]

    site = _WRITABLE_EXCEPTION[0]
    assert _read_only_keyword_allowed(site, keyword("f(read_only=connect_opens_read_only(s))"))
    assert not _read_only_keyword_allowed(site, keyword("f(read_only=read_only)"))
    assert not _read_only_keyword_allowed(site, keyword("f(read_only=False)"))
    assert not _read_only_keyword_allowed(site, keyword("f(read_only=bool(s))"))
    assert not _read_only_keyword_allowed(
        "smoke.py::newest_message_id", keyword("f(read_only=connect_opens_read_only(s))")
    )


@pytest.mark.parametrize(
    ("backend", "schema_management", "read_only"),
    [
        (StoreBackend.SQLITE, None, True),
        # A server backend with the field unset RESOLVES to external, so it is writable too.
        (StoreBackend.POSTGRES, None, False),
        (StoreBackend.POSTGRES, SchemaManagement.EXTERNAL, False),
        (StoreBackend.POSTGRES, SchemaManagement.AUTO, True),
        (StoreBackend.SQLSERVER, None, False),
        (StoreBackend.SQLSERVER, SchemaManagement.EXTERNAL, False),
        (StoreBackend.SQLSERVER, SchemaManagement.AUTO, True),
    ],
)
def test_store_connect_keeps_the_writable_open_only_for_an_external_server_schema(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    backend: StoreBackend,
    schema_management: SchemaManagement | None,
    read_only: bool,
) -> None:
    """BACKLOG #1708, Manager decision 2026-10-27. Under ``external`` schema management a server
    open runs no DDL, and its writable form runs the grant and database-option checks ``serve``
    runs, so store.connect keeps it. Under ``auto`` a writable open would run DDL, and on SQLite it
    would migrate, so both open read-only. Keyed on the RESOLVED mode: the field defaults to
    ``None``, which a server backend resolves to ``external``."""
    import messagefoundry.store.base as store_base

    seen: list[bool] = []

    class _Handle:
        async def close(self) -> None:
            return None

    async def fake_open_store(
        _settings: StoreSettings, *, read_only: bool = False, **_kw: object
    ) -> _Handle:
        seen.append(read_only)
        return _Handle()

    monkeypatch.setattr(store_base, "open_store", fake_open_store)
    path = tmp_path / "store.db"
    path.write_bytes(b"")  # past the absent-file gate; the fake opens nothing
    settings = StoreSettings(
        backend=backend,
        path=str(path),
        server="db.example.invalid",
        database="mefor",
        username="mefor_svc",
        schema_management=schema_management,
    )

    assert smoke.connect_opens_read_only(settings) is read_only
    r = smoke.check_store_connectivity(settings)

    assert r.status is Status.PASS, r.detail
    assert seen == [read_only]
    assert ("read-only" in r.detail) is read_only


def test_an_in_memory_store_is_a_skip_not_a_failed_open() -> None:
    """A read-only open refuses ``:memory:``: another process's in-memory database cannot be
    reached, and a new one is always empty. The store rows SKIP and say why, rather than FAIL or
    ERROR on the refusal's own text (BACKLOG #1708)."""
    from messagefoundry.config.settings import AuthSettings

    memory = StoreSettings(path=":memory:")
    for r in (
        smoke.check_store_connectivity(memory),
        checks.check_lockable_accounts(memory, AuthSettings()),
    ):
        assert r.status is Status.SKIP, r
        assert "in-memory" in r.detail


def _sqlite_tables(path: Path) -> set[str]:
    import sqlite3

    conn = sqlite3.connect(path)
    try:
        rows = conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
    finally:
        conn.close()
    return {str(name) for (name,) in rows}


def _make_foreign_sqlite(path: Path) -> None:
    """A SQLite database another application owns: one table, no MessageFoundry schema."""
    import sqlite3

    conn = sqlite3.connect(path)
    try:
        conn.execute("CREATE TABLE other_app_rows (id INTEGER PRIMARY KEY, label TEXT)")
        conn.commit()
    finally:
        conn.close()
    assert _sqlite_tables(path) == {"other_app_rows"}


def test_store_connectivity_never_builds_a_store_into_another_database(tmp_path: Path) -> None:
    """#1708, the defect one level up from the absent file: a ``[store].path`` that names an
    EXISTING SQLite database that is not a MessageFoundry store. A writable open built the whole
    schema into it and reported PASS. The read-only open builds nothing, so the check FAILs and the
    database holds only what it held before."""
    foreign = tmp_path / "other-app.db"
    _make_foreign_sqlite(foreign)

    r = smoke.check_store_connectivity(StoreSettings(path=str(foreign)))

    assert r.status is Status.FAIL, r.detail
    assert _sqlite_tables(foreign) == {"other_app_rows"}


# ---- report -----------------------------------------------------------------------------------


def test_report_render_and_exit_code() -> None:
    rows = [
        CheckResult("a", "alpha", Status.PASS, "ok"),
        CheckResult("b", "beta", Status.MANUAL, "later"),
        CheckResult("c", "gamma", Status.SKIP, "n/a"),
    ]
    assert exit_code(rows) == 0
    assert exit_code(rows + [CheckResult("d", "delta", Status.FAIL, "boom")]) == 1
    assert exit_code(rows + [CheckResult("e", "eps", Status.ERROR, "broke")]) == 1

    console = render_console(rows)
    assert "alpha" in console and "exit 0" in console
    md = render_markdown(rows)
    assert "| a | alpha |" in md
    import json

    parsed = json.loads(render_json(rows))
    assert parsed["exit_code"] == 0
    assert parsed["tally"]["PASS"] == 1
    assert {r["id"] for r in parsed["results"]} == {"a", "b", "c"}


# ---- runner + CLI -----------------------------------------------------------------------------


def test_run_verify_sections_and_manual() -> None:
    results = run_verify(sections=["host", "manual"], smoke_mode="none")
    ids = {r.id for r in results}
    assert any(i.startswith("host.") for i in ids)
    assert "manual.nssm" in ids
    assert not any(i.startswith("smoke.") for i in ids)  # smoke not selected
    assert all(r.status is not Status.ERROR for r in results)


def test_run_verify_manual_only() -> None:
    results = run_verify(sections=["manual"], smoke_mode="none")
    assert results and all(r.id.startswith("manual.") for r in results)


def test_cli_verify_runs_and_exits_zero() -> None:
    assert main(["verify", "--section", "host,manual", "--smoke", "none"]) == 0


def test_cli_verify_rejects_unknown_section(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["verify", "--section", "bogus", "--smoke", "none"]) == 2
    assert "unknown section" in capsys.readouterr().err


def test_all_sections_constant() -> None:
    assert set(ALL_SECTIONS) == {"host", "store", "smoke", "manual", "federation"}


# ---- disposition (--check-disposition) --------------------------------------------------------

_RAW_ADT = (
    "MSH|^~\\&|A|B|C|D|20260101||ADT^A01|X|P|2.5.1\rEVN|A01|20260101\rPID|1||1^^^H^MR||DOE^J\r"
)


async def _seed_message(settings: StoreSettings, *, control_id: str, status: MessageStatus) -> str:
    handle = await open_store(
        settings, create=True, keyless_chain_refusal=None
    )  # the seed provisions; the checks must not
    try:
        return await handle.record_received(
            channel_id="verify-test", raw=_RAW_ADT, status=status, control_id=control_id
        )
    finally:
        await handle.close()


def test_classify_disposition() -> None:
    ok = smoke._classify_disposition("processed", control_id="X", timeout=5)
    assert ok.status is Status.PASS and ok.id == "smoke.disposition"
    err = smoke._classify_disposition("error", control_id="X", timeout=5)
    assert err.status is Status.FAIL and "ERROR" in err.detail
    assert smoke._classify_disposition("unrouted", control_id="X", timeout=5).status is Status.FAIL
    assert smoke._classify_disposition("filtered", control_id="X", timeout=5).status is Status.FAIL
    inflight = smoke._classify_disposition("routed", control_id="X", timeout=5)
    assert (
        inflight.status is Status.FAIL and "ROUTED" in inflight.detail
    )  # still in flight at timeout
    none = smoke._classify_disposition(None, control_id="X", timeout=5)
    assert none.status is Status.FAIL and "no NEW stored message" in none.detail


def test_store_connectivity_detail_names_calling_user(tmp_path: Path) -> None:
    settings = _seed_store(tmp_path / "verify.db")
    r = smoke.check_store_connectivity(settings)
    assert r.status is Status.PASS
    assert "calling user" in r.detail and "service account" in r.detail


def test_check_smoke_disposition_processed(tmp_path: Path) -> None:
    settings = StoreSettings(path=str(tmp_path / "d.db"))
    asyncio.run(_seed_message(settings, control_id="CID-OK", status=MessageStatus.PROCESSED))
    r = smoke.check_smoke_disposition(settings, control_id="CID-OK", baseline_id=None, timeout=3)
    assert r.status is Status.PASS and r.id == "smoke.disposition"


def test_check_smoke_disposition_dead_letter_fails(tmp_path: Path) -> None:
    settings = StoreSettings(path=str(tmp_path / "d.db"))
    asyncio.run(_seed_message(settings, control_id="CID-BAD", status=MessageStatus.ERROR))
    r = smoke.check_smoke_disposition(settings, control_id="CID-BAD", baseline_id=None, timeout=3)
    assert r.status is Status.FAIL and "ERROR" in r.detail


def test_check_smoke_disposition_ignores_baseline(tmp_path: Path) -> None:
    # A pre-existing message with the same control id (the baseline) must NOT satisfy the check — only
    # a NEWER message counts, so a re-used synthetic id can't pass on a prior run's result.
    settings = StoreSettings(path=str(tmp_path / "d.db"))
    old = asyncio.run(_seed_message(settings, control_id="CID-DUP", status=MessageStatus.PROCESSED))
    r = smoke.check_smoke_disposition(settings, control_id="CID-DUP", baseline_id=old, timeout=1)
    assert r.status is Status.FAIL and "no NEW stored message" in r.detail


def test_run_verify_check_disposition_skips_without_settings() -> None:
    # check_disposition with no --service-config: the disposition row SKIPs (no store to poll).
    results = run_verify(
        sections=["smoke"], smoke_mode="live", mllp_port=59999, check_disposition=True
    )
    disp = [r for r in results if r.id == "smoke.disposition"]
    assert disp and disp[0].status is Status.SKIP


def test_a_baseline_read_the_store_refuses_is_an_error_row_not_a_crash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#1708: the read-only open refuses a SQLite file that is not a MessageFoundry store, where the
    writable open built one into it. The pre-send baseline read then raised out of the whole verify
    run. It is an ERROR row now, and the disposition is not polled: with no baseline, a prior run's
    message carrying the same fixed synthetic control id could read as this run's."""
    from messagefoundry.config.settings import ServiceSettings
    from messagefoundry.verify import runner as runner_mod

    foreign = tmp_path / "other-app.db"
    _make_foreign_sqlite(foreign)
    polled: list[str] = []
    monkeypatch.setattr(
        smoke,
        "smoke_live",
        lambda **_kw: CheckResult("smoke.live", "Live smoke (MLLP + ACK)", Status.PASS, "AA"),
    )
    monkeypatch.setattr(smoke, "check_smoke_disposition", lambda *a, **k: polled.append("x"))

    results = runner_mod._run_live_smoke(
        smoke.synthetic_message(),
        host="127.0.0.1",
        port=59999,
        settings=ServiceSettings(store=StoreSettings(path=str(foreign))),
        check_disposition=True,
        disposition_timeout=1,
    )

    disp = [r for r in results if r.id == "smoke.disposition"]
    assert disp and disp[0].status is Status.ERROR, results
    assert "baseline" in disp[0].detail
    assert polled == []
    assert _sqlite_tables(foreign) == {"other_app_rows"}


# ---- settings-load failures are reported, not disguised as "no settings" -----------------------


def test_absent_config_resolves_defaults_and_adds_no_row(tmp_path: Path) -> None:
    """A box with NO messagefoundry.toml is not an error: load_settings returns defaults. The run
    must therefore be byte-unchanged — no config.load row, no exit-code change."""
    from messagefoundry.verify.runner import _load_settings

    settings, error = _load_settings(None)
    assert settings is not None and error is None

    results = run_verify(sections=["store"], smoke_mode="none")
    assert not [r for r in results if r.id == "config.load"]


def test_a_config_that_exists_but_is_invalid_fails_with_the_reason(tmp_path: Path) -> None:
    """The defect this fixes: `settings is None` NEVER meant "absent" (absent yields defaults), yet
    every dependent row said "no service settings — pass --service-config", sending an operator to
    look for a file that is present and broken. It must FAIL, naming the cause."""
    cfg = tmp_path / "messagefoundry.toml"
    cfg.write_text(
        "[api]" + chr(10) + 'public_origin = "https://ops.example"' + chr(10),
        encoding="utf-8",
    )

    results = run_verify(sections=["store"], smoke_mode="none", service_config=str(cfg))
    load = [r for r in results if r.id == "config.load"]
    assert load and load[0].status is Status.FAIL
    assert "public_origin" in load[0].detail  # the actual cause, not a generic message
    assert exit_code(results) == 1  # a broken config must not pass an acceptance run

    store = [r for r in results if r.id == "store.connect"]
    assert store and store[0].status is Status.SKIP
    assert "config.load" in store[0].detail  # points at the row carrying the reason


def test_a_missing_explicit_config_path_fails_rather_than_skipping(tmp_path: Path) -> None:
    results = run_verify(
        sections=["store"], smoke_mode="none", service_config=str(tmp_path / "nope.toml")
    )
    load = [r for r in results if r.id == "config.load"]
    assert load and load[0].status is Status.FAIL
    assert exit_code(results) == 1


def test_a_directory_given_as_the_config_path_fails_rather_than_crashing(tmp_path: Path) -> None:
    """A directory reaches load_settings's open, so `verify` must report it, not crash on it.

    The mechanism is stated once at messagefoundry.__main__._load_service_settings. This asserts
    the config.load ROW and the exit code rather than the exception class, because the class
    differs by platform and this leg runs on both."""
    results = run_verify(sections=["store"], smoke_mode="none", service_config=str(tmp_path))
    load = [r for r in results if r.id == "config.load"]
    assert load and load[0].status is Status.FAIL
    assert exit_code(results) == 1


def test_settings_error_never_echoes_a_configured_value(tmp_path: Path) -> None:
    """A verify report is written to disk and pasted into tickets, so a pydantic ValidationError must
    contribute loc+msg only — never `input`, which for a password or DSN would be a credential."""
    secret = "SUPERSECRET-do-not-print-me"
    cfg = tmp_path / "messagefoundry.toml"
    cfg.write_text(
        "[api]" + chr(10) + 'port = "' + secret + '"' + chr(10),
        encoding="utf-8",
    )

    results = run_verify(sections=["store"], smoke_mode="none", service_config=str(cfg))
    rendered = render_json(results) + render_markdown(results) + render_console(results)
    assert secret not in rendered
    load = [r for r in results if r.id == "config.load"]
    assert load and "api.port" in load[0].detail  # the FIELD is named; the value is not


# ---- ADR 0197 Amendment A, AC-A9: the lockable-account census ------------------------------------


def _store_with_accounts(path: Path, *, lockable: bool) -> StoreSettings:
    """A real SQLite store holding one covered local account: lockable (a chosen password, no TOTP)
    or not (an engine-generated credential)."""
    from messagefoundry.auth.permissions import Role

    settings = StoreSettings(path=str(path))

    async def _seed() -> None:
        handle = await open_store(settings, create=True, keyless_chain_refusal=None)
        try:
            await handle.create_user(
                user_id="u-1",
                username="operator-one",
                auth_provider="local",
                password_hash="h",
                must_change_password=not lockable,
                password_generated=not lockable,
                audits=(),
            )
            await handle.upsert_role(role_id=Role.VIEWER.value, display_name="Viewer")
            await handle.set_user_roles("u-1", [Role.VIEWER.value], assigned_by="test", audits=())
        finally:
            await handle.close()

    asyncio.run(_seed())
    return settings


def test_the_verify_census_fails_naming_a_lockable_account(tmp_path: Path) -> None:
    from messagefoundry.config.settings import AuthSettings

    r = checks.check_lockable_accounts(
        _store_with_accounts(tmp_path / "v.db", lockable=True), AuthSettings()
    )
    assert r.status is Status.FAIL, r.detail
    assert "operator-one" in r.detail
    # With the requirement off nothing is covered, so the same store passes: the check reads the
    # posture, not only the rows.
    off = checks.check_lockable_accounts(
        StoreSettings(path=str(tmp_path / "v.db")), AuthSettings(require_mfa=False)
    )
    assert off.status is Status.PASS, off.detail


def test_the_verify_census_passes_a_generated_credential(tmp_path: Path) -> None:
    from messagefoundry.config.settings import AuthSettings

    r = checks.check_lockable_accounts(
        _store_with_accounts(tmp_path / "v.db", lockable=False), AuthSettings()
    )
    assert r.status is Status.PASS, r.detail


def test_the_verify_census_skips_a_store_that_does_not_exist(tmp_path: Path) -> None:
    from messagefoundry.config.settings import AuthSettings

    missing = tmp_path / "absent.db"
    r = checks.check_lockable_accounts(StoreSettings(path=str(missing)), AuthSettings())
    assert r.status is Status.SKIP
    assert not missing.exists()
