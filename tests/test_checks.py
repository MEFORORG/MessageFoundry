# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The ``check`` commit/CI gate: validate (required) + dryrun (gated) + advisory ruff/mypy."""

from __future__ import annotations

import io
import json
import logging
import re
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

import messagefoundry.checks as checks
from messagefoundry.__main__ import main
from messagefoundry.checks import CheckReport, run_checks
from messagefoundry.config.settings import load_settings
from messagefoundry.logging_guard import GuardedStreamHandler, active_guard, set_active_guard
from messagefoundry.logging_setup import configure_logging

SAMPLES_CONFIG = Path(__file__).resolve().parents[1] / "samples" / "config"
RESULTS_RELAY = Path(__file__).resolve().parents[1] / "samples" / "results_relay"
ADT_A01 = (
    "MSH|^~\\&|A|B|C|D|20260101||ADT^A01|MSG1|P|2.5.1\r"
    "EVN|A01|20260101\r"
    "PID|1||100^^^H^MR||DOE^JANE\r"
)


def _out_json(capsys: pytest.CaptureFixture[str]) -> dict[str, Any]:
    return json.loads(capsys.readouterr().out)


def _check(report: dict[str, Any], name: str) -> dict[str, Any]:
    return next(c for c in report["checks"] if c["name"] == name)


def _run_count(detail: object) -> int:
    """The ``N`` from a passing dryrun's ``N run(s) clean ...`` detail (BACKLOG #1671).

    Every dryrun happy-path assertion below goes through this rather than checking ``ok`` alone: a
    gate that stops executing runs still reports ``ok=True`` with ``N`` at zero, so the flag cannot
    tell a real pass from a pass earned by verifying nothing. The count can."""
    m = re.match(r"(\d+) run\(s\) clean", str(detail))
    assert m is not None, f"not a clean-dryrun detail: {detail!r}"
    return int(m.group(1))


def test_check_clean_sample_passes(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["check", "--config", str(SAMPLES_CONFIG), "--no-lint", "--json"]) == 0
    report = _out_json(capsys)
    assert report["ok"] is True
    validate = _check(report, "validate")
    assert validate["ok"] is True and validate["required"] is True
    # dryrun is skipped (no fixtures given) and never blocks
    assert _check(report, "dryrun")["skipped"] is True


def test_check_bad_config_fails(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "bad.py").write_text("raise ValueError('boom')\n", encoding="utf-8")
    assert main(["check", "--config", str(tmp_path), "--no-lint", "--json"]) == 1
    report = _out_json(capsys)
    assert report["ok"] is False
    validate = _check(report, "validate")
    assert validate["ok"] is False and validate["required"] is True


def test_check_dryrun_gates_when_fixtures_present(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    msgs = tmp_path / "messages"
    msgs.mkdir()
    (msgs / "a.hl7").write_bytes(ADT_A01.encode("utf-8"))
    rc = main(
        ["check", "--config", str(SAMPLES_CONFIG), "--messages", str(msgs), "--no-lint", "--json"]
    )
    assert rc == 0
    dr = _check(_out_json(capsys), "dryrun")
    assert dr["required"] is True and dr["ok"] is True and dr["skipped"] is False
    assert _run_count(dr["detail"]) > 0  # a pass has to have RUN something (BACKLOG #1671)


def test_check_dryrun_skipped_without_fixtures(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    msgs = tmp_path / "messages"
    msgs.mkdir()  # empty — no *.hl7
    rc = main(
        ["check", "--config", str(SAMPLES_CONFIG), "--messages", str(msgs), "--no-lint", "--json"]
    )
    assert rc == 0
    dr = _check(_out_json(capsys), "dryrun")
    assert dr["skipped"] is True and dr["required"] is False


def test_check_dryrun_fails_on_bad_message(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    msgs = tmp_path / "messages"
    msgs.mkdir()
    (msgs / "bad.hl7").write_bytes(b"NOT-AN-HL7-MESSAGE\r")
    rc = main(
        ["check", "--config", str(SAMPLES_CONFIG), "--messages", str(msgs), "--no-lint", "--json"]
    )
    assert rc == 1
    report = _out_json(capsys)
    assert report["ok"] is False
    dr = _check(report, "dryrun")
    assert dr["ok"] is False and dr["required"] is True


def test_check_dryrun_fails_on_missing_messages_path(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # An explicitly-given --messages that doesn't exist must fail, not silently skip (low-20).
    missing = tmp_path / "renamed-away"
    rc = main(
        [
            "check",
            "--config",
            str(SAMPLES_CONFIG),
            "--messages",
            str(missing),
            "--no-lint",
            "--json",
        ]
    )
    assert rc == 1
    dr = _check(_out_json(capsys), "dryrun")
    assert dr["ok"] is False and dr["required"] is True and dr["skipped"] is False


def test_check_dryrun_fails_a_missing_config_dir_without_aborting_the_report(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A missing config dir raises ConfigDirMissing, a FileNotFoundError and not a WiringError. Its
    traceback must not abort the remaining legs and the --json report (BACKLOG #5810)."""
    msgs = _feed_fixture(tmp_path, ADT_A01.encode("utf-8"), None)
    missing = tmp_path / "no-such-config"
    rc = main(["check", "--config", str(missing), "--messages", str(msgs), "--no-lint", "--json"])
    assert rc == 1
    report = _out_json(capsys)
    assert _check(report, "validate")["ok"] is False
    dr = _check(report, "dryrun")
    assert dr["ok"] is False and dr["required"] is True and dr["skipped"] is False
    assert dr["detail"].startswith("config did not load")


def test_check_dryrun_alone_fails_closed_on_a_missing_config_dir(tmp_path: Path) -> None:
    """With no validate leg to report the missing directory, the required dry-run leg still fails
    rather than skips, so it cannot pass a gate whose fixtures never ran."""
    result = checks._check_dryrun(
        tmp_path / "no-such-config", _feed_fixture(tmp_path, ADT_A01.encode("utf-8"), None)
    )
    assert result.ok is False and result.required is True and result.skipped is False


def test_check_dryrun_accepts_single_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # A single .hl7 file is dry-run like the `dryrun` CLI accepts, not skipped (low-20).
    one = tmp_path / "a.hl7"
    one.write_bytes(ADT_A01.encode("utf-8"))
    rc = main(
        ["check", "--config", str(SAMPLES_CONFIG), "--messages", str(one), "--no-lint", "--json"]
    )
    assert rc == 0
    dr = _check(_out_json(capsys), "dryrun")
    assert dr["required"] is True and dr["ok"] is True and dr["skipped"] is False
    assert _run_count(dr["detail"]) > 0


# --- stdout belongs to the payload (BACKLOG #1489) ---------------------------
# Every `_out_json` call above asserts that stdout is pure JSON. That assertion was OPTIMISTIC while
# the default log sink wrote to stdout as well: it held only for as long as nothing happened to log.
# The test below is the one that makes it SOUND, by forcing the thing that used to break it.

#: Distinctive enough that finding it in a stream is evidence about THIS record, not a coincidence.
_LOG_MARKER = "a log record fired during a --json subcommand"


@pytest.fixture
def _restore_root_logger() -> Iterator[None]:
    """``configure_logging`` mutates the global root logger AND publishes a process-wide write guard;
    restore both, or a handler bound to this test's capture stream outlives it (which is the very
    failure this section is about)."""
    root = logging.getLogger()
    saved_handlers = root.handlers[:]
    saved_level = root.level
    saved_guard = active_guard()
    try:
        yield
    finally:
        for handler in root.handlers[:]:
            root.removeHandler(handler)
        for handler in saved_handlers:
            root.addHandler(handler)
        root.setLevel(saved_level)
        set_active_guard(saved_guard)


@pytest.mark.usefixtures("_restore_root_logger")
def test_check_json_payload_survives_a_log_record(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A record logged DURING ``check --json`` must not reach stdout.

    The shape that evicted merge-queue entries (BACKLOG #1489 carries the census): a process that
    configured the engine's logging keeps the guarded stdout sink on the root logger, and its stream
    object later goes stale (pytest's capture teardown, an NSSM capture-file swap, a closed pipe).
    The next record fails to write, so the guard rolls the sink onto the LIVE ``sys.stdout`` and
    records the rollover event there, landing ahead of the payload; ``json.loads`` then raises
    ``Extra data: line 1 column 5`` on the ISO timestamp. Forcing the record is what makes that
    deterministic. It is timing-dependent otherwise, which is exactly why the real failures read as
    flakes.

    The guard is doing the right thing and is not touched: writing the notice to the rolled sink is
    how stage 1 proves the replacement accepted a write. What changes is that a ``--json`` subcommand
    no longer leaves a log sink pointed at the stream its payload is going to.
    """
    configure_logging("INFO")
    stdout_sink = logging.getLogger().handlers[0]
    assert isinstance(stdout_sink, GuardedStreamHandler)
    # A CLOSED stream, which is what a capture teardown or a supervisor file-swap leaves behind: the
    # write raises, and the guard re-resolves to whatever `sys.stdout` is now.
    stale = io.StringIO()
    stale.close()
    monkeypatch.setattr(stdout_sink, "stream", stale)

    real_run_checks = checks.run_checks

    def _run_checks_and_log(*args: Any, **kwargs: Any) -> CheckReport:
        logging.getLogger("messagefoundry.test").warning(_LOG_MARKER)
        return real_run_checks(*args, **kwargs)

    monkeypatch.setattr(checks, "run_checks", _run_checks_and_log)

    assert main(["check", "--config", str(SAMPLES_CONFIG), "--no-lint", "--json"]) == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out)["ok"] is True  # stdout carries the payload and nothing else
    assert _LOG_MARKER in captured.err  # and the record was re-routed, not dropped


# --- per-feed fixture mapping (#11) ------------------------------------------
# A malformed body ERRORs against an HL7 inbound (peek fails) but routes fine against a text inbound
# (RawMessage, no parse). That asymmetry is a clean discriminator for "did the fixture run only
# against its mapped feed, or against every inbound?".
BAD_HL7 = b"NOT-AN-HL7-MESSAGE\r"


def _two_feed_config(tmp_path: Path) -> Path:
    cfg = tmp_path / "config"
    cfg.mkdir()
    (cfg / "c.py").write_text(
        "from messagefoundry import inbound, router, File, ContentType\n"
        "inbound('IB_HL7', File(directory='in1'), router='r')\n"
        "inbound('IB_RAW', File(directory='in2'), router='r', content_type=ContentType.TEXT)\n"
        "@router('r')\n"
        "def r(m): return []\n",
        encoding="utf-8",
    )
    return cfg


def test_check_dryrun_pins_fixture_to_feed_subdir(tmp_path: Path) -> None:
    # A fixture under <messages>/IB_RAW/ is dry-run ONLY against IB_RAW (which treats it as text), so
    # it never reaches IB_HL7 (which would ERROR) — the check passes where all-×-all would fail.
    cfg = _two_feed_config(tmp_path)
    msgs = tmp_path / "messages"
    (msgs / "IB_RAW").mkdir(parents=True)
    (msgs / "IB_RAW" / "x.hl7").write_bytes(BAD_HL7)
    dr = next(
        r for r in run_checks(cfg, messages_dir=msgs, run_lint=False).results if r.name == "dryrun"
    )
    assert dr.ok and dr.required and not dr.skipped, dr.detail
    assert "feed-pinned" in dr.detail
    assert _run_count(dr.detail) == 1  # IB_RAW only — the pin is what keeps it off IB_HL7


def test_check_dryrun_unmapped_fixture_runs_every_inbound(tmp_path: Path) -> None:
    # A top-level fixture (no feed subdir) falls back to all-×-all, so it also hits IB_HL7 and errors.
    cfg = _two_feed_config(tmp_path)
    msgs = tmp_path / "messages"
    msgs.mkdir()
    (msgs / "x.hl7").write_bytes(BAD_HL7)
    dr = _assert_the_gate_blocks_on_dryrun(cfg, msgs)
    assert not dr.ok and dr.required and not dr.skipped
    assert "IB_HL7" in dr.detail  # the error names the inbound the unmapped fixture reached


def test_check_dryrun_skips_a_not_deployed_inbound(tmp_path: Path) -> None:
    # #233 (ADR 0111): an unmapped fixture cross-products every inbound — but must NOT be run against a
    # feed nobody deployed. IB_HL7 is present-but-not-deployed here, so the malformed body (which would
    # ERROR against it) only ever reaches IB_RAW and the gate passes. Without the filter, every unmapped
    # fixture in the repo would be cross-producted against a feed the config says is not running.
    cfg = tmp_path / "config"
    cfg.mkdir()
    (cfg / "c.py").write_text(
        "from messagefoundry import inbound, router, File, ContentType\n"
        "inbound('IB_HL7', File(directory='in1'), router='r', deployed=False)\n"
        "inbound('IB_RAW', File(directory='in2'), router='r', content_type=ContentType.TEXT)\n"
        "@router('r')\n"
        "def r(m): return []\n",
        encoding="utf-8",
    )
    msgs = tmp_path / "messages"
    msgs.mkdir()
    (msgs / "x.hl7").write_bytes(BAD_HL7)
    dr = next(
        r for r in run_checks(cfg, messages_dir=msgs, run_lint=False).results if r.name == "dryrun"
    )
    assert dr.ok and dr.required and not dr.skipped, dr.detail
    # IB_RAW only — not the 2 runs a cross-product would do. Exact, via the anchored helper: the
    # substring form this replaced ("1 run(s) clean" in detail) also matched "11 run(s) clean".
    assert _run_count(dr.detail) == 1


# --- the gate must not pass on zero runs (BACKLOG #1671) ---------------------
# The two tests below share ONE config so they differ in exactly one variable: where the fixture
# sits. Both inbounds are deployed=False, so an unmapped fixture has no target at all while a
# pinned one still runs against its feed.


def _no_deployed_feeds_config(tmp_path: Path) -> Path:
    cfg = tmp_path / "config"
    cfg.mkdir()
    (cfg / "c.py").write_text(
        "from messagefoundry import inbound, router, File\n"
        "inbound('IB_ONE', File(directory='in1'), router='r', deployed=False)\n"
        "inbound('IB_TWO', File(directory='in2'), router='r', deployed=False)\n"
        "@router('r')\n"
        "def r(m): return []\n",
        encoding="utf-8",
    )
    return cfg


def test_check_dryrun_fails_when_nothing_was_actually_run(tmp_path: Path) -> None:
    # The degenerate case of the #233 filter above: every fixture is unmapped and no inbound is
    # deployed, so the cross-product target list is empty for every fixture and the inner loop
    # never executes. The gate used to fall through to "0 run(s) clean" — a REQUIRED check
    # reporting a pass having dry-run nothing, over fixtures that were read and are sitting there.
    cfg = _no_deployed_feeds_config(tmp_path)
    msgs = tmp_path / "messages"
    msgs.mkdir()
    (msgs / "x.hl7").write_bytes(ADT_A01.encode("utf-8"))  # top-level, so unmapped
    dr = _assert_the_gate_blocks_on_dryrun(cfg, msgs)
    assert not dr.ok and dr.required and not dr.skipped, dr.detail
    # Attributable to the zero, not merely to some failure: a flag-only assertion would also be
    # satisfied by the gate failing for an unrelated reason.
    assert "0 dry-run(s) executed" in dr.detail
    assert "0 of 2 inbound(s)" in dr.detail


def test_check_dryrun_pinned_fixture_still_runs_against_a_not_deployed_feed(tmp_path: Path) -> None:
    # Same config, fixture pinned instead: the guard above must NOT catch this. An explicit pin
    # runs against its feed even when that feed is not deployed (ADR 0111 — carrying the record is
    # the point of the state), so one run happens and the gate reports a real pass. Without this,
    # the #1671 fix would wrongly FAIL a legitimate pinned-only, nothing-deployed config.
    cfg = _no_deployed_feeds_config(tmp_path)
    msgs = tmp_path / "messages"
    (msgs / "IB_ONE").mkdir(parents=True)
    (msgs / "IB_ONE" / "x.hl7").write_bytes(ADT_A01.encode("utf-8"))
    dr = _run_dryrun(cfg, msgs)
    assert dr.ok and dr.required and not dr.skipped, dr.detail
    assert _run_count(dr.detail) == 1 and "1 feed-pinned" in dr.detail


def test_check_dryrun_non_feed_subdir_falls_back_to_all(tmp_path: Path) -> None:
    # A subdir that names no inbound ('misc') is unmapped → all-×-all (not silently pinned to nothing),
    # so the malformed body still reaches IB_HL7 and errors. Also proves the recursive discovery (the
    # fixture lives only in a subdir, none at top level) doesn't skip the gate.
    cfg = _two_feed_config(tmp_path)
    msgs = tmp_path / "messages"
    (msgs / "misc").mkdir(parents=True)
    (msgs / "misc" / "x.hl7").write_bytes(BAD_HL7)
    dr = _assert_the_gate_blocks_on_dryrun(cfg, msgs)
    assert not dr.ok and dr.required and not dr.skipped
    assert "IB_HL7" in dr.detail


def test_read_message_sets_maps_by_top_level_subdir(tmp_path: Path) -> None:
    from messagefoundry.pipeline.dryrun import read_message_sets

    (tmp_path / "IB_FOO" / "nested").mkdir(parents=True)
    (tmp_path / "IB_FOO" / "a.hl7").write_bytes(b"A")
    (tmp_path / "IB_FOO" / "nested" / "deep.hl7").write_bytes(b"D")  # nested under the feed
    (tmp_path / "top.hl7").write_bytes(b"T")
    (tmp_path / "misc").mkdir()
    (tmp_path / "misc" / "b.hl7").write_bytes(b"B")
    got = {
        label: target
        for label, _p, _raw, target in read_message_sets(tmp_path, ["IB_FOO", "IB_BAR"])
    }
    assert got["a.hl7"] == "IB_FOO"  # directly under a feed subdir → pinned
    assert got["deep.hl7"] == "IB_FOO"  # nested deeper under the feed subdir → still pinned to it
    assert got["top.hl7"] is None  # top-level → unmapped (all-×-all)
    assert got["b.hl7"] is None  # subdir that names no inbound → unmapped (fallback)


def test_read_message_sets_single_file_is_unmapped(tmp_path: Path) -> None:
    from messagefoundry.pipeline.dryrun import read_message_sets

    one = tmp_path / "a.hl7"
    one.write_bytes(ADT_A01.encode("utf-8"))
    got = read_message_sets(one, ["IB_FOO"])
    assert len(got) == 1 and got[0][0] == "a.hl7" and got[0][3] is None


def test_run_checks_skips_lint_when_absent(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(checks, "_tool_command", lambda _module: None)
    report = run_checks(SAMPLES_CONFIG, messages_dir=None, run_lint=True)
    by_name = {r.name: r for r in report.results}
    for tool in ("ruff", "mypy", "ruff-security"):
        assert by_name[tool].skipped is True and by_name[tool].required is False
    assert report.ok is True  # advisory skips never block


def test_run_checks_no_lint_excludes_tools() -> None:
    report = run_checks(SAMPLES_CONFIG, run_lint=False)
    names = {r.name for r in report.results}
    assert {"ruff", "mypy", "ruff-security"}.isdisjoint(names)
    assert "validate" in names and "dryrun" in names


@pytest.mark.skipif(checks._ruff_binary() is None, reason="ruff advisory pass is run-if-installed")
def test_ruff_security_ignores_placeholder_token_fp() -> None:
    # ADR 0144 Increment 3: full `S` over the shipped samples trips S105 on the ADR-0015 body_secrets
    # placeholder token (_TOK_PASSWORD); the curated --ignore S105,S106,S107 suppresses that structural
    # false positive so the advisory pass reports clean (was ok=False carrying S105 under full `S`).
    report = run_checks(SAMPLES_CONFIG, messages_dir=None, run_lint=True)
    rs = {r.name: r for r in report.results}["ruff-security"]
    assert rs.required is False  # still advisory, never blocks
    assert rs.skipped is False and rs.ok is True
    assert "S105" not in rs.detail


def _capture_tool_start(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    seen: dict[str, Any] = {}

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        seen["cmd"] = cmd
        seen["env"] = kwargs["env"]
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", "Key-Pq4Zt8Wm")
    monkeypatch.setenv("VAULT_TOKEN", "hvs.Tok-Rx2Lc7")
    monkeypatch.setenv("PGPASSWORD", "Pw-Hn5Dv1")
    monkeypatch.setenv("CI_DEPLOY_TOKEN_B614", "Ci-Gs9Kb3")
    monkeypatch.setenv("MYPYPATH", "stubs")
    monkeypatch.setenv("PYTHONIOENCODING", "ascii")
    monkeypatch.setattr(subprocess, "run", fake_run)
    return seen


def _assert_no_engine_secret(env: dict[str, str]) -> None:
    upper = {name.upper() for name in env}
    assert not any(name.startswith("MEFOR_") for name in upper)
    assert {"VAULT_TOKEN", "PGPASSWORD", "CI_DEPLOY_TOKEN_B614"}.isdisjoint(upper)
    assert env.get("MYPYPATH") == "stubs"  # the tools' own variables still cross
    assert env.get("PYTHONIOENCODING") == "utf-8"  # pinned over an inherited value
    assert "PATH" in upper


def test_mypy_runs_by_interpreter_path_with_no_engine_secret(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #5375: the tool was started by its bare name, which a PATH search resolves (the
    working directory first, on Windows), and with the engine's whole environment."""
    seen = _capture_tool_start(monkeypatch)
    monkeypatch.setattr(checks, "_tool_installed", lambda _module: True)

    result = checks._run_tool("mypy", "mypy", ["cfg"])

    assert result.ok is True and result.skipped is False
    cmd = seen["cmd"]
    assert cmd[0] == sys.executable and Path(cmd[0]).is_absolute()
    assert cmd[-3:] == ["-m", "mypy", "cfg"]
    assert "-P" in cmd and cmd[cmd.index("utf8") - 1] == "-X"
    _assert_no_engine_secret(seen["env"])


def test_ruff_runs_its_program_by_absolute_path_with_no_engine_secret(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """ruff is its own program, not ``python -m ruff``: on Windows that module starts the program as
    a grandchild, which the 120 s timeout cannot kill."""
    seen = _capture_tool_start(monkeypatch)
    program = str(tmp_path / "ruff.exe")
    monkeypatch.setattr(checks, "_ruff_binary", lambda: program)

    result = checks._run_tool("ruff", "ruff", ["check", "cfg"])

    assert result.ok is True and result.skipped is False
    assert seen["cmd"] == [program, "check", "cfg"]
    _assert_no_engine_secret(seen["env"])


def test_ruff_binary_is_absolute_when_found() -> None:
    found = checks._ruff_binary()
    assert found is None or Path(found).is_absolute()


def test_tool_probe_ignores_a_module_in_the_working_directory(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The child starts with ``-P``, so a module only the working directory holds is not one it
    can run; the probe must not count it as installed."""
    (tmp_path / "b614_cwd_only_tool.py").write_text("", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.syspath_prepend(str(tmp_path))
    assert checks._tool_installed("b614_cwd_only_tool") is False


def test_lint_tool_absent_is_skipped_without_starting_anything(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def no_run(*_a: object, **_k: object) -> None:
        raise AssertionError("a tool that is not installed must not be started")

    monkeypatch.setattr(subprocess, "run", no_run)
    result = checks._run_tool("mypy", "mypy_b614_not_a_module", ["cfg"])
    assert result.skipped is True and result.detail == (
        "not importable by this interpreter outside the working directory; a copy on PATH is not "
        "used"
    )


def test_ruff_not_found_skip_names_where_it_looked(monkeypatch: pytest.MonkeyPatch) -> None:
    def no_run(*_a: object, **_k: object) -> None:
        raise AssertionError("a ruff that was not found must not be started")

    monkeypatch.setattr(checks, "_ruff_binary", lambda: None)
    monkeypatch.setattr(subprocess, "run", no_run)
    result = checks._run_tool("ruff", "ruff", ["check", "cfg"])
    assert result.skipped is True and result.detail == (
        "not found in the scripts folder of this interpreter, its base installation or the user "
        "scheme; a copy on PATH is not used"
    )


def test_accepts_candidate_flags_leading_guard_filter_and_is_advisory(tmp_path: Path) -> None:
    """The accepts= advisory (ADR 0084) flags a @handler that OPENS with a guard-filter and cites the
    ADR, ignores a handler that filters only after real work, and never blocks (required=False)."""
    cfg = tmp_path / "config"
    cfg.mkdir()
    (cfg / "feed.py").write_text(
        "from messagefoundry import handler, Send\n\n"
        "@handler('H_guard')\n"
        "def h_guard(msg):\n"
        "    if msg.field('MSH-9') != 'ADT':\n"
        "        return []\n"
        "    return [Send('OB_X', msg)]\n\n"
        "@handler('H_clean')\n"
        "def h_clean(msg):\n"
        "    out = msg\n"
        "    if out.field('X') == 'Y':\n"
        "        return []\n"
        "    return [Send('OB_X', out)]\n",
        encoding="utf-8",
    )
    res = checks._check_accepts_candidate(cfg)
    assert res.required is False and res.ok is True  # advisory: never blocks the gate
    assert res.skipped is False
    assert "h_guard" in res.detail and "h_clean" not in res.detail
    assert "0084" in res.detail


def test_accepts_candidate_flags_an_empty_tuple_guard_exactly_like_an_empty_list(
    tmp_path: Path,
) -> None:
    """``return ()`` is the same filter as ``return []`` and must be flagged the same (BACKLOG #341).

    Both empty containers partition to no deliveries, and the Steps lens has always recognized the pair
    together (ADR 0108 §6). This advisory recognized only the list form, making it the one place in the
    codebase that treated the two idioms differently — it silently under-flagged the tuple guard. The
    two handlers below are byte-identical apart from ``[]`` vs ``()``, so the assertion cannot pass by
    the flagger being inert: ``H_list`` must appear for the same reason ``H_tuple`` must."""
    cfg = tmp_path / "config"
    cfg.mkdir()
    (cfg / "feed.py").write_text(
        "from messagefoundry import handler, Send\n\n"
        "@handler('H_tuple')\n"
        "def h_tuple(msg):\n"
        "    if msg.field('MSH-9') != 'ADT':\n"
        "        return ()\n"
        "    return [Send('OB_X', msg)]\n\n"
        "@handler('H_list')\n"
        "def h_list(msg):\n"
        "    if msg.field('MSH-9') != 'ADT':\n"
        "        return []\n"
        "    return [Send('OB_X', msg)]\n",
        encoding="utf-8",
    )
    res = checks._check_accepts_candidate(cfg)
    assert "h_tuple" in res.detail and "h_list" in res.detail
    assert res.required is False and res.skipped is False  # still advisory, still fired


def test_accepts_candidate_inert_without_leading_guard(tmp_path: Path) -> None:
    """A handler that does NOT open with a guard-filter yields a skipped no-op, still advisory."""
    cfg = tmp_path / "config"
    cfg.mkdir()
    (cfg / "feed.py").write_text(
        "from messagefoundry import handler, Send\n\n"
        "@handler('H')\n"
        "def h(msg):\n"
        "    return [Send('OB', msg)]\n",
        encoding="utf-8",
    )
    res = checks._check_accepts_candidate(cfg)
    assert res.ok is True and res.required is False and res.skipped is True


def test_results_relay_template_passes_check() -> None:
    # The committed Wave-1 porting template must stay validate + dryrun green on every CI run.
    report = run_checks(RESULTS_RELAY, messages_dir=RESULTS_RELAY / "messages", run_lint=False)
    assert report.ok is True
    by_name = {r.name: r for r in report.results}
    assert by_name["validate"].ok and by_name["validate"].required
    dr = by_name["dryrun"]
    assert dr.required and dr.ok and not dr.skipped


def test_results_relay_template_transform_output() -> None:
    # Gate the authoring pattern itself (not just "it loads"): the transform must drop the cancelled
    # result, remap test codes, renumber OBX, fan out to both destinations, and collapse PID-3.
    from messagefoundry.config.wiring import load_config
    from messagefoundry.pipeline.dryrun import dry_run

    registry = load_config(RESULTS_RELAY)
    raw = (RESULTS_RELAY / "messages" / "oru_results.hl7").read_text(encoding="utf-8")
    result = dry_run(registry, raw)

    assert [d.to for d in result.deliveries] == ["OB_EHR_ORU", "FILE-OUT_LABCO_ORU"]
    out = result.deliveries[0].payload
    assert out.count("OBX|") == 3  # cancelled Potassium dropped; 3 results renumbered
    assert "GLUC^Glucose" in out and "SOD^Sodium" in out and "CHLOR^Chloride" in out
    assert "Potassium" not in out  # the OBX-11=X result is gone
    assert "MRN001^^^HOSP^MR" in out and "ACC555" not in out  # PID-3 collapsed to the MR id

    # the all-cancelled message relays nothing (FILTERED)
    cancelled = (RESULTS_RELAY / "messages" / "oru_all_cancelled.hl7").read_text(encoding="utf-8")
    assert dry_run(registry, cancelled).deliveries == []


def test_check_json_shape(capsys: pytest.CaptureFixture[str]) -> None:
    main(["check", "--config", str(SAMPLES_CONFIG), "--no-lint", "--json"])
    report = _out_json(capsys)
    assert set(report.keys()) == {"ok", "checks"}
    for c in report["checks"]:
        assert set(c.keys()) == {"name", "ok", "required", "skipped", "detail"}


# --- executable acceptance criteria: <fixture>.expect (Secure Development Standards §5 / R2) -------


def _delivering_config(tmp_path: Path, inbound_kwargs: str = "") -> Path:
    cfg = tmp_path / "config"
    cfg.mkdir()
    (cfg / "c.py").write_text(
        "from messagefoundry import inbound, outbound, router, handler, File, Send\n"
        f"inbound('IB_X', File(directory='in'), router='r'{inbound_kwargs})\n"
        "outbound('OB_X', File(directory='out'))\n"
        "@router('r')\n"
        "def r(m): return ['h']\n"
        "@handler('h')\n"
        "def h(m): return Send('OB_X', m)\n",
        encoding="utf-8",
    )
    return cfg


def _unrouted_config(tmp_path: Path) -> Path:
    cfg = tmp_path / "config"
    cfg.mkdir()
    (cfg / "c.py").write_text(
        "from messagefoundry import inbound, router, File\n"
        "inbound('IB_X', File(directory='in'), router='r')\n"
        "@router('r')\n"
        "def r(m): return []\n",
        encoding="utf-8",
    )
    return cfg


def _run_dryrun(cfg: Path, msgs: Path) -> checks.CheckResult:
    results = run_checks(cfg, messages_dir=msgs, run_lint=False).results
    return next(r for r in results if r.name == "dryrun")


def _assert_the_gate_blocks_on_dryrun(cfg: Path, msgs: Path) -> checks.CheckResult:
    """Assert the WHOLE GATE fails because of the dryrun check, and return that check.

    Asserting only the dryrun check's own ``ok`` flag proves the check noticed, not that the gate
    blocked: with ``CheckResult.blocking`` stubbed to ``False`` both ``.expect`` failure tests
    stayed green (Fable packet 10, part 6, control C; BACKLOG #1746 limb 1), and so did three other
    dryrun-failure tests that asserted only ``ok``, ``required`` and ``skipped``. Every dryrun test
    that expects a failure goes through here. ``blocking`` and the report verdict are what
    ``messagefoundry check`` turns into its exit code.
    """
    report = run_checks(cfg, messages_dir=msgs, run_lint=False)
    dr = next(r for r in report.results if r.name == "dryrun")
    assert dr.blocking, dr
    assert report.ok is False, [r.name for r in report.results if r.blocking]
    return dr


def _feed_fixture(tmp_path: Path, body: bytes, expect: str | None) -> Path:
    msgs = tmp_path / "messages" / "IB_X"
    msgs.mkdir(parents=True)
    (msgs / "a.hl7").write_bytes(body)
    if expect is not None:
        (msgs / "a.hl7.expect").write_text(expect, encoding="utf-8")
    return tmp_path / "messages"


def test_expect_received_matches_delivering_fixture(tmp_path: Path) -> None:
    cfg = _delivering_config(tmp_path)
    msgs = _feed_fixture(tmp_path, ADT_A01.encode("utf-8"), "RECEIVED\n")
    dr = _run_dryrun(cfg, msgs)
    assert dr.ok and dr.required, dr.detail
    assert "expectation-checked" in dr.detail


def test_expect_mismatch_fails(tmp_path: Path) -> None:
    cfg = _delivering_config(tmp_path)  # actually RECEIVED
    msgs = _feed_fixture(tmp_path, ADT_A01.encode("utf-8"), "FILTERED\n")
    dr = _assert_the_gate_blocks_on_dryrun(cfg, msgs)
    assert not dr.ok and dr.required
    assert "expected FILTERED" in dr.detail and "RECEIVED" in dr.detail


def test_expect_error_passes_for_malformed_message(tmp_path: Path) -> None:
    # A fixture that should dead-letter: assert ERROR, and the malformed HL7 makes it so → passes.
    cfg = _delivering_config(tmp_path)
    msgs = _feed_fixture(tmp_path, b"NOT-AN-HL7-MESSAGE\r", "ERROR")
    dr = _run_dryrun(cfg, msgs)
    assert dr.ok and dr.required, dr.detail


def _strict_config(tmp_path: Path) -> Path:
    return _delivering_config(tmp_path, ", strict=True, hl7_version='2.5.1', strict_timeout_s=30.0")


def _slow_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every read of the dry-run's monotonic clock advances it 31 s, so each strict validate
    measures past the config's 30 s timeout without the test sleeping."""
    import itertools
    import time
    from types import SimpleNamespace

    from messagefoundry.pipeline import dryrun

    ticks = itertools.count()
    # The module's own `time` name only, so the patched clock reaches nothing outside dryrun.
    monkeypatch.setattr(
        dryrun, "time", SimpleNamespace(time=time.time, monotonic=lambda: next(ticks) * 31.0)
    )


def _late_validate(monkeypatch: pytest.MonkeyPatch, outcome: str) -> None:
    """Replace the dry run's strict validate with one that passes (``"pass"``) or raises
    (``"raise"``); with :func:`_slow_clock` it then finishes after the timeout either way."""
    from messagefoundry.parsing.validate import ValidationResult
    from messagefoundry.pipeline import dryrun

    def late(*args: object, **kwargs: object) -> ValidationResult:
        if outcome == "raise":
            raise RuntimeError("validator fault")
        return ValidationResult(True, "2.5.1", [])

    monkeypatch.setattr(dryrun, "validate", late)


@pytest.mark.parametrize(
    ("outcome", "expect"),
    # The reason form fails too, on a reason the timeout text lacks, and on one it holds that does
    # not name the timeout, which a content-refusal fixture could carry.
    [
        ("pass", "ERROR\n"),
        ("raise", "ERROR\n"),
        ("pass", "ERROR PV1"),
        ("raise", "ERROR PV1"),
        ("pass", "ERROR strict-validation"),
    ],
)
def test_expect_error_does_not_pass_on_a_strict_validation_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, outcome: str, expect: str
) -> None:
    # BACKLOG #5107: a timeout is the validator's clock, not the message, so a fixture that expects
    # ERROR must not pass on one whose validate, late, found nothing wrong or raised, unless its
    # reason names the timeout text (the test below).
    _slow_clock(monkeypatch)
    _late_validate(monkeypatch, outcome)
    cfg = _strict_config(tmp_path)
    msgs = _feed_fixture(tmp_path, ADT_A01.encode("utf-8"), expect)
    dr = _assert_the_gate_blocks_on_dryrun(cfg, msgs)
    if expect.startswith("ERROR "):
        assert "reason does not match" in dr.detail, dr.detail
        assert expect.split(" ", 1)[1] not in dr.detail, dr.detail
    else:
        assert "expected ERROR, got a strict-validation timeout" in dr.detail, dr.detail


@pytest.mark.parametrize("outcome", ["pass", "raise"])
def test_expect_error_reason_naming_the_timeout_text_passes_on_a_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, outcome: str
) -> None:
    # BACKLOG #5107: the listener records a begun validate that runs past the timeout as a final
    # AR (docs/HL7-VALIDATION.md), so a fixture may pin that DoS backstop: a valid but slow body,
    # or one whose late validate raised, passes `ERROR <reason>` when the timeout text has it.
    _slow_clock(monkeypatch)
    _late_validate(monkeypatch, outcome)
    cfg = _strict_config(tmp_path)
    msgs = _feed_fixture(tmp_path, ADT_A01.encode("utf-8"), "ERROR strict-validation timed out\n")
    dr = _run_dryrun(cfg, msgs)
    assert dr.ok and "expectation-checked" in dr.detail, dr.detail
    # The control: the same run under a bare ERROR fails, so the reason is what passed it.
    Path(f"{msgs / 'IB_X' / 'a.hl7'}.expect").write_text("ERROR\n", encoding="utf-8")
    dr = _assert_the_gate_blocks_on_dryrun(cfg, msgs)
    assert "expected ERROR, got a strict-validation timeout" in dr.detail, dr.detail


@pytest.mark.parametrize(("reason", "passes"), [("timed out", True), ("PV1", False)])
def test_expect_error_reason_beside_an_empty_late_verdict(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reason: str, passes: bool
) -> None:
    # A late refusal whose text is empty is still a verdict, and the run's error is still the
    # timeout text: a reason in either passes, a reason in neither fails.
    from messagefoundry.parsing.validate import ValidationResult
    from messagefoundry.pipeline import dryrun

    _slow_clock(monkeypatch)
    monkeypatch.setattr(dryrun, "validate", lambda *a, **k: ValidationResult(False, "2.5.1", [""]))
    cfg = _strict_config(tmp_path)
    msgs = _feed_fixture(tmp_path, ADT_A01.encode("utf-8"), f"ERROR {reason}")
    if passes:
        dr = _run_dryrun(cfg, msgs)
        assert dr.ok and "expectation-checked" in dr.detail, dr.detail
    else:
        dr = _assert_the_gate_blocks_on_dryrun(cfg, msgs)
        assert "reason does not match" in dr.detail, dr.detail


# The reason form is matched against the validator's verdict, not the timeout text in the error.
@pytest.mark.parametrize("expect", ["ERROR\n", "ERROR PV1"])
def test_expect_error_passes_on_a_late_strict_content_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, expect: str
) -> None:
    # BACKLOG #5107: a slow runner must not fail a correct fixture. ADT_A01 has no PV1, so the real
    # validate refuses its content; on the fake clock that refusal arrives after the timeout, and
    # it still satisfies ERROR.
    _slow_clock(monkeypatch)
    cfg = _strict_config(tmp_path)
    msgs = _feed_fixture(tmp_path, ADT_A01.encode("utf-8"), expect)
    dr = _run_dryrun(cfg, msgs)
    assert dr.ok and "expectation-checked" in dr.detail, dr.detail
    # The control: the run did time out, so without an .expect it fails on the timeout text.
    Path(f"{msgs / 'IB_X' / 'a.hl7'}.expect").unlink()
    dr = _assert_the_gate_blocks_on_dryrun(cfg, msgs)
    assert "timed out" in dr.detail, dr.detail


def test_expect_error_passes_on_a_strict_validation_content_refusal(tmp_path: Path) -> None:
    # The control for the test above: the same fixture and config, validated inside the timeout,
    # is refused for its content, and that ERROR still satisfies the bare ERROR form.
    cfg = _strict_config(tmp_path)
    msgs = _feed_fixture(tmp_path, ADT_A01.encode("utf-8"), "ERROR")
    dr = _run_dryrun(cfg, msgs)
    assert dr.ok and "expectation-checked" in dr.detail, dr.detail
    # And the refusal is the content one: with no .expect the same fixture fails on hl7apy's text.
    Path(f"{msgs / 'IB_X' / 'a.hl7'}.expect").unlink()
    dr = _assert_the_gate_blocks_on_dryrun(cfg, msgs)
    assert "timed out" not in dr.detail and "PV1" in dr.detail, dr.detail


def test_expect_error_reason_passes_when_the_error_contains_it(tmp_path: Path) -> None:
    # BACKLOG #5107: `ERROR <reason>` pins why the run failed. ADT_A01 has no PV1, and hl7apy's
    # refusal names it.
    cfg = _strict_config(tmp_path)
    msgs = _feed_fixture(tmp_path, ADT_A01.encode("utf-8"), "ERROR PV1\n")
    dr = _run_dryrun(cfg, msgs)
    assert dr.ok and "expectation-checked" in dr.detail, dr.detail


@pytest.mark.parametrize(("reason", "passes"), [("bad ZZ1", True), ("bad ZZ2", False)])
def test_expect_error_reason_is_matched_against_a_handler_fault(
    tmp_path: Path, reason: str, passes: bool
) -> None:
    # The run's error is the candidate for every non-strict ERROR, a Handler raise among them.
    cfg = tmp_path / "config"
    cfg.mkdir()
    (cfg / "c.py").write_text(
        "from messagefoundry import inbound, router, handler, File\n"
        "inbound('IB_X', File(directory='in'), router='r')\n"
        "@router('r')\n"
        "def r(m): return ['h']\n"
        "@handler('h')\n"
        "def h(m): raise ValueError('bad ZZ1')\n",
        encoding="utf-8",
    )
    msgs = _feed_fixture(tmp_path, ADT_A01.encode("utf-8"), f"ERROR {reason}")
    if passes:
        dr = _run_dryrun(cfg, msgs)
        assert dr.ok and "expectation-checked" in dr.detail, dr.detail
    else:
        dr = _assert_the_gate_blocks_on_dryrun(cfg, msgs)
        assert "reason does not match" in dr.detail, dr.detail


def test_expect_reason_joined_without_a_space_is_not_echoed(tmp_path: Path) -> None:
    cfg = _delivering_config(tmp_path)
    msgs = _feed_fixture(tmp_path, ADT_A01.encode("utf-8"), "ERROR:DOE^JOHN")
    dr = _assert_the_gate_blocks_on_dryrun(cfg, msgs)
    assert "invalid .expect disposition" in dr.detail, dr.detail
    assert "DOE" not in dr.detail, dr.detail


def test_invalid_expect_disposition_text_survives_redaction(tmp_path: Path) -> None:
    # BACKLOG #5107: a comma-joined run of upper-case names ("ERROR, FILTERED") reads to the PHI
    # redaction as a family-comma-given name. check appends this advice to its errors raw and
    # prints it unredacted today, so this pins that the bare advice text survives redact() and
    # safe_text() unchanged, rather than turning to [redacted] on a path that redacts it.
    from messagefoundry.redaction import redact, safe_text

    fixture = tmp_path / "m.hl7"
    Path(f"{fixture}.expect").write_text("FOO\n", encoding="utf-8")
    with pytest.raises(ValueError) as excinfo:
        checks._expected_disposition(fixture, cap=4096)
    msg = str(excinfo.value)
    assert "NOT_DEPLOYED" in msg and "alias RECEIVED" in msg, msg
    assert redact(msg) == msg
    assert safe_text(msg) == msg


def test_an_unreadable_expect_sidecar_is_named_as_a_sidecar_not_a_fixture(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The sidecar's refusal must say a sidecar could not be read. Read as "cannot read fixture
    # <label>", it names a fixture that does not exist, under a label no fixture carries.
    from messagefoundry.redaction import safe_name

    fixture = tmp_path / "m.hl7"
    fixture.write_bytes(ADT_A01.encode("utf-8"))
    sidecar = Path(f"{fixture}.expect")
    sidecar.write_text("PROCESSED\n", encoding="utf-8")
    real_open = Path.open

    def _open(self: Path, *args: Any, **kwargs: Any) -> Any:
        if self == sidecar:
            raise PermissionError(13, "Permission denied", str(self))
        return real_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", _open)
    with pytest.raises(ValueError) as excinfo:
        checks._expected_disposition(fixture, cap=4096)
    msg = str(excinfo.value)
    assert msg == f"cannot read .expect sidecar {safe_name(sidecar.name)}: Permission denied", msg
    assert "fixture" not in msg, msg


def test_expect_sidecar_with_a_utf8_bom_is_read(tmp_path: Path) -> None:
    cfg = _strict_config(tmp_path)
    msgs = _feed_fixture(tmp_path, ADT_A01.encode("utf-8"), "\ufeffERROR PV1")
    dr = _run_dryrun(cfg, msgs)
    assert dr.ok and "expectation-checked" in dr.detail, dr.detail


@pytest.mark.parametrize("reason", ["ZZ9-not-in-the-error", "pv1"])
def test_expect_error_reason_fails_when_the_error_lacks_it(tmp_path: Path, reason: str) -> None:
    # A different reason fails, and the match is case-sensitive. The detail prints neither the
    # error nor the reason: both can quote message content, and the detail lands in a CI log.
    cfg = _strict_config(tmp_path)
    msgs = _feed_fixture(tmp_path, ADT_A01.encode("utf-8"), f"ERROR {reason}\n")
    dr = _assert_the_gate_blocks_on_dryrun(cfg, msgs)
    assert "reason does not match" in dr.detail, dr.detail
    assert reason not in dr.detail and "PV1" not in dr.detail, dr.detail


@pytest.mark.parametrize(
    ("expect", "says"),
    [
        ("FILTERED some reason", "only ERROR takes a reason"),
        ("ERROR first line\nsecond line", "holds one line"),
        ("ERROR\tsome reason", "with one space"),
        ("ERROR  some reason", "with one space"),
        ("RECEIVED\n# some reason", "holds one line"),
        # A stray second line under a bare word is named as such, not as a separator fault.
        ("ERROR\n# some reason", "holds one line"),
        ("ERROR\r\nsome reason", "holds one line"),
    ],
)
def test_expect_reason_form_refuses_a_malformed_sidecar(
    tmp_path: Path, expect: str, says: str
) -> None:
    cfg = _delivering_config(tmp_path)
    msgs = _feed_fixture(tmp_path, ADT_A01.encode("utf-8"), expect)
    dr = _assert_the_gate_blocks_on_dryrun(cfg, msgs)
    assert says in dr.detail, dr.detail
    # The refusal names the word, never the reason, which can quote message content.
    assert "some reason" not in dr.detail and "first line" not in dr.detail, dr.detail


def test_expect_unrouted_is_case_insensitive(tmp_path: Path) -> None:
    cfg = _unrouted_config(tmp_path)  # router returns [] → UNROUTED
    msgs = _feed_fixture(tmp_path, ADT_A01.encode("utf-8"), "unrouted\n")
    dr = _run_dryrun(cfg, msgs)
    assert dr.ok and dr.required, dr.detail


def test_expect_processed_aliases_received(tmp_path: Path) -> None:
    cfg = _delivering_config(tmp_path)
    msgs = _feed_fixture(tmp_path, ADT_A01.encode("utf-8"), "PROCESSED\n")  # alias → RECEIVED
    dr = _run_dryrun(cfg, msgs)
    assert dr.ok, dr.detail


def test_expect_invalid_value_fails(tmp_path: Path) -> None:
    cfg = _delivering_config(tmp_path)
    msgs = _feed_fixture(tmp_path, ADT_A01.encode("utf-8"), "BOGUS")
    dr = _assert_the_gate_blocks_on_dryrun(cfg, msgs)
    assert not dr.ok and dr.required
    assert "invalid .expect" in dr.detail


def test_no_expect_keeps_default_semantics(tmp_path: Path) -> None:
    # Without a .expect sidecar a delivering fixture passes and is NOT expectation-checked.
    cfg = _delivering_config(tmp_path)
    msgs = _feed_fixture(tmp_path, ADT_A01.encode("utf-8"), None)
    dr = _run_dryrun(cfg, msgs)
    assert dr.ok and "expectation-checked" not in dr.detail


_LOOKUP_CALLS = {
    "db_lookup": "db_lookup('clarity', 'SELECT npi FROM p WHERE mrn = :mrn', {'mrn': 'M1'})",
    "fhir_lookup": "fhir_lookup('epic', 'Patient/123')",
}


@pytest.mark.parametrize("bridge", sorted(_LOOKUP_CALLS))
@pytest.mark.parametrize("sandbox_mode", ["off", "subprocess", "isolated"])
def test_a_lookup_handler_fails_the_gate_in_every_sandbox_mode(
    tmp_path: Path, bridge: str, sandbox_mode: str
) -> None:
    # The dry run has no live lookup runner, so a Handler that reaches db_lookup/fhir_lookup ERRORs
    # and, with no `.expect` sidecar, blocks the gate whatever `[sandbox].mode` says. The mode axis
    # pins that the verdict does not depend on the mode; it would trip only if a lookup started to
    # succeed in the preview. docs/CONFIGURATION.md, [sandbox].
    cfg = tmp_path / "config"
    cfg.mkdir()
    (cfg / "c.py").write_text(
        f"from messagefoundry import inbound, outbound, router, handler, File, Send, {bridge}\n"
        "inbound('IB_X', File(directory='in'), router='r')\n"
        "outbound('OB_X', File(directory='out'))\n"
        "@router('r')\n"
        "def r(m): return ['h']\n"
        "@handler('h')\n"
        "def h(m):\n"
        f"    {_LOOKUP_CALLS[bridge]}\n"
        "    return Send('OB_X', m)\n",
        encoding="utf-8",
    )
    toml = tmp_path / "messagefoundry.toml"
    toml.write_text(f'[sandbox]\nmode = "{sandbox_mode}"\n', encoding="utf-8")
    # Control: the gate resolves THIS file and it carries the mode, so the arms really differ.
    assert checks._resolve_service_toml(cfg, service_config=None, suppress_search=False) == toml
    assert load_settings(config_path=toml, environ={}).sandbox.mode == sandbox_mode
    msgs = _feed_fixture(tmp_path, ADT_A01.encode("utf-8"), None)
    dr = _assert_the_gate_blocks_on_dryrun(cfg, msgs)
    assert "1/1 run(s) failed" in dr.detail and bridge in dr.detail, dr.detail


# --- posture check (#5): catch a custom env with no explicit posture at check time ----------------


def _config_repo(tmp_path: Path, toml_body: str) -> Path:
    """A minimal ADR-0017-shaped config repo: messagefoundry.toml at the root, modules under config/."""
    repo = tmp_path / "repo"
    cfg = repo / "config"
    cfg.mkdir(parents=True)
    (cfg / "c.py").write_text(
        "from messagefoundry import inbound, router, File\n"
        "inbound('IB_X', File(directory='in'), router='r')\n"
        "@router('r')\n"
        "def r(m): return []\n",
        encoding="utf-8",
    )
    (repo / "messagefoundry.toml").write_text(toml_body, encoding="utf-8")
    return cfg


def test_posture_fails_custom_env_without_posture(tmp_path: Path) -> None:
    # A CUSTOM env name (not dev/staging/prod) with no [ai].data_class/[ai].production is exactly the
    # serve-time foot-gun: require_posture() raises, so the check must FAIL and name the missing keys.
    cfg = _config_repo(tmp_path, '[ai]\nenvironment = "poc"\n')
    report = run_checks(cfg, run_lint=False)
    posture = next(r for r in report.results if r.name == "posture")
    assert posture.required and not posture.ok and not posture.skipped
    # The refusal named BOTH posture keys until BACKLOG #1279 removed the data class. A custom env
    # still has to declare its production tier, and that is now the whole of what it must declare.
    assert "production_instance" in posture.detail
    assert "handles_real_patient_data" not in posture.detail
    assert report.ok is False  # a required check failed -> the gate fails


def test_posture_ok_builtin_env(tmp_path: Path) -> None:
    # A built-in env name (dev) derives its posture, so the check passes without explicit keys.
    cfg = _config_repo(tmp_path, '[ai]\nenvironment = "dev"\n')
    report = run_checks(cfg, run_lint=False)
    posture = next(r for r in report.results if r.name == "posture")
    assert posture.required and posture.ok and not posture.skipped
    assert "dev" in posture.detail


def test_posture_ok_custom_env_with_explicit_posture(tmp_path: Path) -> None:
    # A custom name is fine once posture is set explicitly (decoupled from the name, ADR 0017).
    cfg = _config_repo(
        tmp_path,
        "security.block_unlisted_outbound = true\nsecurity.production_instance = false\n"
        '[ai]\nenvironment = "poc"\n',
    )
    report = run_checks(cfg, run_lint=False)
    posture = next(r for r in report.results if r.name == "posture")
    assert posture.required and posture.ok and not posture.skipped


def test_posture_skips_without_service_toml(tmp_path: Path) -> None:
    # No messagefoundry.toml in the config tree (or CWD) -> skip gracefully, never error. The bare
    # samples/config dir has no service toml above it, so this also covers the common standalone case.
    cfg = tmp_path / "config"
    cfg.mkdir()
    (cfg / "c.py").write_text(
        "from messagefoundry import inbound, router, File\n"
        "inbound('IB_X', File(directory='in'), router='r')\n"
        "@router('r')\n"
        "def r(m): return []\n",
        encoding="utf-8",
    )
    report = run_checks(cfg, run_lint=False)
    posture = next(r for r in report.results if r.name == "posture")
    assert posture.required and posture.ok and posture.skipped
    assert report.ok is True  # a skip never blocks


# --- reference-backend check (ADR 0006 "Backend support") -----------------------------------------
#
# The reference-set snapshot store ships on all three backends (SQL Server ported by BACKLOG #235). The
# allow-list gate STAYS for any future backend that leaves the protocol default False: a config declaring
# a Reference(...) against such a backend used to pass this whole gate and then raise on every
# reference(...) read at run time — post-ACK, forever. The gate refuses the pairing here, keyed on the
# DECLARED [store] backend, mirroring serve's start-time gate. The failing arm below monkeypatches the
# SQL Server class flag back to False to STAND IN for that future backend (the lazy class-flag resolution
# in store/base.py backend_supports_reference_sets makes the patch flow through).


# StoreSettings._require_server_db_fields rejects a bare `backend = "sqlserver"` (a server-DB backend must
# carry its connection essentials), so the check's fail-safe "settings did not load -> SKIP" arm would
# swallow the gate. A sqlserver toml therefore has to be a COMPLETE one — dummy values, never dialed: the
# check only reads the declared backend.
_SQLSERVER_TOML = (
    "[store]\n"
    'backend = "sqlserver"\n'
    'server = "db.example.invalid"\n'
    'database = "mefor"\n'
    'username = "mefor_svc"\n'
)


def _reference_repo(tmp_path: Path, toml_body: str, *, with_reference: bool) -> Path:
    """A config repo (messagefoundry.toml at the root, modules under config/), optionally declaring a
    reference set backed by a real CSV."""
    repo = tmp_path / "repo"
    cfg = repo / "config"
    cfg.mkdir(parents=True)
    csv = repo / "npi.csv"
    csv.write_text("key,value\nMED1,9991\n", encoding="utf-8")
    ref_line = (
        f"Reference('provider_npi', source=FileRef(path={str(csv)!r}))\n" if with_reference else ""
    )
    (cfg / "c.py").write_text(
        "from messagefoundry import inbound, router, File, Reference, FileRef\n"
        "inbound('IB_X', File(directory='in'), router='r')\n"
        f"{ref_line}"
        "@router('r')\n"
        "def r(m): return []\n",
        encoding="utf-8",
    )
    (repo / "messagefoundry.toml").write_text(toml_body, encoding="utf-8")
    return cfg


def _reference_check(cfg: Path) -> tuple[checks.CheckReport, checks.CheckResult]:
    report = run_checks(cfg, run_lint=False)
    return report, next(r for r in report.results if r.name == "reference-backend")


def test_check_fails_when_reference_set_declared_against_unsupporting_backend(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # THE FAILING ARM, preserved past the #235 flip. SQL Server now supports reference sets, so fake the
    # one shape left to guard — a backend whose class flag is the allow-list default False — by patching
    # the SQL Server flag back off. Such a config must FAIL a required check, naming the set and the
    # backend, instead of passing the gate and breaking every reading message at run time.
    from messagefoundry.store.sqlserver import SqlServerStore

    monkeypatch.setattr(SqlServerStore, "supports_reference_sets", False)
    cfg = _reference_repo(tmp_path, _SQLSERVER_TOML, with_reference=True)
    report, result = _reference_check(cfg)
    assert result.required and not result.ok and not result.skipped
    assert "provider_npi" in result.detail and "sqlserver" in result.detail
    assert report.ok is False  # a required check failed -> the gate fails


# The settings here name no environment, and the required retention leg judges them anyway
# (vault BACKLOG #2280). This test asserts a green gate, so it takes windows on the two
# warn-only tiers that ship with none.
@pytest.mark.usefixtures("bounded_warn_only_retention")
def test_check_passes_reference_set_against_sqlserver_backend(tmp_path: Path) -> None:
    # THE #235 END STATE: the exact config that was this gate's headline bug — a Reference(...) against
    # [store] backend = "sqlserver" — now PASSES the required check, because the SQL Server store
    # implements the ADR 0006 snapshot store (reference/reference_version tables at SQLite/PG parity).
    cfg = _reference_repo(tmp_path, _SQLSERVER_TOML, with_reference=True)
    report, result = _reference_check(cfg)
    assert result.required and result.ok and not result.skipped
    assert "sqlserver" in result.detail  # the PASS detail names the declared backend
    assert report.ok is True


# The retention leg is required too (vault BACKLOG #2280), and arm (b) asserts the whole gate is
# green, so it takes windows on the two warn-only tiers that ship with none.
@pytest.mark.usefixtures("bounded_warn_only_retention")
def test_reference_backend_check_skips_and_passes_appropriately(tmp_path: Path) -> None:
    # The three fail-safe arms (the _check_build convention), so the new REQUIRED check can never block
    # an existing green config.

    # (a) no messagefoundry.toml -> SKIP: a bare config dir declares no backend, and the SQLITE default
    # supports reference sets anyway.
    bare = tmp_path / "bare"
    bare.mkdir()
    (bare / "c.py").write_text(
        "from messagefoundry import inbound, router, File\n"
        "inbound('IB_X', File(directory='in'), router='r')\n"
        "@router('r')\n"
        "def r(m): return []\n",
        encoding="utf-8",
    )
    _, result = _reference_check(bare)
    assert result.required and result.ok and result.skipped

    # (b) the default (SQLite) backend + a declared Reference(...) -> PASS (it ships the snapshot store).
    report, result = _reference_check(
        _reference_repo(tmp_path / "b", '[ai]\nenvironment = "dev"\n', with_reference=True)
    )
    assert result.required and result.ok and not result.skipped
    assert report.ok is True

    # (c) the sqlserver backend but NO Reference(...) -> PASS: the gate keys on DECLARATION, so an
    # existing SQL Server deployment that doesn't use reference sets is unaffected.
    report, result = _reference_check(
        _reference_repo(tmp_path / "c", _SQLSERVER_TOML, with_reference=False)
    )
    assert result.required and result.ok and not result.skipped
    assert report.ok is True


# --- #230 P4 (ADR 0104): the dryrun sub-check previews the engine's copy-on-Send posture ----------
#
# The gate resolves [pipeline].snapshot_on_send from this instance's messagefoundry.toml (same
# resolution as the posture check) and threads it into every dry_run; no resolvable settings -> the
# Settings-model default (ON), never a silent OFF. Copy-on-Send changes delivered BYTES only, so the
# sub-check's disposition expectations are unchanged by the threading.


def _fanout_repo(tmp_path: Path, toml_body: str | None) -> Path:
    """An ADR-0017-shaped repo whose handler is a divergent fan-out (mutate between two Sends)."""
    repo = tmp_path / "repo"
    cfg = repo / "config"
    cfg.mkdir(parents=True)
    (cfg / "c.py").write_text(
        "from messagefoundry import inbound, outbound, router, handler, File, Send\n"
        "inbound('IB_X', File(directory='in'), router='r')\n"
        "outbound('OB_A', File(directory='outa'))\n"
        "outbound('OB_B', File(directory='outb'))\n"
        "@router('r')\n"
        "def r(m): return ['h']\n"
        "@handler('h')\n"
        "def h(m):\n"
        "    m['MSH-5'] = 'SYS_A'\n"
        "    first = Send('OB_A', m)\n"
        "    m['MSH-5'] = 'SYS_B'\n"
        "    return [first, Send('OB_B', m)]\n",
        encoding="utf-8",
    )
    if toml_body is not None:
        (repo / "messagefoundry.toml").write_text(toml_body, encoding="utf-8")
    return cfg


def _probe_repo(tmp_path: Path, toml_body: str | None) -> Path:
    """A repo whose handler Sends ONLY under an active copy-on-Send run context — the probe makes the
    setting's threading observable as a disposition (RECEIVED when ON, FILTERED when off). It pins the
    resolution path, not a supported authoring pattern (a real handler never branches on the flag)."""
    repo = tmp_path / "repo"
    cfg = repo / "config"
    cfg.mkdir(parents=True)
    (cfg / "c.py").write_text(
        "from messagefoundry import inbound, outbound, router, handler, File, Send\n"
        "from messagefoundry.config.send_snapshot import snapshot_on_send_active\n"
        "inbound('IB_X', File(directory='in'), router='r')\n"
        "outbound('OB_A', File(directory='out'))\n"
        "@router('r')\n"
        "def r(m): return ['h']\n"
        "@handler('h')\n"
        "def h(m):\n"
        "    return Send('OB_A', m) if snapshot_on_send_active() else None\n",
        encoding="utf-8",
    )
    if toml_body is not None:
        (repo / "messagefoundry.toml").write_text(toml_body, encoding="utf-8")
    return cfg


_SNAPSHOT_OFF_TOML = "[pipeline]\nsnapshot_on_send = false\n"


def test_check_dryrun_disposition_identical_under_both_snapshot_postures(tmp_path: Path) -> None:
    # A divergent fan-out delivers different BYTES per posture but the same disposition (RECEIVED) —
    # threading the setting must leave the sub-check's expectations and summary line unchanged.
    msgs = _feed_fixture(tmp_path, ADT_A01.encode("utf-8"), "RECEIVED\n")
    details: list[str] = []
    for leg, toml_body in (("on", None), ("off", _SNAPSHOT_OFF_TOML)):
        cfg = _fanout_repo(tmp_path / leg, toml_body)
        dr = _run_dryrun(cfg, msgs)
        assert dr.ok and dr.required and not dr.skipped, dr.detail
        assert "expectation-checked" in dr.detail
        details.append(dr.detail)
    assert details[0] == details[1]


def test_check_dryrun_threads_engine_snapshot_posture_into_the_preview(tmp_path: Path) -> None:
    # The behavioral proof of the threading itself, via the probe handler's flag-keyed disposition.
    # (a) no messagefoundry.toml anywhere in the walk -> the Settings-model default (ON) -> RECEIVED.
    msgs_on = _feed_fixture(tmp_path / "on", ADT_A01.encode("utf-8"), "RECEIVED\n")
    dr = _run_dryrun(_probe_repo(tmp_path / "on", None), msgs_on)
    assert dr.ok and dr.required and not dr.skipped, dr.detail

    # (b) [pipeline].snapshot_on_send = false, discovered by the legacy upward-walk from config/ ->
    # the preview runs with the flag off -> the probe filters -> FILTERED.
    msgs_off = _feed_fixture(tmp_path / "off", ADT_A01.encode("utf-8"), "FILTERED\n")
    dr = _run_dryrun(_probe_repo(tmp_path / "off", _SNAPSHOT_OFF_TOML), msgs_off)
    assert dr.ok and dr.required and not dr.skipped, dr.detail


def test_check_dryrun_honors_explicit_service_config(tmp_path: Path) -> None:
    # AC-6 shape: run_checks(service_config=...) reads THAT file (no upward-walk finds one here — the
    # toml lives outside the config tree under a non-default name), so the off-posture must come from
    # the explicit path alone.
    cfg = _probe_repo(tmp_path, None)
    toml = tmp_path / "elsewhere" / "svc.toml"
    toml.parent.mkdir()
    toml.write_text(_SNAPSHOT_OFF_TOML, encoding="utf-8")
    msgs = _feed_fixture(tmp_path, ADT_A01.encode("utf-8"), "FILTERED\n")
    results = run_checks(cfg, messages_dir=msgs, run_lint=False, service_config=toml).results
    dr = next(r for r in results if r.name == "dryrun")
    assert dr.ok and dr.required and not dr.skipped, dr.detail


def test_check_dryrun_threads_shadow_simulate_all_egress_into_the_preview(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # vault BACKLOG #2824: the preview's frame check reads [shadow].simulate_all_egress as live
    # does, so the gate passes the resolved value into every dry_run; with no settings, the
    # ShadowSettings default (False).
    import messagefoundry.pipeline.dryrun as dryrun_mod

    real = dryrun_mod.dry_run
    seen: list[object] = []

    def _spy(*args: Any, **kwargs: Any) -> Any:
        seen.append(kwargs.get("simulate_all_egress"))
        return real(*args, **kwargs)

    monkeypatch.setattr(dryrun_mod, "dry_run", _spy)
    msgs_on = _feed_fixture(tmp_path / "on", ADT_A01.encode("utf-8"), None)
    _run_dryrun(_fanout_repo(tmp_path / "on", "[shadow]\nsimulate_all_egress = true\n"), msgs_on)
    assert seen and all(flag is True for flag in seen), seen
    seen.clear()
    msgs_off = _feed_fixture(tmp_path / "off", ADT_A01.encode("utf-8"), None)
    _run_dryrun(_fanout_repo(tmp_path / "off", None), msgs_off)
    assert seen and all(flag is False for flag in seen), seen


# --- the empty-config refusal reaches the gate (BACKLOG #1648) ----------------


def _helper_only_config(tmp_path: Path) -> Path:
    """A config dir that loads cleanly and declares no connection — a router and a handler only."""
    (tmp_path / "cfg.py").write_text(
        "from messagefoundry import router, handler, Send\n\n"
        "@router('r')\n"
        "def route(msg):\n"
        "    return ['h']\n\n"
        "@handler('h')\n"
        "def handle(msg):\n"
        "    return Send('nowhere', msg)\n",
        encoding="utf-8",
    )
    return tmp_path


def test_validate_check_fails_on_a_config_that_declares_no_connections(tmp_path: Path) -> None:
    """The required validate leg blocks, naming the problem — it used to pass such a dir silently.

    Falsified by dropping the empty-graph rule from ``Registry.graph_problems``: the leg goes green
    and the gate reports a clean config that would receive and send nothing."""
    report = run_checks(_helper_only_config(tmp_path), run_lint=False)
    validate = next(r for r in report.results if r.name == "validate")
    assert validate.ok is False and validate.required is True
    assert "declares no connections" in validate.detail
    assert report.ok is False


def test_allow_empty_config_lets_the_same_dir_pass(tmp_path: Path) -> None:
    """``--allow-empty-config`` drops that one rule and nothing else.

    Paired with the test above so neither passes alone: a rule that never fires reds that one, an
    opt-out that does not work reds this one."""
    report = run_checks(_helper_only_config(tmp_path), run_lint=False, allow_empty_config=True)
    validate = next(r for r in report.results if r.name == "validate")
    assert validate.ok is True, validate.detail
    assert report.ok is True


def test_allow_empty_config_does_not_blind_the_graph_advisories(tmp_path: Path) -> None:
    """The opt-out must not silently disable the legs that READ the router/handler graph.

    ``send-target`` and ``dead-config`` judge Routers and Handlers, which exist whether or not a
    connection is declared. Their docstrings delegate a load failure to ``validate`` -- and under
    ``--allow-empty-config`` ``validate`` is precisely the leg that no longer reports it, so a leg
    that skipped here would be covered by nothing. The fixture's ``Send('nowhere')`` is a real
    dangling literal target and ``send-target`` is the one leg that catches it.

    Falsified by dropping ``allow_empty=True`` from either leg's ``load_config``: both come back
    ``skipped=True, detail='config did not load'`` -- about a config that loaded."""
    report = run_checks(_helper_only_config(tmp_path), run_lint=False, allow_empty_config=True)
    by_name = {r.name: r for r in report.results}

    send_target = by_name["send-target"]
    assert send_target.detail != "config did not load"
    assert send_target.ok is False and "nowhere" in send_target.detail
    assert by_name["dead-config"].detail != "config did not load"
    # Both are advisory, so the gate still passes -- the point is that they RAN.
    assert send_target.required is False and report.ok is True


# The settings here name no environment, and the required retention leg judges them anyway
# (vault BACKLOG #2280). This test asserts a green gate, so it takes windows on the two
# warn-only tiers that ship with none.
@pytest.mark.usefixtures("bounded_warn_only_retention")
def test_allow_empty_config_does_not_silently_skip_a_required_leg(tmp_path: Path) -> None:
    """``--allow-empty-config`` must not turn a REQUIRED check into a skip.

    ``build-check`` and ``reference-backend`` are required, and their skip arms delegate the
    reporting to ``validate`` -- the one leg this flag silences. A skipped required leg does not
    block, so without the opt-out at their own ``load_config`` the flag would disable two required
    checks while the gate still exits 0, and print "config did not load" about a config that loaded.
    ``reference-backend``'s subject is ``registry.references``, which a connection-less config can
    still declare, so this is not merely a wording defect.

    Falsified by dropping ``allow_empty=True`` from either leg: both come back ``skipped=True``."""
    cfg = _helper_only_config(tmp_path)
    # The required legs need settings present, or they skip earlier for an unrelated (legitimate)
    # reason and this test would pass without exercising anything.
    (cfg / "messagefoundry.toml").write_text("[store]\nbackend = 'sqlite'\n", encoding="utf-8")

    report = run_checks(cfg, run_lint=False, allow_empty_config=True)
    by_name = {r.name: r for r in report.results}

    for name in ("build-check", "reference-backend"):
        leg = by_name[name]
        assert leg.required is True
        assert leg.skipped is False, f"{name} skipped: {leg.detail}"
        assert leg.ok is True, leg.detail
    assert report.ok is True


def test_allow_empty_config_does_not_mask_a_real_problem(tmp_path: Path) -> None:
    """The opt-out is scoped to emptiness: an unresolved router still fails the leg under it.

    Falsified by implementing ``--allow-empty-config`` as "skip the validate leg": this goes green."""
    (tmp_path / "cfg.py").write_text(
        "from messagefoundry import inbound, MLLP\n"
        "inbound('IB_X', MLLP(port=2599), router='missing')\n",
        encoding="utf-8",
    )
    report = run_checks(tmp_path, run_lint=False, allow_empty_config=True)
    validate = next(r for r in report.results if r.name == "validate")
    assert validate.ok is False and "unknown router" in validate.detail


def test_cli_check_allow_empty_config_flag(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The flag is reachable from ``messagefoundry check`` and changes the exit code."""
    cfg = _helper_only_config(tmp_path)
    refused = main(["check", "--config", str(cfg), "--no-lint", "--json"])
    capsys.readouterr()
    allowed = main(["check", "--config", str(cfg), "--no-lint", "--allow-empty-config", "--json"])
    capsys.readouterr()
    assert refused == 1
    assert allowed == 0


def test_tool_probe_finds_an_installed_module() -> None:
    """Positive control for the probe: a module installed for this interpreter is found."""
    assert checks._tool_installed("pytest") is True


def test_lint_tool_the_child_cannot_import_is_skipped(monkeypatch: pytest.MonkeyPatch) -> None:
    """The probe reads the parent's import path; when the ``-P`` child cannot run the module the
    advisory reads as not installed, not as a lint failure."""

    def fake_run(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(cmd, 1, "", "/usr/bin/python3: No module named mypy\n")

    monkeypatch.setattr(checks, "_tool_installed", lambda _module: True)
    monkeypatch.setattr(subprocess, "run", fake_run)
    result = checks._run_tool("mypy", "mypy", ["cfg"])
    assert result.skipped is True and result.ok is True and result.detail == "not installed"


def test_lint_tool_fault_is_still_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            cmd, 1, "cfg/x.py:1: error: No module named mypy\nFound 1", ""
        )

    monkeypatch.setattr(checks, "_tool_installed", lambda _module: True)
    monkeypatch.setattr(subprocess, "run", fake_run)
    result = checks._run_tool("mypy", "mypy", ["cfg"])
    assert result.skipped is False and result.ok is False


def test_gate_runs_mypy_with_no_configuration_file(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, str, list[str]]] = []

    def capture(name: str, module: str, args: list[str]) -> checks.CheckResult:
        calls.append((name, module, args))
        return checks.CheckResult(name, ok=True, required=False, skipped=True, detail="x")

    monkeypatch.setattr(checks, "_run_tool", capture)
    run_checks(SAMPLES_CONFIG, messages_dir=None, run_lint=True)
    mypy_args = [args for name, _module, args in calls if name == "mypy"]
    assert mypy_args and mypy_args[0][0] == "--config-file="


@pytest.mark.skipif(not checks._tool_installed("mypy"), reason="needs mypy for this interpreter")
@pytest.mark.timeout(300)
def test_mypy_config_in_the_working_directory_cannot_run_a_plugin(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """BACKLOG #5375: a mypy.ini in the caller's working directory named a plugin that mypy
    imported and ran. The positive control runs without the flag and sees the plugin run."""
    work = tmp_path / "work"
    work.mkdir()
    marker = tmp_path / "plugin-ran.txt"
    (work / "planted_plugin.py").write_text(
        "from pathlib import Path\n"
        f"Path({str(marker)!r}).write_text('ran', encoding='utf-8')\n"
        "from mypy.plugin import Plugin\n\n"
        "def plugin(version):\n"
        "    return Plugin\n",
        encoding="utf-8",
    )
    (work / "mypy.ini").write_text("[mypy]\nplugins = planted_plugin.py\n", encoding="utf-8")
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    (cfg / "feed.py").write_text("x: int = 1\n", encoding="utf-8")
    monkeypatch.chdir(work)

    checks._run_tool("mypy", "mypy", [str(cfg)])
    assert marker.exists(), "positive control: the planted plugin did not run without the flag"
    marker.unlink()

    checks._run_tool("mypy", "mypy", ["--config-file=", str(cfg)])
    assert not marker.exists()
