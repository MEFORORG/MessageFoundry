# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""CLI introspection subcommands (validate/graph/dryrun) emit JSON for the IDE.

The process-wide properties of the engine's command (the last-resort hooks, the dispatch floor, the
stderr log sink) are probed through ``ai-policy``: a production command that runs offline, takes no
argument, has a ``--json`` mode and writes nothing. Before ADR 0201 slice 4 the probe was
``hl7schema``, which is a toolkit command now; a property of the engine's command needs an engine
command to measure it on."""

from __future__ import annotations

import argparse
import ast
import contextlib
import inspect
import json
import logging
import os
import sqlite3
import textwrap
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

import messagefoundry.__main__ as cli_module
from messagefoundry.__main__ import main
from messagefoundry.auth.service import _opened_totp_state
from messagefoundry.config.settings import AuthSettings, _env_overrides, load_settings
from messagefoundry.pipeline.secret_rotation import dek_fingerprint
from tests._phi_gate_provisions import (
    PHI_GATE_PROVISIONS_TOML,
    RETENTION_WINDOWS_ENV,
    setenv_at_rest_opt_out,
)
from tests.test_settings import _OIDC_AD, _OIDC_BLOCK, _OIDC_ENV

SAMPLES_CONFIG = Path(__file__).resolve().parents[1] / "samples" / "config"
ADT_A01 = (
    "MSH|^~\\&|A|B|C|D|20260101||ADT^A01|MSG1|P|2.5.1\r"
    "EVN|A01|20260101\r"
    "PID|1||100^^^H^MR||DOE^JANE\r"
)


def _out_json(capsys: pytest.CaptureFixture[str]) -> object:
    return json.loads(capsys.readouterr().out)


def _out_dict(capsys: pytest.CaptureFixture[str]) -> dict[str, Any]:
    out = _out_json(capsys)
    assert isinstance(out, dict), out
    return out


def test_gen_key_prints_a_valid_store_key(capsys: pytest.CaptureFixture[str]) -> None:
    import base64

    assert main(["gen-key"]) == 0
    key = capsys.readouterr().out.strip()
    assert len(base64.b64decode(key, validate=True)) == 32  # a usable 32-byte key
    # round-trips through the cipher factory (i.e. it's accepted as MEFOR_STORE_ENCRYPTION_KEY)
    from messagefoundry.store.crypto import make_cipher

    assert make_cipher(key).encrypt("x") != "x"


def test_validate_clean_sample(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["validate", "--config", str(SAMPLES_CONFIG), "--json"]) == 0
    assert _out_json(capsys) == []


def test_top_level_help_encodes_on_legacy_windows_codepage(
    capsys: pytest.CaptureFixture[str],
) -> None:
    # Regression: `messagefoundry --help` crashed with UnicodeEncodeError on a cp1252/charmap
    # console because of a U+2192 arrow in the adr-analyze subparser help. Render the help string
    # in-process and assert it survives a cp1252 encode -- reproduces the Windows-only crash on any
    # runner without touching the real terminal (argparse --help raises SystemExit after printing).
    # adr-analyze has since moved to the toolkit command (ADR 0201 slice 2), whose own help has the
    # twin of this test in tests/test_toolkit_cli.py; the engine's epilog still names it.
    with pytest.raises(SystemExit):
        main(["--help"])
    help_text = capsys.readouterr().out
    assert "supervise" in help_text, "top-level help did not render the subcommand list"
    assert "messagefoundry-toolkit" in help_text, "top-level help lost the toolkit epilog"
    try:
        help_text.encode("cp1252")
    except UnicodeEncodeError as exc:
        bad = help_text[exc.start]
        pytest.fail(f"top-level --help is not cp1252-encodable: U+{ord(bad):04X} {bad!r}")


def test_validate_reports_problems(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "bad.py").write_text("raise ValueError('boom')\n", encoding="utf-8")
    assert main(["validate", "--config", str(tmp_path), "--json"]) == 1
    diags = _out_json(capsys)
    assert isinstance(diags, list) and len(diags) == 1
    assert diags[0]["file"].endswith("bad.py")


def test_graph_of_sample(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["graph", "--config", str(SAMPLES_CONFIG), "--json"]) == 0
    g = _out_dict(capsys)
    inbound = {c["name"]: c for c in g["inbound"]}
    # samples/config ships: the ADT file-archive route, the env()-driven ACME route, the X12 EDI route
    # (IB_PARTNER_X12, ADR 0012), the WS-* SOAP submit (ADR 0015), and the X12 RTE route (ADR 0016).
    assert {"IB_Test_ADT", "IB_ACME_ADT", "IB_PARTNER_X12"} <= set(inbound)
    adt_in = inbound["IB_Test_ADT"]
    assert adt_in["router"] == "adt_router" and adt_in["type"] == "mllp"
    assert inbound["IB_PARTNER_X12"]["type"] == "x12"
    assert {c["name"] for c in g["outbound"]} >= {
        "FILE-OUT_Test_ADT",
        "OB_ACME_ADT",
        "OB_PAYER_X12",
    }
    assert {r["name"] for r in g["routers"]} == {
        "adt_router",
        "acme_adt_router",
        "partner_x12_router",
        "immunization_router",
        "bodycred_router",  # #236 SOAP body-secret submit (IB_IMMUNIZATION_BODYCRED_VXU.py)
        "rte_request_router",
        "rte_response_router",
        "fhir_router",
        "sr_router",
        "demo_oru_router",  # per-feed "Hybrid" layout demo (IB_DEMO_ORU_router.py)
        "steps_oru_router",  # typed-Steps example (IB_STEPS_ORU_router.py)
        "stream_mdm_router",  # #149 streaming: MDM-with-embedded-PDF pass-through (IB_STREAM_MDM.py)
        "pdf_mdm_router",  # #149 streaming: PDF-file → base64 → MDM build (IB_PDF_TO_MDM.py)
    }
    assert {h["name"] for h in g["handlers"]} == {
        "archive",
        "acme_adt_handler",
        "partner_x12_handler",
        "immunization_submit_handler",
        "bodycred_submit_handler",  # #236 SOAP body-secret submit (IB_IMMUNIZATION_BODYCRED_VXU.py)
        "rte_query_handler",
        "rte_result_handler",
        "fhir_handler",
        "sr_to_oru",
        "demo_oru_relay",  # per-feed "Hybrid" layout demo (IB_DEMO_ORU_handler.py)
        "steps_oru_handler",  # typed-Steps example (IB_STEPS_ORU_handler.py)
        "stream_mdm_handler",  # #149 streaming (IB_STREAM_MDM.py)
        "pdf_mdm_handler",  # #149 streaming (IB_PDF_TO_MDM.py)
    }
    # env()-driven settings serialize JSON-safely as {"env": key}, never a raw EnvRef object
    acme_out = next(c for c in g["outbound"] if c["name"] == "OB_ACME_ADT")
    assert acme_out["settings"]["host"] == {"env": "acme_adt_host"}
    # source locations power the clickable graph tree (go-to-definition)
    assert adt_in["file"].endswith("adt.py") and adt_in["line"] > 0
    adt_router = next(r for r in g["routers"] if r["name"] == "adt_router")
    assert adt_router["file"].endswith("adt.py") and adt_router["line"] > 0
    # best-effort wiring edges (router→handler, handler→outbound) power the flow tree
    assert adt_router["handlers"] == ["archive"]
    archive = next(h for h in g["handlers"] if h["name"] == "archive")
    assert archive["sends"] == ["FILE-OUT_Test_ADT"]


def test_dryrun_of_sample(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    msg = tmp_path / "a.hl7"
    msg.write_bytes(ADT_A01.encode("utf-8"))
    # --show-phi: include full bodies (the IDE Test Bench renders these from the developer's own files)
    # --inbound: samples/config has multiple inbounds now, so simulate the ADT one explicitly.
    rc = main(
        [
            "dryrun",
            "--config",
            str(SAMPLES_CONFIG),
            "--inbound",
            "IB_Test_ADT",
            "--messages",
            str(msg),
            "--json",
            "--show-phi",
        ]
    )
    assert rc == 0
    results = _out_json(capsys)
    assert isinstance(results, list) and len(results) == 1
    r = results[0]
    assert r["source"] == "a.hl7"
    assert r["disposition"] == "received"
    assert r["message_type"] == "ADT^A01"
    assert [d["to"] for d in r["deliveries"]] == ["FILE-OUT_Test_ADT"]
    assert "MSH" in r["raw"]  # before/after diff source
    assert "MSH" in r["deliveries"][0]["payload"]  # would-send body
    assert r["summary"] is not None  # --show-phi includes the PHI summary (MRN/name)


def test_dryrun_redacts_bodies_by_default(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    msg = tmp_path / "a.hl7"
    msg.write_bytes(ADT_A01.encode("utf-8"))
    rc = main(
        [
            "dryrun",
            "--config",
            str(SAMPLES_CONFIG),
            "--inbound",
            "IB_Test_ADT",
            "--messages",
            str(msg),
            "--json",
        ]
    )
    assert rc == 0
    results = _out_json(capsys)
    assert isinstance(results, list) and len(results) == 1
    r = results[0]
    # full bodies (raw + would-send payloads) are withheld without --show-phi — no PHI to stdout
    assert "MSH" not in r["raw"] and "DOE" not in r["raw"]
    assert "redacted" in r["raw"]
    assert all("redacted" in d["payload"] for d in r["deliveries"])
    # the PHI summary (MRN + patient name) is gated too (H-12) — no PID-derived value reaches stdout
    assert r["summary"] is None
    assert "DOE" not in json.dumps(r)
    # routing metadata stays — that's what dryrun is for
    assert r["message_type"] == "ADT^A01" and r["control_id"] == "MSG1"


# --- BACKLOG #1668: a raised exception's text is PHI on the dryrun and check surfaces -------------
#
# `test_dryrun_redacts_bodies_by_default` above is blind to this: it runs samples/config, whose handler
# never raises, so `error` is null there and the assertion over it asserts nothing. These fixtures ship
# their own handler that DOES raise, quoting PID-5 and PID-3 the way an author debugging a feed does.
#
# PHI: every value here is synthetic (CLAUDE.md §9). The raise is built by concatenation, which the
# advisory `raise-fstring` check now DOES flag (it reads the `+` spelling as well as the f-string).
# That costs these fixtures nothing: the check only ever prints, and its detail carries a filename
# and line number, never the message text. The assertions below are about `redact` on the dryrun and
# check surfaces, which is a separate path from the lint.
PHI_RAISER_CONFIG = """\
# SPDX-License-Identifier: AGPL-3.0-or-later
from messagefoundry import File, handler, inbound, router

inbound("IB_TEST", File(directory="in"), router="r")


@router("r")
def route(msg):
    return ["h"]


@handler("h")
def h(msg):
    raise ValueError("unmapped patient " + str(msg["PID-5"]) + " mrn " + str(msg["PID-3"]))
"""

# Whole fields, not components: PID-3 and PID-5 each carry >=2 HL7 delimiters, which is what `redact`
# keys on. A bare component (`PID-3.1` -> "900123456") is the module's own documented residual, so a
# fixture built from one would assert a guarantee redaction.py does not make. That is also why this is
# spelled out rather than derived from ADT_A01 above: ADT_A01's `DOE^JANE` carries ONE delimiter, and a
# `.replace()` off it would silently stop testing redaction the day somebody edits that constant.
PHI_RAISER_MESSAGE = (
    "MSH|^~\\&|A|B|C|D|20260101||ADT^A01|MSG1|P|2.5.1\r"
    "EVN|A01|20260101\r"
    "PID|1||900123456^^^H^MR||DOE^JANE^Q||19800505|F\r"
)
#: Tokens that must not reach stdout on any default path. The prose the author wrote must survive.
PHI_TOKENS = ("DOE", "JANE", "900123456", "19800505")


def _phi_raiser(tmp_path: Path) -> tuple[str, str, str]:
    """A config dir whose handler raises quoting PHI, plus the two paths the two CLIs want.

    ``check`` takes the fixtures ROOT and walks it; ``dryrun``'s ``read_messages`` does not recurse, so
    it takes the message FILE. The fixture sits under ``<messages>/IB_TEST/`` so ``check`` runs it
    against that feed by name rather than by cross-product, which does not depend on the feed's
    deployed state."""
    cfg = tmp_path / "config"
    cfg.mkdir()
    (cfg / "IB_TEST.py").write_text(PHI_RAISER_CONFIG, encoding="utf-8")
    fixtures = tmp_path / "messages" / "IB_TEST"
    fixtures.mkdir(parents=True)
    message = fixtures / "a.hl7"
    message.write_bytes(PHI_RAISER_MESSAGE.encode("utf-8"))
    return str(cfg), str(tmp_path / "messages"), str(message)


@pytest.mark.parametrize("trace", [[], ["--trace"]])
def test_dryrun_redacts_a_raised_exception_by_default(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], trace: list[str]
) -> None:
    """Plain and traced ``dryrun`` both withhold the PID values a handler's ``raise`` quoted."""
    cfg, _messages, message = _phi_raiser(tmp_path)
    rc = main(["dryrun", "--config", cfg, "--messages", message, "--json", *trace])
    assert rc == 0
    out = capsys.readouterr().out
    results = json.loads(out)
    assert isinstance(results, list) and len(results) == 1
    error = results[0]["error"]
    # The instrument has to have observed a raise at all, or every absence below is vacuous -- which
    # is exactly how the pre-existing default-redaction test passed while this leak was open.
    assert error, "the fixture handler did not raise; the assertions below would prove nothing"
    for token in PHI_TOKENS:
        assert token not in out, f"{token!r} reached dryrun stdout"
    assert "[redacted]" in error
    # `safe_text`, not a whole-string drop: the stage prefix and the author's own prose survive, which
    # is the detail an author reaches for dryrun to read.
    assert "router/handler error:" in error and "unmapped patient" in error


@pytest.mark.parametrize("trace", [[], ["--trace"]])
def test_dryrun_show_phi_still_yields_the_raised_text(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], trace: list[str]
) -> None:
    """``--show-phi`` still returns the raw text -- the affordance redacting at the SOURCE would destroy.

    Synthetic data only (CLAUDE.md §9); this is the opt-in arm of the gate, not a licence for real PHI.
    """
    cfg, _messages, message = _phi_raiser(tmp_path)
    rc = main(["dryrun", "--config", cfg, "--messages", message, "--json", "--show-phi", *trace])
    assert rc == 0
    error = json.loads(capsys.readouterr().out)[0]["error"]
    assert "DOE^JANE^Q" in error and "900123456^^^H^MR" in error


PRINTER_CONFIG = PHI_RAISER_CONFIG.replace(
    '    raise ValueError("unmapped patient " + str(msg["PID-5"]) + " mrn " + str(msg["PID-3"]))',
    '    print(msg["PID-5"])\n    return []',
)


@pytest.mark.parametrize("trace", [[], ["--trace", "json"]])
def test_dryrun_sends_a_handlers_print_to_stderr(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], trace: list[str]
) -> None:
    """A print() in a Handler goes to stderr, so ``dryrun --json`` stdout stays one JSON document.

    Before vault BACKLOG #1187 the dry-run ran the Handler with stdout untouched, so the print came
    first on stdout and the IDE's JSON.parse quoted it in an error message. The IDE no longer quotes
    CLI output either way; this keeps the result parseable. Synthetic data only (CLAUDE.md §9)."""
    assert PRINTER_CONFIG != PHI_RAISER_CONFIG, "the fixture swap did not apply"
    cfg, _messages, message = _phi_raiser(tmp_path)
    Path(cfg, "IB_TEST.py").write_text(PRINTER_CONFIG, encoding="utf-8")
    rc = main(["dryrun", "--config", cfg, "--messages", message, "--json", *trace])
    assert rc == 0
    captured = capsys.readouterr()
    # Control: the print ran, and its text is on stderr, so the absence on stdout is not vacuous.
    assert "DOE^JANE^Q" in captured.err
    assert "DOE" not in captured.out
    results = json.loads(captured.out)
    assert isinstance(results, list) and len(results) == 1


@pytest.mark.parametrize(
    ("trace", "target"),
    [
        ([], "messagefoundry.pipeline.dryrun.dry_run"),
        (["--trace", "json"], "messagefoundry.pipeline.dryrun_trace.trace_dry_run"),
    ],
)
def test_dryrun_loop_error_withholds_text_except_inbound_selection(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    trace: list[str],
    target: str,
) -> None:
    """vault BACKLOG #1187: the IDE shows a ``{"error": ...}`` body as written, so an error that stops
    the per-message loop is reported by class only. The inbound-selection refusal is the control: it
    is composed from connection names and keeps its text."""
    from messagefoundry.pipeline.dryrun import UnknownInboundError

    cfg, _messages, message = _phi_raiser(tmp_path)

    def raises(exc: Exception) -> Callable[..., object]:
        def _run(*_a: object, **_k: object) -> object:
            raise exc

        return _run

    monkeypatch.setattr(target, raises(KeyError("DOE^JANE^Q")))
    assert main(["dryrun", "--config", cfg, "--messages", message, "--json", *trace]) != 0
    body = json.loads(capsys.readouterr().out)
    assert "DOE" not in body["error"] and "KeyError" in body["error"], body

    monkeypatch.setattr(target, raises(UnknownInboundError("no such inbound connection: 'IB_X'")))
    assert main(["dryrun", "--config", cfg, "--messages", message, "--json", *trace]) != 0
    assert json.loads(capsys.readouterr().out) == {"error": "no such inbound connection: 'IB_X'"}


# --- BACKLOG #1692: dryrun prints a Handler's declared metadata writes ----------------------------
#
# A SetMeta key and value are both message-derived in the general case, so this fixture builds each
# from a PID field the way an author tagging a message does. Synthetic data only (CLAUDE.md §9).
META_WRITER_CONFIG = """\
# SPDX-License-Identifier: AGPL-3.0-or-later
from messagefoundry import File, SetMeta, handler, inbound, router

inbound("IB_TEST", File(directory="in"), router="r")


@router("r")
def route(msg):
    return ["h"]


@handler("h")
def h(msg):
    return [SetMeta("patient " + str(msg["PID-5"]), "mrn " + str(msg["PID-3"]))]
"""


def _meta_writer(tmp_path: Path) -> tuple[str, str]:
    """A config dir whose handler declares one ``SetMeta``, plus the message file ``dryrun`` wants."""
    cfg = tmp_path / "config"
    cfg.mkdir()
    (cfg / "IB_TEST.py").write_text(META_WRITER_CONFIG, encoding="utf-8")
    fixtures = tmp_path / "messages" / "IB_TEST"
    fixtures.mkdir(parents=True)
    message = fixtures / "a.hl7"
    message.write_bytes(PHI_RAISER_MESSAGE.encode("utf-8"))
    return str(cfg), str(message)


def test_dryrun_prints_meta_ops_redacted_by_default(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The CLI emits a ``meta_ops`` key, and redacts both members without ``--show-phi``.

    Before BACKLOG #1692 the output dict had no ``meta_ops`` key at all, and the field behind it was
    never populated, so a Handler's ``SetMeta`` was invisible on this surface.
    """
    cfg, message = _meta_writer(tmp_path)
    assert main(["dryrun", "--config", cfg, "--messages", message, "--json"]) == 0
    out = capsys.readouterr().out
    ops = json.loads(out)[0]["meta_ops"]
    # The instrument has to have observed a SetMeta at all, or the absences below prove nothing.
    assert len(ops) == 1, f"the fixture handler declared no SetMeta: {ops!r}"
    assert "redacted" in ops[0]["key"] and "redacted" in ops[0]["value"]
    for token in PHI_TOKENS:
        assert token not in out, f"{token!r} reached dryrun stdout"


def test_dryrun_show_phi_yields_the_declared_meta_op(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The opt-in arm: ``--show-phi`` returns the key and value the Handler actually declared."""
    cfg, message = _meta_writer(tmp_path)
    assert main(["dryrun", "--config", cfg, "--messages", message, "--json", "--show-phi"]) == 0
    ops = json.loads(capsys.readouterr().out)[0]["meta_ops"]
    assert ops == [{"key": "patient DOE^JANE^Q", "value": "mrn 900123456^^^H^MR"}]


def test_check_redacts_a_raised_exception_and_offers_no_opt_in(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """``check`` redacts unconditionally, and must never grow a ``--show-phi``.

    It is the commit/CI gate: its stdout is written to a CI log by design, so an opt-in here would put
    PHI in that log on request. The second half pins that -- an escape hatch added later fails here."""
    cfg, messages, _message = _phi_raiser(tmp_path)
    rc = main(["check", "--config", cfg, "--messages", messages, "--no-lint"])
    assert rc == 1  # the raising fixture fails the required dryrun check
    out = capsys.readouterr().out
    dryrun_line = next(ln for ln in out.splitlines() if " dryrun" in ln)
    assert dryrun_line.startswith("FAIL"), f"dryrun check did not run: {dryrun_line!r}"
    for token in PHI_TOKENS:
        assert token not in out, f"{token!r} reached check stdout"
    assert "[redacted]" in dryrun_line and "unmapped patient" in dryrun_line

    with pytest.raises(SystemExit):  # argparse: check has no --show-phi, and must not acquire one
        main(["check", "--config", cfg, "--messages", messages, "--show-phi"])


def test_dryrun_splits_batched_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    batch = tmp_path / "batch.hl7"
    batch.write_bytes((ADT_A01 + ADT_A01.replace("MSG1", "MSG2")).encode("utf-8"))
    rc = main(
        [
            "dryrun",
            "--config",
            str(SAMPLES_CONFIG),
            "--inbound",
            "IB_Test_ADT",
            "--messages",
            str(batch),
            "--json",
        ]
    )
    assert rc == 0
    results = _out_json(capsys)
    assert isinstance(results, list) and len(results) == 2  # both messages, not just the first
    assert results[0]["control_id"] == "MSG1" and results[1]["control_id"] == "MSG2"
    assert all(r["path"].endswith("batch.hl7") for r in results)  # source path for the debugger


def test_dryrun_missing_messages_path(capsys: pytest.CaptureFixture[str]) -> None:
    rc = main(["dryrun", "--config", str(SAMPLES_CONFIG), "--messages", "nope-xyz", "--json"])
    assert rc == 1
    assert "error" in _out_json(capsys)  # type: ignore[operator]


def test_hl7schema_emits_segments(capsys: pytest.CaptureFixture[str]) -> None:
    # A toolkit command since ADR 0201 slice 4, so it runs on the toolkit's command.
    from messagefoundry_toolkit.__main__ import main as toolkit_main

    assert toolkit_main(["hl7schema", "--json"]) == 0
    schema = _out_dict(capsys)
    assert schema["version"] == "2.5.1"
    assert "PID" in schema["segments"]


# --- WP-5: rotate-key + serve at-rest gate -----------------------------------


def test_rotate_key_reencrypts_under_active_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import asyncio

    from messagefoundry.store.crypto import generate_key, make_cipher
    from messagefoundry.store.store import MessageStore

    monkeypatch.chdir(tmp_path)  # isolate: no stray messagefoundry.toml in CWD
    db = tmp_path / "rot.db"
    key_a, key_b = generate_key(), generate_key()

    async def seed() -> None:
        s = await MessageStore.open(db, cipher=make_cipher(key_a))
        try:
            await s.enqueue_message(channel_id="ch", raw=ADT_A01, deliveries=[("d", ADT_A01)])
        finally:
            await s.close()

    asyncio.run(seed())

    # Rotate to B with A supplied as the retired bridge key, via the CLI (env-configured keys).
    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", key_b)
    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEYS_RETIRED", key_a)
    assert main(["rotate-key", "--db", str(db)]) == 0
    assert "re-encrypted" in capsys.readouterr().out

    async def read_with_b_only() -> int:
        s = await MessageStore.open(db, cipher=make_cipher(key_b))  # retired key no longer needed
        try:
            return len(await s.list_messages(allowed_channels=None))
        finally:
            await s.close()

    assert asyncio.run(read_with_b_only()) == 1  # readable under the new key alone


def _seed_store_and_upload(db: Path, uploads: Path, key: str) -> str:
    """Write one queued message and one uploaded file under ``key``; return the upload's file id.

    The upload store is built on the STORE's own cipher instance, which is what `api/app.py` does
    and what the ASVS 11.3.4 invocation bound requires — a second cipher over the same DEK charges
    nothing to the key's persisted count.
    """
    import asyncio

    from messagefoundry.store.crypto import make_cipher
    from messagefoundry.store.store import MessageStore
    from messagefoundry.uploads import UploadStore

    async def run() -> str:
        store = await MessageStore.open(db, cipher=make_cipher(key))
        try:
            await store.enqueue_message(channel_id="ch", raw=ADT_A01, deliveries=[("d", ADT_A01)])
            meta = await UploadStore(uploads, store.cipher(), max_bytes=1 << 20).save(
                data=ADT_A01.encode(), filename="partner.hl7", uploader="op", uploader_id="u-op"
            )
            return meta.file_id
        finally:
            await store.close()

    return asyncio.run(run())


def _rotate_env(
    monkeypatch: pytest.MonkeyPatch, *, active: str, retired: str, uploads: Path
) -> None:
    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", active)
    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEYS_RETIRED", retired)
    monkeypatch.setenv("MEFOR_STORE_UPLOADS_DIR", str(uploads))


def test_rotate_key_also_reseals_the_uploaded_file_store(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """BACKLOG #1169: uploaded files ride the SAME cipher, and rotation used to skip them entirely.

    The store's columns were re-encrypted and every uploaded file was left under the retired key —
    so the operator's documented next step, dropping that key, silently destroyed them. Rotate, then
    read back with the new key ALONE, which is the assertion the store's own rotation test makes.
    """
    import asyncio

    from messagefoundry.store.crypto import generate_key, make_cipher
    from messagefoundry.store.store import MessageStore
    from messagefoundry.uploads import UploadStore

    monkeypatch.chdir(tmp_path)
    db, uploads = tmp_path / "rot-uploads.db", tmp_path / "uploads"
    key_a, key_b = generate_key(), generate_key()
    file_id = _seed_store_and_upload(db, uploads, key_a)

    _rotate_env(monkeypatch, active=key_b, retired=key_a, uploads=uploads)
    assert main(["rotate-key", "--db", str(db)]) == 0
    captured = capsys.readouterr()
    assert "uploaded-file value(s) re-sealed" in captured.out
    assert captured.err == ""  # nothing was skipped, so no retire-the-key warning

    async def read_with_b_only() -> bytes:
        store = await MessageStore.open(db, cipher=make_cipher(key_b))  # key A is gone
        try:
            return await UploadStore(uploads, store.cipher(), max_bytes=1 << 20).read_bytes(file_id)
        finally:
            await store.close()

    assert asyncio.run(read_with_b_only()).decode() == ADT_A01


def _key_id_and_stamp(db: Path, key: str) -> tuple[str, str | None]:
    """The store's active key id, and the fingerprint the ASVS 13.3.4 rotation stamp names (``None``
    when there is no stamp)."""
    import asyncio

    from messagefoundry.store.crypto import make_cipher
    from messagefoundry.store.store import MessageStore

    async def run() -> tuple[str, str | None]:
        store = await MessageStore.open(db, cipher=make_cipher(key))
        try:
            key_id = store.cipher_info().active_key_id
            assert key_id
            row = (await store.get_secret_rotation_meta()).get("MEFOR_STORE_ENCRYPTION_KEY")
            return key_id, None if row is None else row.fingerprint
        finally:
            await store.close()

    return asyncio.run(run())


def test_rotate_key_fails_and_writes_no_stamp_when_an_uploaded_file_is_skipped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """BACKLOG #3181: a skipped file may STILL be under the prior key. The command used to print OK,
    exit 0 and stamp the rotation for ASVS 13.3.4, so a wrapper or an operator would drop a key that
    is still load-bearing. It now fails, prints no OK line, and writes no stamp. Once the cause is
    fixed, a re-run completes and stamps. A body sealed under a key nobody supplied stands in for a
    cause an operator can fix, by putting the real one back. The store starts with a stamp naming
    the OLD key, as it would after any start, so the re-run's changed-fingerprint test is the one
    exercised."""
    import asyncio

    from messagefoundry.store.crypto import generate_key, make_cipher
    from messagefoundry.store.store import MessageStore

    monkeypatch.chdir(tmp_path)
    db, uploads = tmp_path / "rot-skip.db", tmp_path / "uploads"
    key_a, key_b = generate_key(), generate_key()
    file_id = _seed_store_and_upload(db, uploads, key_a)
    old_key_id = _key_id_and_stamp(db, key_a)[0]

    async def stamp_the_old_key() -> None:
        store = await MessageStore.open(db, cipher=make_cipher(key_a))
        try:
            await store.upsert_secret_rotation_meta(
                "MEFOR_STORE_ENCRYPTION_KEY",
                fingerprint=old_key_id,
                tracked_since="2025-01-01",
                last_rotated="2025-01-01",
            )
        finally:
            await store.close()

    asyncio.run(stamp_the_old_key())
    blob = uploads / f"{file_id}.blob"
    body = blob.read_bytes()
    blob.write_text(make_cipher(generate_key()).encrypt("gone"), encoding="utf-8")

    _rotate_env(monkeypatch, active=key_b, retired=key_a, uploads=uploads)
    assert main(["rotate-key", "--db", str(db)]) == 1
    captured = capsys.readouterr()
    assert "OK:" not in captured.out
    assert "PARTIAL:" in captured.out
    assert "were NOT fully re-sealed" in captured.err
    assert "MEFOR_STORE_ENCRYPTION_KEYS_RETIRED" in captured.err
    new_key_id, stamped = _key_id_and_stamp(db, key_b)
    assert stamped == old_key_id  # this run left the old key's stamp as it was

    # Fixed and re-run: the rotation completes, and only now is it stamped.
    blob.write_bytes(body)
    assert main(["rotate-key", "--db", str(db)]) == 0
    assert "OK:" in capsys.readouterr().out
    assert _key_id_and_stamp(db, key_b) == (new_key_id, dek_fingerprint(new_key_id))


def test_rotate_key_fails_when_no_key_opens_an_uploaded_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """BACKLOG #3181: an upload no configured key opens used to abort the whole pass with the store
    pass's "rotation aborted" message. It is now one skip, so the command fails the same way, names
    both causes, and still runs the audit step. Here the upload was sealed under a key that is not
    supplied at all."""
    import asyncio

    from messagefoundry.store.crypto import generate_key, make_cipher
    from messagefoundry.uploads import UploadStore

    monkeypatch.chdir(tmp_path)
    db, uploads = tmp_path / "rot-foreign.db", tmp_path / "uploads"
    key_a, key_b = generate_key(), generate_key()
    _seed_store_and_upload(db, uploads, key_a)
    stranger = make_cipher(generate_key(), write_v2=True)
    asyncio.run(
        UploadStore(uploads, stranger, max_bytes=1 << 20).save(
            data=ADT_A01.encode(), filename="other.hl7", uploader="op", uploader_id="u-op"
        )
    )

    _rotate_env(monkeypatch, active=key_b, retired=key_a, uploads=uploads)
    assert main(["rotate-key", "--db", str(db)]) == 1
    captured = capsys.readouterr()
    assert "rotation aborted" not in captured.err
    assert "1 uploaded file(s) were NOT fully re-sealed" in captured.err
    assert "could not be read, written or decrypted" in captured.err
    assert "OK:" not in captured.out
    assert "note: audit chain" in captured.out  # the audit step still ran, and is not an OK line
    assert _key_id_and_stamp(db, key_b)[1] is None


def test_rotate_key_completes_over_an_upload_whose_body_is_gone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """BACKLOG #3181: a missing body under a sealed sidecar is under no key, and no re-run brings it
    back. Counted as a skip, it would fail every rotation from then on. It is a note, the sidecar is
    re-sealed, and the rotation completes and is stamped."""
    from messagefoundry.store.crypto import generate_key

    monkeypatch.chdir(tmp_path)
    db, uploads = tmp_path / "rot-lost.db", tmp_path / "uploads"
    key_a, key_b = generate_key(), generate_key()
    file_id = _seed_store_and_upload(db, uploads, key_a)
    (uploads / f"{file_id}.blob").unlink()  # a half-deleted pair

    _rotate_env(monkeypatch, active=key_b, retired=key_a, uploads=uploads)
    assert main(["rotate-key", "--db", str(db)]) == 0
    captured = capsys.readouterr()
    assert "note: 1 uploaded file(s) have a body that is missing or is not text" in captured.out
    # BACKLOG #3737: a missing body is judged as it is now, so this is what covers one that returns.
    assert "keep the prior key until it does" in captured.out
    assert "NOT fully re-sealed" not in captured.err
    new_key_id, stamped = _key_id_and_stamp(db, key_b)
    assert stamped == dek_fingerprint(new_key_id)


def test_rotate_key_keeps_the_dates_of_a_stamp_under_an_unknown_scheme(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """BACKLOG #3421: a stored stamp under a scheme this release does not know is refused. The run
    cannot tell whether the key changed, so it re-stamps under today's scheme and keeps the dates:
    never a reset, and the warning says what to set if the key was rotated."""
    import asyncio

    from messagefoundry.store.crypto import generate_key, make_cipher
    from messagefoundry.store.store import MessageStore

    monkeypatch.chdir(tmp_path)
    db, uploads = tmp_path / "rot-unknown.db", tmp_path / "uploads"
    key_a, key_b = generate_key(), generate_key()
    _seed_store_and_upload(db, uploads, key_a)

    async def stamp(key: str, **row: str) -> dict[str, str]:
        store = await MessageStore.open(db, cipher=make_cipher(key))
        try:
            if row:
                await store.upsert_secret_rotation_meta("MEFOR_STORE_ENCRYPTION_KEY", **row)
            got = (await store.get_secret_rotation_meta())["MEFOR_STORE_ENCRYPTION_KEY"]
            return {"fingerprint": got.fingerprint, "last_rotated": got.last_rotated}
        finally:
            await store.close()

    asyncio.run(
        stamp(
            key_a,
            fingerprint="sha3-16:" + "d" * 16,
            tracked_since="2025-01-01",
            last_rotated="2025-01-01",
        )
    )
    _rotate_env(monkeypatch, active=key_b, retired=key_a, uploads=uploads)
    assert main(["rotate-key", "--db", str(db)]) == 0
    assert "names a scheme this release does not know" in capsys.readouterr().err
    new_key_id = _key_id_and_stamp(db, key_b)[0]
    assert asyncio.run(stamp(key_b)) == {
        "fingerprint": dek_fingerprint(new_key_id),
        "last_rotated": "2025-01-01",
    }


def test_rotate_key_requires_a_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("MEFOR_STORE_ENCRYPTION_KEY", raising=False)
    assert main(["rotate-key", "--db", str(tmp_path / "any.db")]) == 2
    assert "MEFOR_STORE_ENCRYPTION_KEY" in capsys.readouterr().err


def test_rotate_key_unknown_provider_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # A [store].key_provider the engine does not accept (here a name ADR 0019 declared and nobody
    # built, removed by vault BACKLOG #2595 slice D) must fail CLOSED with a clean exit-2 + an
    # actionable message, not a traceback (ADR 0019, ASVS 13.3.3).
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("MEFOR_STORE_KEY_PROVIDER", "aws_kms")
    assert main(["rotate-key", "--db", str(tmp_path / "any.db")]) == 2
    # The key resolution refuses with a fixed text since the eighth hold on engine PR 2818: it names
    # the setting to check, not the provider's own message.
    assert "check [store].key_provider" in capsys.readouterr().err


def test_serve_refuses_without_key_when_require_encryption(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("MEFOR_STORE_ENCRYPTION_KEY", raising=False)
    (tmp_path / "messagefoundry.toml").write_text(
        "[store]\nrequire_encryption = true\n", encoding="utf-8"
    )
    assert main(["serve", "--config", str(SAMPLES_CONFIG), "--env", "dev"]) == 2
    assert "require_encryption" in capsys.readouterr().err


def test_serve_refuses_in_prod_without_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # A PRODUCTION PHI instance must not run keyless: serve fails closed (H3, gated on data_class==phi).
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("MEFOR_STORE_ENCRYPTION_KEY", raising=False)
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)  # never reached, but be safe
    assert main(["serve", "--config", str(SAMPLES_CONFIG), "--env", "prod"]) == 2
    err = capsys.readouterr().err
    assert "PHI instance" in err and "UNENCRYPTED at rest" in err and "prod" in err


def test_serve_refuses_in_staging_without_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # H3: a NON-production PHI instance (staging) now REFUSES keyless too (was a warn) — the keyless
    # refusal is gated on data_class==phi, NOT the environment label, because dev/staging routinely hold
    # near-real PHI. This is the secure-by-default tightening (OWASP *Fail Securely* / SDS §4.3 PW.9).
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("MEFOR_STORE_ENCRYPTION_KEY", raising=False)
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)
    assert main(["serve", "--config", str(SAMPLES_CONFIG), "--env", "staging"]) == 2
    err = capsys.readouterr().err
    assert "PHI instance" in err and "UNENCRYPTED at rest" in err and "staging" in err


def test_serve_keyless_phi_override_starts_with_warning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # H3 override: [store].allow_unencrypted_phi=true is the explicit, audited opt-out that lets a PHI
    # instance start keyless — it WARNS (and audits) rather than refusing, distinct from a default
    # refusal. (`require_encryption=true` would still win; tested separately.)
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("MEFOR_STORE_ENCRYPTION_KEY", raising=False)
    # enforcement=warn reproduces the historical non-production dial (single-flag keyless override starts
    # with a warning); under default enforce the second ack would be required (tested for prod above).
    (tmp_path / "messagefoundry.toml").write_text(
        'security.enforcement = "warn"\nsecurity.allow_unencrypted_phi = true\n', encoding="utf-8"
    )
    monkeypatch.setattr("messagefoundry.api.create_managed_app", lambda **kw: object())
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)
    assert main(["serve", "--config", str(SAMPLES_CONFIG), "--env", "staging"]) == 0
    err = capsys.readouterr().err
    assert "allow_unencrypted_phi" in err and "UNENCRYPTED at rest" in err and "staging" in err


def test_serve_keyless_prod_phi_single_flag_refuses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # TIGHTENING (ADR 0140): on PRODUCTION, allow_unencrypted_phi ALONE no longer boots keyless — the
    # deliberate production ack allow_unencrypted_phi_under_strict_enforcement is also required, otherwise serve
    # fails closed. (Non-production keeps the single-flag path — see the staging test above.)
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("MEFOR_STORE_ENCRYPTION_KEY", raising=False)
    (tmp_path / "messagefoundry.toml").write_text(
        "security.allow_unencrypted_phi = true\n", encoding="utf-8"
    )
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)
    assert main(["serve", "--config", str(SAMPLES_CONFIG), "--env", "prod"]) == 2
    err = capsys.readouterr().err
    assert "allow_unencrypted_phi_under_strict_enforcement" in err and "UNENCRYPTED at rest" in err


def test_serve_keyless_prod_phi_both_acks_starts_with_warning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Both acks (allow_unencrypted_phi + allow_unencrypted_phi_under_strict_enforcement) boot a PRODUCTION instance
    # keyless with a loud audited warning; the other prod gates (egress/retention/alerts) are pre-cleared
    # so only the keyless posture is under test. Loopback default => the MFA gate never trips.
    toml = (
        "security.allow_unencrypted_phi = true\n"
        "security.allow_unencrypted_phi_under_strict_enforcement = true\n"
        "security.block_unlisted_outbound = true\n" + _SECURE_RETENTION + _SECURE_ALERTS
    )
    rc, _ = _run_secure_serve(tmp_path, monkeypatch, toml, env="prod", key=False)
    assert rc == 0
    err = capsys.readouterr().err
    assert "UNENCRYPTED at rest" in err and "prod" in err


def test_serve_require_encryption_overrides_keyless_override(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # require_encryption=true wins over allow_unencrypted_phi=true: the refusal is unconditional.
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("MEFOR_STORE_ENCRYPTION_KEY", raising=False)
    (tmp_path / "messagefoundry.toml").write_text(
        "security.allow_unencrypted_phi = true\n[store]\nrequire_encryption = true\n",
        encoding="utf-8",
    )
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)
    assert main(["serve", "--config", str(SAMPLES_CONFIG), "--env", "staging"]) == 2
    assert "require_encryption" in capsys.readouterr().err


def test_serve_keyless_in_dev_starts_but_is_never_quiet(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # RENAMED FROM `test_serve_quiet_in_dev_without_key`, and the rename is the finding. A dev box
    # used to start keyless AND SILENT by declaring itself synthetic. BACKLOG #1279 retired that,
    # so the same box starts only on the per-gate ack -- and that ack is audited at every start.
    # Quiet was the property worth losing: an accepted risk that stops being visible has stopped
    # being accepted.
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("MEFOR_STORE_ENCRYPTION_KEY", raising=False)
    (tmp_path / "messagefoundry.toml").write_text(
        "security.block_unlisted_outbound = true\n"
        "security.allow_unencrypted_phi = true\n"
        "security.allow_unencrypted_phi_under_strict_enforcement = true\n"
        "alerts.security_notifications_required = false\n",
        encoding="utf-8",
    )
    monkeypatch.setattr("messagefoundry.api.create_managed_app", lambda **kw: object())
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)
    assert main(["serve", "--config", str(SAMPLES_CONFIG), "--env", "dev"]) == 0
    captured = capsys.readouterr()
    assert "UNENCRYPTED at rest" in captured.err + captured.out


def test_serve_keyless_custom_phi_env_refuses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # H3 gates on data_class, not the env NAME: a CUSTOM env explicitly marked phi (e.g. a 'test' box
    # holding near-real PHI) refuses keyless exactly like prod/staging — the EF-3 perception-gap fix.
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("MEFOR_STORE_ENCRYPTION_KEY", raising=False)
    (tmp_path / "messagefoundry.toml").write_text(
        'security.production_instance = false\n[ai]\nenvironment = "test"\n',
        encoding="utf-8",
    )
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)
    assert main(["serve", "--config", str(SAMPLES_CONFIG), "--env", "test"]) == 2
    err = capsys.readouterr().err
    assert "PHI instance" in err and "UNENCRYPTED at rest" in err and "test" in err


def test_serve_keyless_poc_phi_env_refuses_decoupled_from_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # DEPLOY-17 decoupling proof: a mislabeled/benign-named instance ('poc') that DECLARES PHI
    # (data_class=phi, production=false) still fails closed keyless — the H3 refusal keys on
    # data_class==phi, NOT the environment label, so a free-form name gets no free pass.
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("MEFOR_STORE_ENCRYPTION_KEY", raising=False)
    (tmp_path / "messagefoundry.toml").write_text(
        'security.production_instance = false\n[ai]\nenvironment = "poc"\n',
        encoding="utf-8",
    )
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)
    assert main(["serve", "--config", str(SAMPLES_CONFIG), "--env", "poc"]) == 2
    err = capsys.readouterr().err
    assert "PHI instance" in err and "'poc'" in err and "UNENCRYPTED at rest" in err


def test_serve_keyless_poc_phi_env_refuses_when_production_true(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # DEPLOY-17 name-independence mirror: the SAME benign 'poc' name with production=true takes the
    # identical keyless refusal path — the fail-closed decision is driven by data_class==phi, never
    # the env label or the production flag alone.
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("MEFOR_STORE_ENCRYPTION_KEY", raising=False)
    (tmp_path / "messagefoundry.toml").write_text(
        'security.production_instance = true\n[ai]\nenvironment = "poc"\n',
        encoding="utf-8",
    )
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)
    assert main(["serve", "--config", str(SAMPLES_CONFIG), "--env", "poc"]) == 2
    err = capsys.readouterr().err
    assert "PHI instance" in err and "'poc'" in err and "UNENCRYPTED at rest" in err


def test_serve_refuses_open_egress_in_prod(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # With a key configured (so the keyless gate passes), a production PHI instance that declares
    # no outbound destination and leaves [security].block_unlisted_outbound unset fails closed.
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv(
        "MEFOR_STORE_ENCRYPTION_KEY", "x" * 44
    )  # passes the keyless gate (mocked app)
    monkeypatch.setattr("messagefoundry.api.create_managed_app", lambda **kw: object())
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)
    assert main(["serve", "--config", str(SAMPLES_CONFIG), "--env", "prod"]) == 2
    err = capsys.readouterr().err
    # Nothing declared and the switch unset: every outbound would be refused under the deny
    # default (vault BACKLOG #2605), and the refusal says so rather than "unrestricted".
    assert "no outbound destination is declared on a production" in err


def test_serve_warns_open_egress_in_staging(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # enforcement=warn reproduces the historical non-production dial: nothing declared only WARNS and
    # still starts (under default enforce it refuses — the dial is decoupled from the production tier).
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", "x" * 44)  # silence the keyless warning
    (tmp_path / "messagefoundry.toml").write_text(
        'security.enforcement = "warn"\n', encoding="utf-8"
    )
    monkeypatch.setattr("messagefoundry.api.create_managed_app", lambda **kw: object())
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)
    assert main(["serve", "--config", str(SAMPLES_CONFIG), "--env", "staging"]) == 0
    err = capsys.readouterr().err
    assert "no outbound destination is declared on a PHI instance" in err and "staging" in err


# --- C3: required active environment + custom-name posture (ADR 0017) --------


def test_serve_requires_active_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # No --env and no [ai].environment: serve refuses (no silent PROD default), so a missing env can
    # never resolve another environment's values/secrets.
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)
    assert main(["serve", "--config", str(SAMPLES_CONFIG)]) == 2
    assert "no active environment" in capsys.readouterr().err


def test_serve_custom_env_requires_explicit_posture(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # A custom env name with no [ai].data_class/[ai].production refuses — posture is never inferred
    # from a free-form name (ADR 0017).
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)
    assert main(["serve", "--config", str(SAMPLES_CONFIG), "--env", "test"]) == 2
    # The refusal named BOTH posture keys until BACKLOG #1279 removed the data class. A custom env
    # still has to declare its production tier, and that is now the whole of what it must declare.
    err = capsys.readouterr().err
    assert "production_instance" in err and "handles_real_patient_data" not in err


def test_serve_custom_env_with_posture_starts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A custom env with an explicit posture starts cleanly (app + uvicorn mocked).
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("MEFOR_STORE_ENCRYPTION_KEY", raising=False)
    (tmp_path / "messagefoundry.toml").write_text(
        "security.block_unlisted_outbound = true\nsecurity.production_instance = false\n"
        "security.allow_unencrypted_phi = true\n"
        "security.allow_unencrypted_phi_under_strict_enforcement = true\n"
        "alerts.security_notifications_required = false\n"
        '[ai]\nenvironment = "test"\n',
        encoding="utf-8",
    )
    monkeypatch.setattr("messagefoundry.api.create_managed_app", lambda **kw: object())
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)
    assert main(["serve", "--config", str(SAMPLES_CONFIG)]) == 0


# --- non-loopback API bind guard (--allow-insecure-bind) ---------------------


def test_serve_refuses_non_loopback_bind_by_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Auth is enabled by default, so this exercises the exposed-bind refuse, not the no-auth gate:
    # with no operator certificate the only one available is the self-signed placeholder, so a
    # non-loopback bind must fail closed unless the operator opts in (BACKLOG #1672).
    # GIVEN 1 (ADR 0148): declare synthetic so the PHI gates stay quiet and only the bind gate decides.
    monkeypatch.chdir(tmp_path)
    (tmp_path / "messagefoundry.toml").write_text(
        "security.block_unlisted_outbound = true\n"
        "security.allow_unencrypted_phi = true\n"
        "security.allow_unencrypted_phi_under_strict_enforcement = true\n"
        "alerts.security_notifications_required = false\n"
        'security.local_access_only = false\nsecurity.listen_address = "0.0.0.0"\n',
        encoding="utf-8",
    )
    assert main(["serve", "--config", str(SAMPLES_CONFIG), "--env", "dev"]) == 2
    err = capsys.readouterr().err
    assert "refusing to serve the API on non-loopback" in err
    # BACKLOG #1672: the hop would be TLS on the minted pair, so the refusal must not call it cleartext.
    assert "self-signed placeholder" in err and "cleartext" not in err


def test_serve_allows_non_loopback_bind_with_flag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from messagefoundry.store.crypto import generate_key

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", generate_key())  # silence the at-rest warning
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)  # don't actually serve
    # The flag is CLAMPED INERT while enforcing (ADR 0092 decision 2). That clamp used to require
    # enforcing AND PHI, and this case escaped it by declaring the box synthetic; since BACKLOG #1279
    # the dial is the only key left, so the dial is what this fixture turns down.
    (tmp_path / "messagefoundry.toml").write_text(
        'security.enforcement = "warn"\n'
        "security.block_unlisted_outbound = true\n"
        "security.allow_unencrypted_phi = true\n"
        "security.allow_unencrypted_phi_under_strict_enforcement = true\n"
        "alerts.security_notifications_required = false\n"
        'security.local_access_only = false\nsecurity.listen_address = "0.0.0.0"\n',
        encoding="utf-8",
    )
    assert (
        main(["serve", "--config", str(SAMPLES_CONFIG), "--allow-insecure-bind", "--env", "dev"])
        == 0
    )
    err = capsys.readouterr().err
    # Warned, but served -- on the minted placeholder, which test_api_tls.py's
    # test_serve_insecure_bind_warn_path_serves_https_on_the_placeholder proves by handshake.
    assert "--allow-insecure-bind" in err and "self-signed placeholder" in err


def test_serve_loopback_bind_needs_no_flag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from messagefoundry.store.crypto import generate_key

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", generate_key())
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)
    # GIVEN 1 (ADR 0148): declare synthetic so the PHI egress/retention/notify gates stay quiet and
    # only the loopback-bind (no-flag) behavior is under test.
    (tmp_path / "messagefoundry.toml").write_text(
        "security.block_unlisted_outbound = true\nsecurity.local_access_only = true\n"
        "security.allow_unencrypted_phi = true\n"
        "security.allow_unencrypted_phi_under_strict_enforcement = true\n"
        "alerts.security_notifications_required = false\n",
        encoding="utf-8",
    )
    assert main(["serve", "--config", str(SAMPLES_CONFIG), "--env", "dev"]) == 0
    assert "non-loopback" not in capsys.readouterr().err  # loopback never trips the guard


def test_serve_refuses_a_config_that_still_sets_the_sign_in_switch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Vault BACKLOG #2719: `serve` always requires sign-in, and the switch that turned it off was
    # removed. A config that still sets it is refused at load, on loopback as well as off it, and
    # before any bind gate: the --allow-insecure-bind flag cannot reach it either.
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)
    for toml in (
        "security.require_sign_in = false\n",
        'security.local_access_only = false\nsecurity.listen_address = "0.0.0.0"\n'
        "security.require_sign_in = false\n",
    ):
        (tmp_path / "messagefoundry.toml").write_text(toml, encoding="utf-8")
        rc = main(
            ["serve", "--config", str(SAMPLES_CONFIG), "--allow-insecure-bind", "--env", "dev"]
        )
        assert rc == 2
        err = capsys.readouterr().err
        assert "[security].require_sign_in was REMOVED" in err
        assert "refusing to serve the API on non-loopback" not in err  # the load refused first


#: A loopback instance with the shared PHI-gate provisions.
_LOOPBACK_TOML = PHI_GATE_PROVISIONS_TOML + "security.local_access_only = true\n"


def test_serve_always_passes_auth_settings_and_never_asks_for_the_open_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Vault BACKLOG #2719 and #2825: `serve` always requires sign-in, on every bind. It hands the
    # factory its [auth] settings, which always build an auth service, and no allow_no_auth opt-in.
    rc, captured = _run_secure_serve(tmp_path, monkeypatch, _LOOPBACK_TOML, env="dev")
    assert rc == 0
    assert captured, "create_managed_app was not reached"
    assert isinstance(captured["auth_settings"], AuthSettings)
    assert "allow_no_auth" not in captured


def test_serve_insecure_bind_clamp_keys_on_enforcement_not_tier(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # GIVEN 2 (ADR 0148): the --allow-insecure-bind cleartext-bind clamp is keyed on
    # [security].enforcement, NOT the production tier — so a PHI instance at the default `enforce`
    # REFUSES the cleartext bind even on *staging* (decoupled from the tier, exactly like every other
    # posture gate; byte-identical to the historical prod refuse), and `enforcement=warn` permits it.
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", "x" * 44)  # pass the keyless gate
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)
    base = (
        'security.local_access_only = false\nsecurity.listen_address = "0.0.0.0"\n'
        "security.block_unlisted_outbound = true\n"
    )
    # default enforce → a *staging* PHI cleartext bind is REFUSED at the bind gate (not just prod).
    (tmp_path / "messagefoundry.toml").write_text(base, encoding="utf-8")
    assert (
        main(
            ["serve", "--config", str(SAMPLES_CONFIG), "--allow-insecure-bind", "--env", "staging"]
        )
        == 2
    )
    err = capsys.readouterr().err
    assert "enforcement=enforce" in err and "--allow-insecure-bind cannot relax" in err
    # enforcement=warn reproduces the historical non-production dial: the same bind warns + serves.
    (tmp_path / "messagefoundry.toml").write_text(
        base + 'security.enforcement = "warn"\n', encoding="utf-8"
    )
    assert (
        main(
            ["serve", "--config", str(SAMPLES_CONFIG), "--allow-insecure-bind", "--env", "staging"]
        )
        == 0
    )
    assert "--allow-insecure-bind" in capsys.readouterr().err  # warned, served


def test_serve_config_twin_alone_names_itself_in_both_bind_arms(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # BACKLOG #1672: [security].require_encryption_for_remote=false reaches the same two arms as the
    # flag (it folds into insecure_bind_ok), so an operator who set only the config key must see it
    # named rather than being told about a flag they never passed. No --allow-insecure-bind here.
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", "x" * 44)  # pass the keyless gate
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)
    base = (
        'security.local_access_only = false\nsecurity.listen_address = "0.0.0.0"\n'
        "security.block_unlisted_outbound = true\n"
        "security.require_encryption_for_remote = false\n"
    )
    argv = ["serve", "--config", str(SAMPLES_CONFIG), "--env", "staging"]
    (tmp_path / "messagefoundry.toml").write_text(base, encoding="utf-8")
    assert main(argv) == 2  # default enforce: the clamp refuses the twin exactly like the flag
    err = capsys.readouterr().err
    assert "neither can [security].require_encryption_for_remote=false" in err
    (tmp_path / "messagefoundry.toml").write_text(
        base + 'security.enforcement = "warn"\n', encoding="utf-8"
    )
    assert main(argv) == 0
    err = capsys.readouterr().err
    assert "(or [security].require_encryption_for_remote=false)" in err
    assert "self-signed placeholder" in err


# --- MFA-at-exposure posture (sec-mfa-on; off-loopback bind + [auth].require_mfa) ----------------
#
# An exposed instance with require_mfa off is single-factor over the network for every account with no
# factor enrolled. The split is [security].enforcement, not the tier: under enforce (the default) it
# refuses unless allow_single_factor_admin_when_exposed is set, which downgrades it to an audited
# warning, and under enforcement = warn it warns. No instance stays quiet: the synthetic declaration
# that used to silence it is retired (BACKLOG #1279). These reach the MFA gate through a declared TLS-terminating reverse proxy (Posture-B) — #200 (ADR 0092)
# clamped --allow-insecure-bind so it can no longer wave a PRODUCTION-PHI cleartext bind past the
# exposed-gate, so an exposed prod bind now exposes via a real TLS-terminated proxy — with the keyless
# and open-egress gates pre-satisfied (a key + [egress].deny_by_default), so only the MFA posture is
# under test. create_managed_app + uvicorn are mocked so no socket is opened.
#
# BACKLOG #187 flipped the GLOBAL default to require_mfa ON, so an omitted [auth] section no longer
# leaves the gate exposed — a test that wants the single-factor-at-exposure gate to FIRE must now opt
# out explicitly (require_mfa = false). _expose_toml writes that opt-out by default.


class _PassingProbe:
    """Stand-in for TlsFloorProbe: the startup ladder reads only `.ok` and `.describe()`.

    Stubbed to PASS for the same reason `uvicorn.run` is -- these cases test CONFIG gates, and
    the probe's own network behaviour is covered by tests/test_tls_floor_probe.py. Stubbing it
    to FAIL would assert the probe rather than the ladder."""

    ok = True

    def describe(self) -> str:
        return "stubbed probe (test)"


def _expose_toml(
    tmp_path: Path,
    *,
    require_mfa: bool = False,
    enforcement: str | None = None,
    relax: str | None = None,
    public_origin: str | None = None,
) -> None:
    """An exposed instance (a loopback bind behind a declared TLS-terminating proxy) with egress locked down.

    Exposed via Posture-B (``tls_terminated_upstream`` + ``trusted_proxies``) rather than a cleartext
    ``--allow-insecure-bind``: #200 (ADR 0092) clamped that flag so it can no longer wave a
    production-PHI cleartext bind past the exposed-gate, so the prod cases would otherwise be refused at
    the bind gate before ever reaching the MFA gate. The Posture-B intra-service auth + attested TLS
    floor are declared so the Posture-B fail-closed gate is pre-satisfied and only require_mfa is under
    test.

    require_mfa defaults False — the single-factor-at-exposure posture these tests probe. Since BACKLOG
    #187 flipped the default ON, this must be written explicitly for the gate to fire; pass True to
    assert the gate stays silent when MFA is required."""
    auth = "true" if require_mfa else "false"
    # enforcement=warn reproduces the historical non-production dial (the gate WARNS + starts) — the
    # security REFUSE/WARN dial is decoupled from the production tier, so a staging-warn case sets it.
    enforce_line = f'security.enforcement = "{enforcement}"\n' if enforcement else ""
    # `synthetic=True` used to write `handles_real_patient_data = false` here and relax the whole
    # PHI family at once. BACKLOG #1279 retired that, so the flag now stands down the ONE gate a
    # caller means: `relax` names it, and the caller that wants the MFA advisory silent asks for
    # `require_mfa` rather than for a data class.
    relax_line = relax or ""
    # Pass every non-MFA exposure gate (Posture-B declarations + egress deny-by-default + the #186/#188
    # secure retention + SMTP-alert channels) so require_mfa is the ONLY posture under test.
    (tmp_path / "messagefoundry.toml").write_text(
        # A LOOPBACK bind behind the declared terminator. It is still an exposed instance, and
        # BACKLOG #4636 refuses the plaintext proxy-to-engine hop off loopback.
        enforce_line + relax_line + f"security.require_mfa = {auth}\n"
        "security.block_unlisted_outbound = true\n"
        "security.delete_message_bodies_after_days = 30\n"
        # The at-rest gate, acked here with the rest of the non-MFA plumbing. These callers run
        # keyless, and since BACKLOG #1279 there is no data-class declaration to exempt them -- so
        # without both acks every case in this block would refuse before reaching the gate it names.
        "security.allow_unencrypted_phi = true\n"
        "security.allow_unencrypted_phi_under_strict_enforcement = true\n"
        # ADR 0152 rung 2: an EXPOSED PHI instance without an in-use data-protection declaration
        # WARNS at every start (it refuses only behind require_memory_encryption_declaration).
        # Declared here with the rest of the non-MFA plumbing so no case in this file is reading
        # the LAST rung's output while asserting on the one under test.
        "security.memory_encryption_operator_declared = true\n"
        # BACKLOG #1026: a PHI instance behind a declared terminator under `enforce` now REFUSES
        # without a public address, because the ASVS 12.1.1 probe dials it and an unset value
        # silently disabled that check. Opt-in (default None) so only the cases that reach the
        # refusal declare it and the rest of this file is untouched. The AUTHORED key is
        # `[security].web_console_public_address` -- ADR 0118 retired `[api].public_origin`, which
        # is the internal settings name and is refused outright.
        + (
            f'security.web_console_public_address = "{public_origin}"\n'
            if public_origin is not None
            else ""
        )
        + '[api]\ntls_terminated_upstream = true\nplaintext_upstream_hop_acknowledged = true\ntrusted_proxies = ["10.0.0.1"]\n'
        'proxy_intra_service_auth = "network"\nproxy_tls_min_version = "1.2"\n'
        "[retention]\ndead_letter_days = 30\n" + _SECURE_ALERTS,
        encoding="utf-8",
    )


# --- #186/#188 secure-by-default serve gates (retention / egress deny-by-default / security notify) --
#
# These gates mirror the sanctioned open-egress posture: a PRODUCTION PHI instance REFUSES to start, a
# non-production PHI instance (staging) WARNS, a synthetic instance (dev) is quiet. The MFA-at-exposure
# gate no longer belongs in that list: it splits on [security].enforcement, never on the tier, and no
# instance stays quiet on it (the MFA-at-exposure section above).
# The building blocks below let a PRODUCTION PHI serve pass every PRIOR gate so exactly one new gate is
# under test per case (a locked-down egress, a bounded retention, and a real SMTP channel). See
# messagefoundry/__main__.py.
_SECURE_RETENTION = (
    "security.delete_message_bodies_after_days = 30\n[retention]\ndead_letter_days = 30\n"
)
# Host + sender satisfy the per-user security-notice channel; email_to is the [alerts] recipient the
# credential reminders need (BACKLOG #2008). _SECURE_ALERTS_NO_RECIPIENT is the smallest config that
# passes the first gate and fails the second.
_SECURE_ALERTS_NO_RECIPIENT = (
    '[alerts]\nemail_smtp_host = "smtp.example.org"\nemail_from = "sec@example.org"\n'
)
_SECURE_ALERTS = _SECURE_ALERTS_NO_RECIPIENT + 'email_to = ["ops@example.org"]\n'


def _run_secure_serve(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    toml: str,
    *,
    env: str = "prod",
    key: bool = True,
) -> tuple[int, dict[str, object]]:
    """Serve ``toml`` with create_managed_app + uvicorn mocked; return (rc, captured app kwargs).

    ``key`` sets a store encryption key (passes the keyless gate) so only the secure-by-default gates
    under test decide the outcome; ``captured`` exposes what serve threaded into create_managed_app
    (used to prove the egress deny-by-default effective flip)."""
    monkeypatch.chdir(tmp_path)
    if key:
        monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", "x" * 44)
    else:
        monkeypatch.delenv("MEFOR_STORE_ENCRYPTION_KEY", raising=False)
    (tmp_path / "messagefoundry.toml").write_text(toml, encoding="utf-8")
    captured: dict[str, object] = {}

    def _capture_app(**kw: object) -> object:
        captured.update(kw)
        return object()

    monkeypatch.setattr("messagefoundry.api.create_managed_app", _capture_app)
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)
    rc = main(["serve", "--config", str(SAMPLES_CONFIG), "--env", env])
    return rc, captured


def test_serve_refuses_exposed_without_mfa_in_prod(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", "x" * 44)  # passes the keyless gate
    _expose_toml(tmp_path)
    monkeypatch.setattr("messagefoundry.api.create_managed_app", lambda **kw: object())
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)
    assert (
        main(["serve", "--config", str(SAMPLES_CONFIG), "--allow-insecure-bind", "--env", "prod"])
        == 2
    )
    err = capsys.readouterr().err
    assert "require_mfa off; refusing to start" in err
    # Vault BACKLOG #2798 amendment: with require_mfa off the un-enrolled accounts are single-factor,
    # not the Administrator role alone. Vault BACKLOG #1133: this config has OIDC off, so no OIDC
    # sign-in is an exception and the refusal must not name one (oidc_second_factor_claim_exception).
    assert (
        "every account with no second factor enrolled, Administrators included, would "
        "authenticate with a single factor over the network. Enable" in err
    )
    assert "each enrolls an engine factor); or set" in err
    refusal = next(line for line in err.splitlines() if "refusing to start" in line)
    assert "amr/acr" not in refusal


def test_serve_warns_exposed_without_mfa_in_staging(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # enforcement=warn reproduces the historical non-production dial: the gate WARNS and still starts
    # (the security dial is decoupled from the production tier — staging under default enforce refuses).
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", "x" * 44)  # silence the keyless warning
    _expose_toml(tmp_path, enforcement="warn")
    monkeypatch.setattr("messagefoundry.api.create_managed_app", lambda **kw: object())
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)
    assert (
        main(
            ["serve", "--config", str(SAMPLES_CONFIG), "--allow-insecure-bind", "--env", "staging"]
        )
        == 0
    )
    err = capsys.readouterr().err
    assert "require_mfa off" in err and "single-factor" in err
    assert "refusing to start" not in err  # warned, did not refuse
    # Vault BACKLOG #2798: with require_mfa off the scope is not read, so the warning must not name it.
    assert (
        "every account with no second factor enrolled is single-factor over the network. Enable"
        in err
    )
    warning = next(line for line in err.splitlines() if "with [security].require_mfa off" in line)
    assert "require_mfa_scope" not in warning
    assert "amr/acr" not in warning  # OIDC is off here, so there is no claim exception to name


def test_serve_exposed_without_mfa_refuses_on_dev_too(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # THE INVERSE OF THE TEST THIS REPLACES. It asserted that a dev box declared synthetic stayed
    # quiet on the MFA-at-exposure posture. BACKLOG #1279 retired the declaration, so an exposed
    # dev box with require_mfa off now takes the same refusal a prod box takes -- which is the
    # point of the change, not a side effect of it.
    monkeypatch.chdir(tmp_path)
    _expose_toml(tmp_path)
    monkeypatch.setattr("messagefoundry.api.create_managed_app", lambda **kw: object())
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)
    assert main(["serve", "--config", str(SAMPLES_CONFIG), "--env", "dev"]) == 2
    err = capsys.readouterr().err
    assert "require_mfa" in err and "refusing to start" in err


def test_serve_exposed_without_mfa_is_permitted_by_the_per_gate_ack(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # The replacement for the retired declaration is the switch that names THIS gate, and it leaves
    # every other one live. That asymmetry is the whole argument for the removal, so it is what the
    # assertion below actually measures.
    #
    # IT DOES NOT ASSERT A CLEAN START, deliberately. `_expose_toml` exposes via a declared
    # terminator, and the terminator-without-an-external-origin refusal fires AFTER the MFA gate has
    # already been satisfied -- so a zero exit would be measuring that later gate, not this ack.
    # Gating on the exit code here is the instrument answering the adjacent question (SDS-3.8).
    monkeypatch.chdir(tmp_path)
    _expose_toml(
        tmp_path,
        relax="security.allow_single_factor_admin_when_exposed = true\n",
    )
    monkeypatch.setattr("messagefoundry.api.create_managed_app", lambda **kw: object())
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)
    main(["serve", "--config", str(SAMPLES_CONFIG), "--env", "dev"])
    captured = capsys.readouterr()
    both = captured.err + captured.out
    # Permitted, and audited -- never silent. The AUDIT rides the logging path (stdout); the
    # refusal it replaces printed to stderr, so this reads both rather than guessing.
    assert "allow_single_factor_admin_when_exposed" in both
    # ...and the MFA gate's own REFUSAL is gone, which is the half that proves the ack worked.
    assert "with [security].require_mfa off; refusing to start" not in both


def test_serve_exposed_with_mfa_on_starts_in_prod(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # require_mfa on satisfies the posture, so a production exposed bind starts (gates all mocked).
    # Also satisfies the #186a retention + #188 security-notify prod gates (bounded windows + SMTP)
    # so the ONLY posture under test is require_mfa.
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", "x" * 44)
    _expose_toml(tmp_path, require_mfa=True, public_origin="https://mefor.example.org")
    monkeypatch.setattr("messagefoundry.api.create_managed_app", lambda **kw: object())
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)
    monkeypatch.setattr(
        "messagefoundry.config.tls_probe.probe_tls_floor", lambda origin: _PassingProbe()
    )
    assert (
        main(["serve", "--config", str(SAMPLES_CONFIG), "--allow-insecure-bind", "--env", "prod"])
        == 0
    )
    assert "require_mfa off" not in capsys.readouterr().err


def test_serve_exposed_prod_phi_single_factor_ack_starts_with_warning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # ADR 0140: allow_single_factor_admin_when_exposed=true lifts the production single-factor-admin
    # refusal to the warn-and-start posture a non-production PHI exposure already takes (loud + audited).
    # The default-off refuse case is test_serve_refuses_exposed_without_mfa_in_prod (the ack is absent there).
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", "x" * 44)  # passes the keyless gate
    (tmp_path / "messagefoundry.toml").write_text(
        # Loopback behind the declared terminator, as in _expose_toml (BACKLOG #4636).
        "security.require_mfa = false\n"
        "security.allow_single_factor_admin_when_exposed = true\n"
        "security.block_unlisted_outbound = true\n"
        "security.delete_message_bodies_after_days = 30\n"
        # ADR 0152 rung 2 declaration (see _expose_toml): the single-factor ACK is what is on
        # trial here, not the last rung in the ladder.
        "security.memory_encryption_operator_declared = true\n"
        # BACKLOG #1026, same reason: a declared-terminator PHI instance under `enforce` refuses
        # without a public address, and the single-factor ACK is what is on trial here.
        'security.web_console_public_address = "https://mefor.example.org"\n'
        '[api]\ntls_terminated_upstream = true\nplaintext_upstream_hop_acknowledged = true\ntrusted_proxies = ["10.0.0.1"]\n'
        'proxy_intra_service_auth = "network"\nproxy_tls_min_version = "1.2"\n'
        "[retention]\ndead_letter_days = 30\n" + _SECURE_ALERTS,
        encoding="utf-8",
    )
    monkeypatch.setattr("messagefoundry.api.create_managed_app", lambda **kw: object())
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)
    monkeypatch.setattr(
        "messagefoundry.config.tls_probe.probe_tls_floor", lambda origin: _PassingProbe()
    )
    assert (
        main(["serve", "--config", str(SAMPLES_CONFIG), "--allow-insecure-bind", "--env", "prod"])
        == 0
    )
    captured = capsys.readouterr()
    err = captured.err
    assert "require_mfa off" in err and "single-factor" in err
    assert "refusing to start" not in err  # the ack downgraded refuse -> warn
    # Vault BACKLOG #2798: the AUDIT line rides the logging path (stdout), so read both streams. RED on
    # the "every account in require_mfa_scope" wording, a scope the gate does not read here.
    both = captured.out + captured.err
    audit = next(line for line in both.splitlines() if "AUDIT:" in line and "require_mfa" in line)
    assert (
        "every account with no second factor enrolled is single-factor over the network." in audit
    )
    assert "amr/acr" not in audit  # OIDC is off here: the audit record names no exception


# OIDC on with its claim gate on, built from test_settings' fixture so its values are written once.
# Dotted root keys, because `_expose_toml` puts `relax` ahead of its own tables and an `[auth]` header
# there would swallow the keys after it. Only `key = value` lines are carried over.
_OIDC_CLAIM_ON = "".join(
    f"auth.{line}\n" for line in (_OIDC_AD + _OIDC_BLOCK).splitlines() if " = " in line
) + ("auth.oidc_require_mfa_claim = true\n")
_OIDC_EXCEPTION = (
    ", unless an OIDC sign-in carries an amr/acr claim checked while "
    "[auth].oidc_require_mfa_claim is on"
)


@pytest.mark.parametrize(
    ("relax", "needles"),
    [
        ("", ("refusing to start",)),
        # The ack logs the AUDIT line, then falls through to the same warning `enforcement = warn` prints.
        ("security.allow_single_factor_admin_when_exposed = true\n", ("AUDIT:", "warning: ")),
    ],
    ids=["refuse", "ack"],
)
def test_serve_names_the_oidc_exception_when_oidc_and_its_claim_gate_are_on(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    relax: str,
    needles: tuple[str, ...],
) -> None:
    """Vault BACKLOG #1133. The OIDC-off tests above prove the exposure texts stay quiet about the
    exception; this is the other arm, end to end through ``_serve``. RED when the refusal, the
    warning or the AUDIT line drops the exception with OIDC and its claim gate on, and RED when the
    refusal prints it twice. OIDC needs AD on, so the refusal's directory clause has the exception
    too, and it points back at the sentence that names it."""
    _setenv_oidc_secrets(monkeypatch)
    monkeypatch.chdir(tmp_path)
    _expose_toml(tmp_path, relax=_OIDC_CLAIM_ON + relax, public_origin="https://mefor.example.org")
    monkeypatch.setattr("messagefoundry.api.create_managed_app", lambda **kw: object())
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)
    monkeypatch.setattr(
        "messagefoundry.config.tls_probe.probe_tls_floor", lambda origin: _PassingProbe()
    )
    main(["serve", "--config", str(SAMPLES_CONFIG), "--env", "prod"])
    captured = capsys.readouterr()
    # The AUDIT line rides the logging path (stdout); the refusal and the warning print to stderr.
    lines = (captured.out + captured.err).splitlines()
    for needle in needles:
        line = next(
            text
            for text in lines
            if needle in text and "[security].require_mfa" in text and "off" in text
        )
        assert line.count(_OIDC_EXCEPTION) == 1, line
        if needle == "refusing to start":
            assert f"over the network{_OIDC_EXCEPTION}. Enable" in line
            assert "each enrolls an engine factor, with the OIDC exception above); or set" in line


def _setenv_oidc_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    """The store key plus every ``[auth]`` secret test_settings' OIDC fixture needs."""
    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", "x" * 44)
    for name, value in _OIDC_ENV.items():
        if name.startswith("MEFOR_AUTH_"):
            monkeypatch.setenv(name, value)


def test_serve_undeclared_proxy_warning_names_the_oidc_exception(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Vault BACKLOG #1133. The undeclared-proxy arm (a loopback bind with a public address and no
    declared terminator) is the third exposure text that names the OIDC exception only when this
    config has it. RED when it drops the exception with OIDC and its claim gate on."""
    _setenv_oidc_secrets(monkeypatch)
    monkeypatch.chdir(tmp_path)
    (tmp_path / "messagefoundry.toml").write_text(
        _OIDC_CLAIM_ON + "security.require_mfa = false\n"
        "security.block_unlisted_outbound = true\n"
        'security.web_console_public_address = "https://mefor.example.org"\n'
        + _SECURE_RETENTION
        + _SECURE_ALERTS,
        encoding="utf-8",
    )
    monkeypatch.setattr("messagefoundry.api.create_managed_app", lambda **kw: object())
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)
    monkeypatch.setattr(
        "messagefoundry.config.tls_probe.probe_tls_floor", lambda origin: _PassingProbe()
    )
    rc = main(["serve", "--config", str(SAMPLES_CONFIG), "--env", "prod"])
    err = capsys.readouterr().err
    assert rc == 0, err  # an inference warns and never refuses
    line = next(text for text in err.splitlines() if "UNDECLARED reverse proxy" in text)
    assert line.count(f"over the network{_OIDC_EXCEPTION}, and") == 1, line


def test_serve_refuses_exposed_without_mfa_even_with_ad_enabled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # The gate keys on require_mfa only, so an AD-enabled prod exposed bind with require_mfa off is
    # STILL refused. Since BACKLOG #1144 the error text no longer promises the knob is a no-op for
    # directory users: turning it on binds them too, each enrolling an engine factor.
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", "x" * 44)
    monkeypatch.setenv("MEFOR_AUTH_AD_BIND_PASSWORD", "s3cret-pw")
    (tmp_path / "messagefoundry.toml").write_text(
        # Exposed via a declared TLS-terminating proxy (Posture-B) — #200 clamped --allow-insecure-bind
        # so it can no longer wave a prod-PHI cleartext bind past the exposed-gate; the MFA gate is
        # reached through a real TLS-terminated bind instead. Loopback behind it, as in
        # _expose_toml (BACKLOG #4636).
        "security.require_mfa = false\n"
        "security.block_unlisted_outbound = true\n"
        '[api]\ntls_terminated_upstream = true\nplaintext_upstream_hop_acknowledged = true\ntrusted_proxies = ["10.0.0.1"]\n'
        'proxy_intra_service_auth = "network"\nproxy_tls_min_version = "1.2"\n'
        # Opt out of the BACKLOG #187 secure default so the single-factor-at-exposure gate fires even
        # on an AD-enabled bind (the gate keys on require_mfa only, whatever the providers in play).
        "[auth]\nad_enabled = true\n"
        'ad_server = "ldaps://dc1.example.com:636"\n'
        'ad_user_search_base = "ou=users,dc=example,dc=com"\n'
        'ad_bind_dn = "cn=svc,dc=example,dc=com"\n',
        encoding="utf-8",
    )
    monkeypatch.setattr("messagefoundry.api.create_managed_app", lambda **kw: object())
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)
    assert (
        main(["serve", "--config", str(SAMPLES_CONFIG), "--allow-insecure-bind", "--env", "prod"])
        == 2
    )
    assert "require_mfa off; refusing to start" in capsys.readouterr().err


def test_serve_loopback_never_trips_mfa_advisory_in_prod(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # The loopback default is not exposed, so even a production instance with require_mfa off is quiet.
    # Retention windows + SMTP satisfy the #186a/#188 prod gates so only the MFA advisory is under test.
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", "x" * 44)
    (tmp_path / "messagefoundry.toml").write_text(
        "security.local_access_only = true\n"
        "security.require_mfa = false\n"
        "security.block_unlisted_outbound = true\n" + _SECURE_RETENTION + _SECURE_ALERTS,
        encoding="utf-8",
    )
    monkeypatch.setattr("messagefoundry.api.create_managed_app", lambda **kw: object())
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)
    assert main(["serve", "--config", str(SAMPLES_CONFIG), "--env", "prod"]) == 0
    assert "require_mfa" not in capsys.readouterr().err


# --- #189 dual-control-at-exposure posture ([approvals].enabled, ASVS 2.3.5) ---------------------
#
# An exposed (non-loopback bind) PHI admin surface with [approvals].enabled off lets a single caller
# complete high-value actions (dead_letter_replay, connection_purge) with no second sign-off. This is
# WARN-ONLY by design (dual-control is off-by-default so a single-operator hospital is never wedged) —
# unlike the sec-mfa-on ladder there is no prod REFUSE (owner fork, tracked in __main__.py). Each
# exposed case sets [auth].require_mfa=true so the sec-mfa-on gate is pre-satisfied and only the
# approvals posture is under test; create_managed_app + uvicorn are mocked so no socket is opened.


def _dualctl_serve(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    toml: str,
    *,
    env: str,
    allow_insecure: bool = True,
) -> int:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", "x" * 44)  # passes the keyless gate
    (tmp_path / "messagefoundry.toml").write_text(toml, encoding="utf-8")
    monkeypatch.setattr("messagefoundry.api.create_managed_app", lambda **kw: object())
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)
    argv = ["serve", "--config", str(SAMPLES_CONFIG), "--env", env]
    if allow_insecure:
        argv.append("--allow-insecure-bind")  # passes the cleartext-bind gate on the exposed bind
    return main(argv)


def test_serve_warns_exposed_without_approvals_in_staging(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Exposed non-production PHI with dual-control off: WARN and still start. require_mfa on pre-clears
    # the sec-mfa-on gate so the [approvals] advisory is what's under test.
    rc = _dualctl_serve(
        tmp_path,
        monkeypatch,
        'security.enforcement = "warn"\n'
        "security.local_access_only = false\n"
        'security.listen_address = "0.0.0.0"\n'
        "security.block_unlisted_outbound = true\n"
        "security.require_mfa = true\n",
        env="staging",
    )
    assert rc == 0
    err = capsys.readouterr().err
    assert "[approvals].enabled off" in err and "single caller's authority" in err
    assert "require_mfa off" not in err  # the MFA gate stayed silent (pre-satisfied)


def test_serve_exposed_without_approvals_warns_on_dev_too(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # THE INVERSE OF THE TEST THIS REPLACES (BACKLOG #1279). An exposed dev box used to stay quiet
    # on the dual-control posture by declaring itself synthetic; it now gets the same ASVS 2.3.5
    # warning an exposed staging box gets. Still WARN-only on every tier -- the removal widened who
    # the advisory reaches, and changed nothing about its severity.
    rc = _dualctl_serve(
        tmp_path,
        monkeypatch,
        "security.block_unlisted_outbound = true\n"
        "security.allow_unencrypted_phi = true\n"
        "security.allow_unencrypted_phi_under_strict_enforcement = true\n"
        "alerts.security_notifications_required = false\n"
        'security.enforcement = "warn"\n'
        "security.local_access_only = false\n"
        'security.listen_address = "0.0.0.0"\n',
        env="dev",
    )
    # The dial is at warn because this fixture binds off-loopback with no TLS, and the cleartext
    # bind clamp refuses before the approvals advisory is reached. The advisory is the subject.
    assert rc == 0
    err = capsys.readouterr().err
    assert "[approvals].enabled off" in err and "single caller's authority" in err


def test_serve_loopback_prod_quiet_on_approvals(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Loopback byte-identity: admin_exposed is False on the loopback default, so even a production PHI
    # instance with approvals off never emits the advisory. Retention windows + SMTP satisfy the
    # #186a/#188 prod gates so the serve reaches rc 0 and only the approvals posture is under test.
    #
    # BACKLOG #326 re-keyed admin_exposed onto `instance_exposed` (an off-loopback bind, a declared
    # TLS-terminating proxy, or since vault BACKLOG #2251 a set trusted_proxies). This case is unchanged
    # BY CONSTRUCTION: `instance_exposed` is also False on a plain loopback bind with no proxy declared
    # or trusted, which is the property that keeps the loopback
    # default quiet. test_plain_loopback_is_not_instance_exposed pins the same invariant against the
    # MFA arm; both must hold or the re-key widened more than it was meant to.
    rc = _dualctl_serve(
        tmp_path,
        monkeypatch,
        "security.local_access_only = true\n"
        "security.block_unlisted_outbound = true\n" + _SECURE_RETENTION + _SECURE_ALERTS,
        env="prod",
        allow_insecure=False,  # loopback needs no flag
    )
    assert rc == 0
    assert "approvals" not in capsys.readouterr().err


def test_serve_exposed_with_approvals_on_no_warn(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # [approvals].enabled on satisfies the posture, so an exposed PHI bind emits no dual-control
    # advisory (require_mfa on keeps the sec-mfa-on gate silent too).
    rc = _dualctl_serve(
        tmp_path,
        monkeypatch,
        'security.enforcement = "warn"\n'
        "security.local_access_only = false\n"
        'security.listen_address = "0.0.0.0"\n'
        "security.block_unlisted_outbound = true\n"
        "security.require_mfa = true\n[approvals]\nenabled = true\n",
        env="staging",
    )
    assert rc == 0
    assert "[approvals]" not in capsys.readouterr().err


@pytest.mark.parametrize(
    ("operations", "named"),
    [
        ("[]", "holds no operation"),
        ('["dead_letter_replay"]', "leaves out the default operation connection_purge"),
    ],
    ids=["empty", "narrowed"],
)
def test_serve_exposed_with_a_narrowed_held_list_warns(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    operations: str,
    named: str,
) -> None:
    """Dual control on with a held list narrowed below its default leaves the left-out actions on
    one caller's authority, so the exposure advisory fires as it does with dual control off (vault
    BACKLOG #3474). It reads ``_approvals_loosenings``, so its wording names what was left out.
    Still WARN-only: the instance starts."""
    rc = _dualctl_serve(
        tmp_path,
        monkeypatch,
        'security.enforcement = "warn"\n'
        "security.local_access_only = false\n"
        'security.listen_address = "0.0.0.0"\n'
        "security.block_unlisted_outbound = true\n"
        "security.require_mfa = true\n"
        f"[approvals]\nenabled = true\noperations = {operations}\n",
        env="staging",
    )
    assert rc == 0
    err = capsys.readouterr().err
    advisory = [line for line in err.splitlines() if "[approvals].operations narrowed" in line]
    assert len(advisory) == 1, err
    assert named in advisory[0] and "approvals:approve" in advisory[0], advisory
    assert "[approvals].enabled off" not in err


def test_serve_exposed_holding_more_than_the_default_no_warn(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Adding an operation the default leaves out holds more, so it is not a narrowing."""
    rc = _dualctl_serve(
        tmp_path,
        monkeypatch,
        'security.enforcement = "warn"\n'
        "security.local_access_only = false\n"
        'security.listen_address = "0.0.0.0"\n'
        "security.block_unlisted_outbound = true\n"
        "security.require_mfa = true\n"
        "[approvals]\nenabled = true\n"
        'operations = ["dead_letter_replay", "connection_purge", "config_reload"]\n',
        env="staging",
    )
    assert rc == 0
    assert "[approvals]" not in capsys.readouterr().err


def _stub_protect_key(monkeypatch: pytest.MonkeyPatch) -> dict[str, object]:
    """Stub out real DPAPI and the restricted create; capture the read-grants protect-key asks for."""
    import messagefoundry.secrets_dpapi as dpapi_mod

    captured: dict[str, object] = {}
    monkeypatch.setattr(
        dpapi_mod,
        "protect_key_to_file",
        lambda *a, read_grants=(), **k: captured.update(grants=list(read_grants)),
    )
    return captured


def test_protect_key_asks_for_no_extra_grant_by_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # SYSTEM can always read the key (BACKLOG #44), because the restricted create itself always names
    # SYSTEM and Administrators; tests/test_restricted_file.py pins that. So protect-key adds nothing.
    captured = _stub_protect_key(monkeypatch)
    assert main(["protect-key", "--out", str(tmp_path / "k.dpapi"), "--generate"]) == 0
    assert captured["grants"] == []


def test_protect_key_grants_named_service_account(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # --grant-account adds read for the virtual / gMSA principal the service runs as.
    captured = _stub_protect_key(monkeypatch)
    rc = main(
        [
            "protect-key",
            "--out",
            str(tmp_path / "k.dpapi"),
            "--generate",
            "--grant-account",
            "NT SERVICE\\MessageFoundry",
        ]
    )
    assert rc == 0
    assert captured["grants"] == ["NT SERVICE\\MessageFoundry"]


# --- protect-key exit-2 branches (off-Windows + key-validation) ----------------------------------
#
# CLI-21 buildable slice: these drive the CLI's refusal paths that need neither Windows, real DPAPI,
# nor icacls. The real CryptProtectData round-trip + DACL enforcement stay @windows_only ci-leg tests
# (test_secrets_dpapi.py). Here we assert the CLI fails closed (rc==2) with the operator-facing message.


def test_protect_key_off_windows_refuses_with_windows_only_message(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # --generate mints a valid 32-byte key, so validation passes and control reaches protect_key_to_file;
    # off Windows that raises DpapiUnavailable -> the CLI must refuse (exit 2), not crash.
    import messagefoundry.secrets_dpapi as dpapi_mod

    def _raise(*_a: object, **_k: object) -> None:
        raise dpapi_mod.DpapiUnavailable("DPAPI is Windows-only")

    monkeypatch.setattr(dpapi_mod, "protect_key_to_file", _raise)
    rc = main(["protect-key", "--out", str(tmp_path / "k.dpapi"), "--generate"])
    assert rc == 2
    assert "protect-key is Windows-only" in capsys.readouterr().err


def test_protect_key_rejects_wrong_length_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # A base64 key that decodes to the wrong byte count (16, not 32) is refused before any DPAPI call.
    import base64

    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", base64.b64encode(b"\x00" * 16).decode("ascii"))
    rc = main(["protect-key", "--out", str(tmp_path / "k.dpapi")])
    assert rc == 2
    assert "base64 of 32 bytes" in capsys.readouterr().err


def test_protect_key_rejects_non_base64_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # A non-base64 value fails the decode -> raw="" -> the same 32-byte validation branch refuses it.
    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", "not valid base64!!!")
    rc = main(["protect-key", "--out", str(tmp_path / "k.dpapi")])
    assert rc == 2
    assert "base64 of 32 bytes" in capsys.readouterr().err


def test_protect_key_no_key_to_protect(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # No env key and no --generate: there is nothing to protect, so the CLI refuses.
    monkeypatch.delenv("MEFOR_STORE_ENCRYPTION_KEY", raising=False)
    rc = main(["protect-key", "--out", str(tmp_path / "k.dpapi")])
    assert rc == 2
    assert "no key to protect" in capsys.readouterr().err


# --- L5b off-loopback browser-exposure ladder (ADR 0068 §8) --------------------------------------
#
# The new refusals/warnings EXTEND the existing gates (never weaken — the AC-6 and MFA-at-exposure
# tests above keep passing untouched). create_managed_app + uvicorn are mocked; only the ladder is
# under test.


def _l5b_serve(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, toml: str, env: str = "dev") -> int:
    from messagefoundry.__main__ import main

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", "x" * 44)
    (tmp_path / "messagefoundry.toml").write_text(toml, encoding="utf-8")
    monkeypatch.setattr("messagefoundry.api.create_managed_app", lambda **kw: object())
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)
    return main(["serve", "--config", str(SAMPLES_CONFIG), "--env", env])


def _relocated_public_origin_key() -> str:
    """The operator-facing key the loader ACCEPTS for what `[api].public_origin` used to spell.

    BACKLOG #1026. Read from the relocation map rather than written as a literal: ADR 0118 moved the
    key and the loader REJECTS the old spelling as file or env input, so a refusal naming the old one
    hands an operator a remediation that dies at load. A test hard-coding either spelling would keep
    passing after the NEXT relocation while the message drifted away from it -- silently, which is the
    whole defect. Mirrors the pin in tests/test_api_tls.py for the ASVS 12.1.1 refusal.
    """
    from messagefoundry.config.settings import _RELOCATED_TO_SECURITY

    return _RELOCATED_TO_SECURITY[("api", "public_origin")]


# The anchor for "did THIS refusal fire", and deliberately NOT the key name. The ADR 0143 degrade
# notice names `web_console_public_address` too, so a negative assertion on the key would trip on a
# message that is not a refusal at all -- and one test below asserts that degrade notice IS present.
_UI_TERMINATOR_REFUSAL = "declared TLS terminator requires"


def test_serve_ui_upstream_requires_public_origin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # ADR 0068 §7 (owner-confirmed upgrade-time change): a DECLARED reverse proxy makes the Host
    # header client-forwardable — serve_ui + tls_terminated_upstream REFUSES without public_origin.
    rc = _l5b_serve(
        tmp_path,
        monkeypatch,
        "security.serve_web_console = true\n"
        "security.block_unlisted_outbound = true\n"
        '[api]\ntls_terminated_upstream = true\nplaintext_upstream_hop_acknowledged = true\ntrusted_proxies = ["10.0.0.2"]\n',
    )
    assert rc == 2
    err = capsys.readouterr().err
    assert _UI_TERMINATOR_REFUSAL in err
    # The remediation must name the key the loader accepts, not the relocated spelling.
    assert _relocated_public_origin_key() in err


def test_serve_ui_upstream_with_public_origin_starts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # The refusal's happy path: one config line satisfies it (the error message names it).
    # The /ui ladder is the subject here, so the gates around it are stood down by NAME. The dial
    # goes to warn because a declared terminator under `enforce` dials the ASVS 12.1.1 TLS-floor
    # probe at the origin below, and that probe is a different test's business.
    rc = _l5b_serve(
        tmp_path,
        monkeypatch,
        'security.enforcement = "warn"\n'
        "security.block_unlisted_outbound = true\n"
        "security.allow_unencrypted_phi = true\n"
        "security.allow_unencrypted_phi_under_strict_enforcement = true\n"
        "alerts.security_notifications_required = false\n"
        "security.serve_web_console = true\n"
        'security.web_console_public_address = "https://mefor.example.org"\n'
        '[api]\ntls_terminated_upstream = true\nplaintext_upstream_hop_acknowledged = true\ntrusted_proxies = ["10.0.0.2"]\n',
    )
    assert rc == 0
    assert _UI_TERMINATOR_REFUSAL not in capsys.readouterr().err


def test_serve_ui_http_public_origin_refused_with_declared_tls(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # An http:// public origin contradicts a declared TLS posture (upstream mode here; the
    # in-process-TLS twin shares the same condition via [api].tls_enabled).
    rc = _l5b_serve(
        tmp_path,
        monkeypatch,
        "security.serve_web_console = true\n"
        'security.web_console_public_address = "http://mefor.example.org"\n'
        "security.block_unlisted_outbound = true\n"
        '[api]\ntls_terminated_upstream = true\nplaintext_upstream_hop_acknowledged = true\ntrusted_proxies = ["10.0.0.2"]\n',
    )
    assert rc == 2
    # Anchored on the relocation map, not a literal, for the reason _relocated_public_origin_key
    # gives: #1361 reworded this refusal off the rejected `[api].public_origin` spelling, and a
    # hard-coded key here would have to be chased again at the next relocation.
    assert f"{_relocated_public_origin_key()} is http://" in capsys.readouterr().err


# The anchor for the off-loopback /ui exposure refusal, and the FIRST test to drive it: until BACKLOG
# #1361 the only assertion on this string anywhere was a NEGATIVE one (it must not fire on a loopback
# bind), which is why a remediation that cannot be followed sat in it unnoticed.
_UI_OFFLOOPBACK_REFUSAL = "refusing to serve the browser ops dashboard"

# Reaching that refusal needs BOTH stand-downs, and neither is incidental: the non-loopback bind gate
# ABOVE it refuses first unless insecure_bind_ok (require_encryption_for_remote=false here, since
# _l5b_serve passes no --allow-insecure-bind), and that flag is clamped shut while the dial enforces.
_UI_OFFLOOPBACK_STANDDOWNS = (
    'security.enforcement = "warn"\nsecurity.require_encryption_for_remote = false\n'
)


def test_serve_ui_offloopback_refusal_prescribes_a_config_that_loads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """BACKLOG #1361: DRIVE the prescribed remediation back through the loader; never read it.

    This refusal is the whole reason the #1361 row exists -- a message that hands an operator a config
    key the loader then rejects. It reached HEAD having itself acquired that defect: the reworded text
    said "Set [security].local_access_only=true", and ``_desugar_security`` REFUSES local_access_only
    =true beside a non-loopback listen_address. Reaching this gate BY CONFIG FILE means exactly that
    pair, so the prescribed edit was the one that could not be made.

    "BY CONFIG FILE" IS A REAL NARROWING, NOT THROAT-CLEARING. ``--host`` is merged AFTER
    ``_desugar_security`` (see ``load_settings``), so ``serve --host 0.0.0.0`` reaches this same gate
    from a file that sets neither key -- and there the old prescription did not die at load, it simply
    did nothing. This test drives the FILE route only. The CLI route is
    ``test_serve_ui_offloopback_refusal_names_the_host_flag`` below: since BACKLOG #4636 the message
    names the lever in effect, ``serve --host`` on that route.

    A test that read the message could not have caught it -- the old text named a real, correctly-spelled
    [security] field. Only running the prescribed config finds it.

    WHICH ARM CATCHES A REVERT, stated exactly, because the obvious reading is wrong. Revert the message
    and ONLY arm 1 reds, on its `[security].listen_address in refusal` assertion. Arm 2 builds its own
    config and drives the LOADER, so it proves the old prescription dies at load without ever reading the
    message -- it stays green through a full revert and is evidence about the loader, not a second guard
    on the text. Arm 3 is the same shape for the new prescription. Do not count three guards here.
    """

    def cfg(local_only: str, addr: str) -> str:
        """The two axes under test are the ARGUMENTS, so each arm reads as one edit to one config."""
        return (
            _UI_OFFLOOPBACK_STANDDOWNS + "security.serve_web_console = true\n"
            "security.block_unlisted_outbound = true\n"
            f"security.local_access_only = {local_only}\n"
            f'security.listen_address = "{addr}"\n'
        )

    # 1. The gate fires, and its remediation names listen_address rather than local_access_only.
    assert _l5b_serve(tmp_path, monkeypatch, cfg("false", "0.0.0.0")) == 2
    err = capsys.readouterr().err
    # A default rather than a bare next(): with no match that raises StopIteration, which pytest
    # reports as a bare error and throws away the two assertion messages written to explain it.
    refusal = next(
        (line for line in err.splitlines() if _UI_OFFLOOPBACK_REFUSAL in line),
        "",
    )
    assert refusal, f"the /ui exposure refusal did not fire; stderr was: {err!r}"
    assert "[security].listen_address" in refusal, refusal
    assert "local_access_only" not in refusal, (
        "the refusal prescribes [security].local_access_only, which the loader REFUSES beside the "
        f"non-loopback listen_address that is the only way to reach this gate by FILE: {refusal!r}"
    )
    # BACKLOG #1672: this arm is the warn path, where the engine would serve https on the minted
    # placeholder (ADR 0172), so the hop is not cleartext and the refusal must not say it is.
    assert "without TLS" not in refusal, refusal
    assert "without an operator certificate" in refusal, refusal
    assert "self-signed placeholder" in refusal, refusal

    # 2. The remediation the message used to give, applied to the config that tripped it, dies at
    #    load -- and never reaches the /ui gate to be cleared. Evidence about the LOADER, not a
    #    second reading of the message; see the docstring on which arm catches a revert.
    assert _l5b_serve(tmp_path, monkeypatch, cfg("true", "0.0.0.0")) == 2
    dead_err = capsys.readouterr().err
    assert "is not a loopback address" in dead_err, dead_err
    assert _UI_OFFLOOPBACK_REFUSAL not in dead_err

    # 3. The remediation the message DOES give loads, binds loopback, and clears the gate.
    rc = _l5b_serve(tmp_path, monkeypatch, cfg("false", "127.0.0.1"))
    fixed_err = capsys.readouterr().err
    assert rc == 0, fixed_err
    assert _UI_OFFLOOPBACK_REFUSAL not in fixed_err
    assert "is not a loopback address" not in fixed_err


def test_serve_ui_offloopback_refusal_names_the_host_flag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """BACKLOG #1361 route 2, #4636: off-box by ``serve --host`` from a file that sets no bind key,
    the /ui refusal names the flag, the lever that is in effect, not a listen_address edit alone."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", "x" * 44)
    (tmp_path / "messagefoundry.toml").write_text(
        _UI_OFFLOOPBACK_STANDDOWNS + "security.serve_web_console = true\n"
        "security.block_unlisted_outbound = true\n",
        encoding="utf-8",
    )
    monkeypatch.setattr("messagefoundry.api.create_managed_app", lambda **kw: object())
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)
    argv = ["serve", "--config", str(SAMPLES_CONFIG), "--env", "dev", "--host", "0.0.0.0"]
    assert main(argv) == 2
    refusal = next(
        (ln for ln in capsys.readouterr().err.splitlines() if _UI_OFFLOOPBACK_REFUSAL in ln), ""
    )
    assert "serve --host, which overrides [security].listen_address" in refusal, refusal
    # The remedy the message names, applied: change the flag to loopback, and serve starts.
    argv[-1] = "127.0.0.1"
    rc = main(argv)
    err = capsys.readouterr().err
    assert rc == 0, err
    assert _UI_OFFLOOPBACK_REFUSAL not in err


def test_serve_ui_offloopback_certificate_remedy_starts_with_the_attestation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """BACKLOG #4636: the /ui refusal's certificate remedy names the revocation attestation, because
    off loopback a certificate alone is refused by the API revocation gate. Applied as named, it
    starts; without the attestation it is refused there, which is the control."""
    from tests.test_api_tls import _self_signed

    base = (
        _UI_OFFLOOPBACK_STANDDOWNS + "security.serve_web_console = true\n"
        "security.block_unlisted_outbound = true\n"
        "security.local_access_only = false\n"
        'security.listen_address = "0.0.0.0"\n'
    )
    monkeypatch.delenv("MEFOR_TLS_REVOCATION_ATTESTED", raising=False)
    assert _l5b_serve(tmp_path, monkeypatch, base) == 2
    refusal = next(
        (ln for ln in capsys.readouterr().err.splitlines() if _UI_OFFLOOPBACK_REFUSAL in ln), ""
    )
    from messagefoundry.api.tls import off_loopback_certificate_remedy

    for spelling in (
        "[security].listen_address or serve --host",
        off_loopback_certificate_remedy(),
    ):
        assert spelling in refusal, refusal
    assert "MEFOR_TLS_REVOCATION_ATTESTED=1" in off_loopback_certificate_remedy()

    cert, key = _self_signed(tmp_path)
    fixed = (
        f'{base}api.tls_cert_file = "{cert.as_posix()}"\napi.tls_key_file = "{key.as_posix()}"\n'
    )
    assert _l5b_serve(tmp_path, monkeypatch, fixed) == 2
    assert "in-process TLS on non-loopback" in capsys.readouterr().err
    monkeypatch.setenv("MEFOR_TLS_REVOCATION_ATTESTED", "1")
    rc = _l5b_serve(tmp_path, monkeypatch, fixed)
    err = capsys.readouterr().err
    assert rc == 0, err
    assert _UI_OFFLOOPBACK_REFUSAL not in err


def test_serve_ui_warns_on_undeclared_proxy_signal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # public_origin set on an unprotected loopback instance = the undeclared-proxy heuristic:
    # WARN (HSTS stays off the placeholder, the cookie keeps Secure; BACKLOG #2163) but still start.
    # The undeclared-proxy heuristic is the subject; the gates around it are stood down by name.
    rc = _l5b_serve(
        tmp_path,
        monkeypatch,
        'security.enforcement = "warn"\n'
        "security.block_unlisted_outbound = true\n"
        "security.serve_web_console = true\n"
        'security.web_console_public_address = "https://mefor.example.org"\n',
    )
    assert rc == 0
    err = capsys.readouterr().err
    assert "proxy posture is undeclared" in err
    assert "session cookie carries Secure but HSTS is suppressed" in err


def test_serve_ui_exposed_emits_842_guidance_and_new_ip_advisory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # An exposed console (declared upstream) on a PHI env: the 8.4.2 runbook pointer (info) and
    # the admin_new_ip_step_up advisory (warning). The signal defaults ON since BACKLOG #288, so
    # the advisory fires only on an explicit opt-out; the second serve below is the default arm.
    toml = (
        'security.enforcement = "warn"\n'
        "security.serve_web_console = true\n"
        'security.web_console_public_address = "https://mefor.example.org"\n'
        "security.require_mfa = true\n"
        "security.block_unlisted_outbound = true\n"
    )
    api = '[api]\ntls_terminated_upstream = true\nplaintext_upstream_hop_acknowledged = true\ntrusted_proxies = ["10.0.0.2"]\n'
    rc = _l5b_serve(
        tmp_path, monkeypatch, toml + "auth.admin_new_ip_step_up = false\n" + api, env="staging"
    )
    assert rc == 0
    err = capsys.readouterr().err
    assert "OFF-LOOPBACK-DEPLOYMENT.md (ASVS 8.4.2)" in err
    assert "admin_new_ip_step_up off" in err
    rc = _l5b_serve(tmp_path, monkeypatch, toml + api, env="staging")
    assert rc == 0
    err = capsys.readouterr().err
    assert "OFF-LOOPBACK-DEPLOYMENT.md (ASVS 8.4.2)" in err
    assert "admin_new_ip_step_up off" not in err


def test_serve_ui_declared_proxy_requires_mfa_on_prod_phi(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # PR-B review fix (ADR 0068 §8): the MFA-at-exposure gate keys on the same exposure signal as
    # the ladder — the runbook's RECOMMENDED topology (loopback bind BEHIND a declared proxy) is
    # treated exactly like an off-loopback bind: refuse on production PHI with require_mfa off.
    rc = _l5b_serve(
        tmp_path,
        monkeypatch,
        # require_mfa = false opts out of the BACKLOG #187 secure default so the exposure gate fires.
        """security.serve_web_console = true
security.web_console_public_address = "https://mefor.example.org"
security.require_mfa = false
security.block_unlisted_outbound = true
[api]
tls_terminated_upstream = true
plaintext_upstream_hop_acknowledged = true
trusted_proxies = ["10.0.0.2"]
""",
        env="prod",
    )
    assert rc == 2
    err = capsys.readouterr().err
    assert "declared reverse proxy" in err and "require_mfa off; refusing to start" in err


def test_serve_ui_declared_proxy_warns_mfa_on_staging_phi(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # enforcement=warn reproduces the historical non-production warn tier (parity with the off-loopback
    # bind gate); the security dial is decoupled from the production tier.
    rc = _l5b_serve(
        tmp_path,
        monkeypatch,
        # require_mfa = false opts out of the BACKLOG #187 secure default so the exposure gate fires.
        """security.enforcement = "warn"
security.serve_web_console = true
security.web_console_public_address = "https://mefor.example.org"
security.require_mfa = false
security.block_unlisted_outbound = true
[api]
tls_terminated_upstream = true
plaintext_upstream_hop_acknowledged = true
trusted_proxies = ["10.0.0.2"]
""",
        env="staging",
    )
    assert rc == 0
    err = capsys.readouterr().err
    assert "declared reverse proxy" in err and "single-factor over the network" in err


# --- BACKLOG #326: the exposure predicate must not read the mutated console flag ------------------
#
# `settings.api.serve_ui` is flipped False IN PLACE by both ADR 0143 degrade arms (console wheel
# absent; default-on console meeting an exposed bind) BEFORE the exposure gates read it. Keying
# `admin_exposed` on it therefore made the MFA-at-exposure refusal unreachable on the runbook's
# RECOMMENDED topology — a loopback bind BEHIND a declared reverse proxy with the console left at its
# default — while the ADR 0152 arm two hundred lines later called the very same boot exposed.
#
# These cases pin the corrected keying (`instance_exposed`) from OUTSIDE the engine: by exit code and
# by operator-visible text, never by reading the source. The two arms above already cover an
# EXPLICITLY-enabled console; what was missing was every arm where the console is not explicitly on.
#
# Each later production-PHI gate (bounded retention windows, the security-notification channel, the
# ADR 0152 in-use-data-protection declaration) is pre-satisfied, so exactly one gate decides each case.
_EXPOSURE_PRELUDE = (
    "security.local_access_only = true\n"  # LOOPBACK bind — the whole point of these cases
    "security.block_unlisted_outbound = true\n"
    "security.delete_message_bodies_after_days = 30\n"
    "security.memory_encryption_operator_declared = true\n"
)
_EXPOSURE_TAIL = (
    "[retention]\ndead_letter_days = 30\n"
    '[alerts]\nemail_smtp_host = "smtp.example.org"\nemail_from = "sec@example.org"\n'
    'email_to = ["ops@example.org"]\n'
)
_DECLARED_PROXY = (
    '[api]\ntls_terminated_upstream = true\nplaintext_upstream_hop_acknowledged = true\ntrusted_proxies = ["10.0.0.1"]\n'
    'proxy_intra_service_auth = "network"\nproxy_tls_min_version = "1.2"\n'
)


def test_serve_default_console_declared_proxy_still_requires_mfa_on_prod_phi(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # ARM C — the load-bearing case. Loopback bind behind a DECLARED proxy with [security].
    # serve_web_console left at its DEFAULT: the ADR 0143 auto-degrade clears serve_ui, so the old
    # `admin_exposed = not is_loopback or ui_exposed` was False and this production PHI instance
    # started with single-factor admin on the network. It must refuse.
    rc = _l5b_serve(
        tmp_path,
        monkeypatch,
        # require_mfa = false opts out of the BACKLOG #187 secure default so the exposure gate fires.
        _EXPOSURE_PRELUDE + "security.require_mfa = false\n" + _EXPOSURE_TAIL + _DECLARED_PROXY,
        env="prod",
    )
    assert rc == 2
    err = capsys.readouterr().err
    assert "require_mfa off; refusing to start" in err
    assert "declared reverse proxy" in err


def test_serve_console_explicitly_disabled_still_requires_mfa_on_prod_phi(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # ARM D — an operator who EXPLICITLY turns the console off is in the identical exposure posture:
    # the single-factor admin surface is the JSON API, which is served either way. Keying on the
    # console flag made "I disabled the browser console" silently disable an MFA refusal too.
    rc = _l5b_serve(
        tmp_path,
        monkeypatch,
        _EXPOSURE_PRELUDE
        + "security.require_mfa = false\nsecurity.serve_web_console = false\n"
        + _EXPOSURE_TAIL
        + _DECLARED_PROXY,
        env="prod",
    )
    assert rc == 2
    err = capsys.readouterr().err
    assert "require_mfa off; refusing to start" in err


def test_serve_default_console_declared_proxy_warns_dual_control_on_phi(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # The #189 dual-control arm reads the SAME `admin_exposed`, so it degraded with the same flag.
    # require_mfa on pre-clears the sec-mfa-on gate, leaving only the approvals posture under test.
    rc = _l5b_serve(
        tmp_path,
        monkeypatch,
        'security.enforcement = "warn"\n'
        + _EXPOSURE_PRELUDE
        + "security.require_mfa = true\n"
        + _EXPOSURE_TAIL
        + _DECLARED_PROXY,
        env="prod",
    )
    assert rc == 0
    err = capsys.readouterr().err
    assert "[approvals].enabled off" in err and "single caller's authority" in err


def test_exposure_desc_names_the_proxy_not_the_console(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # The refusal has to name a trigger the operator can act on. It used to read "([api].serve_ui +
    # tls_terminated_upstream)" — grammatical, and false for every arm the fix newly catches, because
    # serve_ui is False by the time the message is built. Pinned by BEHAVIOUR (the emitted text), not
    # by a comment: on arm C the whole serve emits no other `serve_ui`, measured at HEAD.
    rc = _l5b_serve(
        tmp_path,
        monkeypatch,
        _EXPOSURE_PRELUDE + "security.require_mfa = false\n" + _EXPOSURE_TAIL + _DECLARED_PROXY,
        env="prod",
    )
    assert rc == 2
    err = capsys.readouterr().err
    assert "serve_ui" not in err, (
        "the exposure description names [api].serve_ui as the trigger, but serve_ui is False on every "
        "arm this refusal newly catches — the operator would go looking for a flag that is already off"
    )
    assert "tls_terminated_upstream" in err


def test_plain_loopback_is_not_instance_exposed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # The byte-identity guard the re-key must not break, and the pin on the NARROW predicate. A plain
    # loopback bind with no proxy declared or trusted is not exposed (vault BACKLOG #2251 counts a
    # set trusted_proxies, which this case does not set), so neither the MFA refusal nor the #189
    # dual-control advisory may fire — even on a production PHI instance with both knobs off. This is
    # why `console_exposed` (which also counts a bare `public_origin`) was NOT reused here: nothing has
    # been declared in that case, so exposure is an INFERENCE, and an inference must not refuse. It
    # must not be silent either — test_undeclared_proxy_warns_about_single_factor_admin covers that
    # half. This case sets no `public_origin`, so it exercises neither arm: it is the floor, where the
    # correct output is nothing at all.
    rc = _l5b_serve(
        tmp_path,
        monkeypatch,
        _EXPOSURE_PRELUDE + "security.require_mfa = false\n" + _EXPOSURE_TAIL,
        env="prod",
    )
    assert rc == 0
    err = capsys.readouterr().err
    assert "require_mfa off" not in err
    assert "approvals" not in err


# --- vault BACKLOG #2251: a loopback bind that trusts a proxy is exposed ----------------------------
#
# `instance_exposed` used to read `not is_loopback or tls_terminated_upstream`, so a loopback bind
# naming only [api].trusted_proxies counted as unexposed. The settings model admits that shape only
# with an operator certificate (a proxy re-encrypting to the engine, BACKLOG #2055), and the proxy
# puts the admin API on the network exactly as a terminator does. Each case below starts with rc 0
# and no exposure output when the old predicate is swapped back in.
_TRUSTED_PROXY_EXPOSURE_DESC = (
    "admin interface reached through a declared reverse proxy ([api].trusted_proxies)"
)
# The words the MFA warning and the dual-control warning share on that shape, up to the setting each
# one names. A test must match past this point to say which of the two it saw (vault BACKLOG #3102).
_TRUSTED_PROXY_WARNING_OPENING = (
    f"warning: {_TRUSTED_PROXY_EXPOSURE_DESC} in a PHI-carrying environment ('prod') with"
)


def _trusted_proxy_only_api(tmp_path: Path) -> str:
    """[api] for a loopback bind that trusts a proxy and serves an operator certificate, with no
    declared terminator."""
    from tests.test_api_tls import _self_signed

    cert, key = _self_signed(tmp_path)
    return (
        '[api]\ntrusted_proxies = ["10.0.0.1"]\n'
        f'tls_cert_file = "{cert.as_posix()}"\ntls_key_file = "{key.as_posix()}"\n'
    )


def test_trusted_proxies_only_loopback_requires_mfa_on_prod_phi(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    rc = _l5b_serve(
        tmp_path,
        monkeypatch,
        _EXPOSURE_PRELUDE
        + "security.require_mfa = false\n"
        + _EXPOSURE_TAIL
        + _trusted_proxy_only_api(tmp_path),
        env="prod",
    )
    assert rc == 2
    err = capsys.readouterr().err
    assert "require_mfa off; refusing to start" in err
    # The refusal names the field the operator set, not a terminator this config never declared.
    assert f"error: {_TRUSTED_PROXY_EXPOSURE_DESC} on a production PHI instance" in err


def test_trusted_proxies_only_loopback_warns_mfa_and_not_undeclared_proxy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Under warn the MFA arm warns and names the field. With a public origin set too, the
    # undeclared-proxy warning must stay quiet: the proxy IS declared, and the MFA arm now sees it.
    rc = _l5b_serve(
        tmp_path,
        monkeypatch,
        'security.enforcement = "warn"\n'
        + _EXPOSURE_PRELUDE
        + "security.require_mfa = false\n"
        + 'security.web_console_public_address = "https://mefor.example.org"\n'
        + _EXPOSURE_TAIL
        + _trusted_proxy_only_api(tmp_path),
        env="prod",
    )
    assert rc == 0
    err = capsys.readouterr().err
    # One unbroken string, from the MFA warning alone (vault BACKLOG #3102). The dual-control warning
    # opens with the same words, and it prints here too because approvals are off. A match on the
    # shared opening passes on that warning, so it never showed which field the MFA warning named.
    # The next test is the control: it sees the look-alike print with this string absent.
    assert f"{_TRUSTED_PROXY_WARNING_OPENING} [security].require_mfa off" in err
    assert "is set with no declared TLS terminator" not in err


def test_trusted_proxies_only_loopback_warns_dual_control(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # require_mfa on clears the MFA gate, so the #189 dual-control advisory is the only exposure arm.
    rc = _l5b_serve(
        tmp_path,
        monkeypatch,
        'security.enforcement = "warn"\n'
        + _EXPOSURE_PRELUDE
        + "security.require_mfa = true\n"
        + _EXPOSURE_TAIL
        + _trusted_proxy_only_api(tmp_path),
        env="prod",
    )
    assert rc == 0
    err = capsys.readouterr().err
    assert f"{_TRUSTED_PROXY_WARNING_OPENING} [approvals].enabled off" in err
    # The MFA warning opens with the same words. It must stay quiet here, with require_mfa on.
    assert f"{_TRUSTED_PROXY_WARNING_OPENING} [security].require_mfa off" not in err


def test_trusted_proxies_only_loopback_meets_the_memory_declaration_opt_in(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # The ADR 0152 arm reads the same `instance_exposed`, so its opt-in refusal covers this shape too.
    # The prelude's memory declaration is dropped and the opt-in set; nothing else refuses first.
    prelude = _EXPOSURE_PRELUDE.replace("security.memory_encryption_operator_declared = true\n", "")
    assert prelude != _EXPOSURE_PRELUDE
    # Vault BACKLOG #3538: under `enforce` this shape now meets the ASVS 12.1.1 probe before the
    # ADR 0152 arm. It gets the public address the probe dials, and the probe is stubbed to pass, so
    # the ADR 0152 arm is still the one that refuses.
    monkeypatch.setattr(
        "messagefoundry.config.tls_probe.probe_tls_floor", lambda origin: _PassingProbe()
    )
    rc = _l5b_serve(
        tmp_path,
        monkeypatch,
        prelude
        + "security.require_mfa = true\n"
        + "security.require_memory_encryption_declaration = true\n"
        + 'security.web_console_public_address = "https://mefor.example.org"\n'
        + "approvals.enabled = true\n"
        + _EXPOSURE_TAIL
        + _trusted_proxy_only_api(tmp_path),
        env="prod",
    )
    assert rc == 2
    err = capsys.readouterr().err
    assert "this EXPOSED production PHI instance" in err
    assert "ASVS 11.7.1" in err


# --- vault BACKLOG #3102: the exposure description reads the exposure predicate ---------------------
#
# `exposure_desc` used to work the exposure rule out a second time, beside `instance_exposed`. The two
# agreed, but only because someone kept them in step by hand. `_exposure_description` now takes
# `_serve`'s own `instance_exposed`, and its branches only choose which field to name.


@pytest.mark.parametrize(
    ("api", "expected"),
    [
        ({}, ""),
        ({"host": "0.0.0.0"}, "API bound to non-loopback host '0.0.0.0'"),
        (
            {"tls_terminated_upstream": True, "trusted_proxies": ["10.0.0.1"]},
            "admin interface reached through a declared reverse proxy "
            "([api].tls_terminated_upstream)",
        ),
        (
            {"trusted_proxies": ["10.0.0.1"], "tls_cert_file": "operator-cert.pem"},
            _TRUSTED_PROXY_EXPOSURE_DESC,
        ),
        (
            # An off-loopback bind wins over a proxy: the bind is the field the operator set first.
            {
                "host": "0.0.0.0",
                "tls_terminated_upstream": True,
                "trusted_proxies": ["10.0.0.1"],
            },
            "API bound to non-loopback host '0.0.0.0'",
        ),
    ],
)
def test_exposure_description_names_the_field_the_operator_set(
    api: dict[str, object], expected: str
) -> None:
    from messagefoundry.__main__ import _exposure_description
    from messagefoundry.config.settings import ApiSettings, ServiceSettings

    settings = ServiceSettings(api=ApiSettings.model_validate(api))
    # `exposed` is passed the way `_serve` passes it: its own `instance_exposed`.
    exposed = not settings.api.host_is_browser_origin
    assert _exposure_description(settings, exposed=exposed) == expected
    # Empty exactly when the instance is not exposed.
    assert bool(expected) is exposed


def test_exposure_description_follows_the_flag_not_its_own_reading() -> None:
    # Two calls where the flag disagrees with the fields, which `_serve` never makes. They show
    # which of the two the function reads. Worked out by hand again, both come out wrong.
    from messagefoundry.__main__ import _exposure_description
    from messagefoundry.config.settings import ApiSettings, ServiceSettings

    proxied = ServiceSettings(
        api=ApiSettings(trusted_proxies=["10.0.0.1"], tls_cert_file="operator-cert.pem")
    )
    # Not exposed by the flag, with a proxy field set: no description.
    assert _exposure_description(proxied, exposed=False) == ""
    # Exposed by the flag through a term this function does not name yet: still a description, and
    # one that blames none of the three fields it does know.
    unnamed = _exposure_description(ServiceSettings(), exposed=True)
    assert unnamed
    assert "[api]." not in unnamed
    assert "non-loopback" not in unnamed


def test_undeclared_proxy_warns_about_single_factor_admin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The residual the narrow predicate leaves open must be WARNED about, not merely documented.

    `instance_exposed` deliberately excludes a set `public_origin` with no declared terminator, and
    the operator docs say that case "still only warns". Measured while this arm was written, it did
    not: the only other candidate is the ADR 0068 §8 undeclared-proxy heuristic, which (a) is about
    the /ui session cookie and HSTS and says nothing about admin factors, and (b) is gated on
    `settings.api.serve_ui`, which the ADR 0143 auto-degrade clears in place for exactly this input —
    a DEFAULT-on console plus a set `public_origin`. So on the commonest shape of this posture the
    startup said nothing whatever about single-factor admin, and a compensating control cited in four
    operator docs did not exist (CLAUDE.md §11: a compensating control must not rest on a false
    premise).

    Both halves are asserted: the new warning is present, and the §8 heuristic is NOT — which is what
    makes this arm load-bearing rather than duplicative.
    """
    rc = _l5b_serve(
        tmp_path,
        monkeypatch,
        _EXPOSURE_PRELUDE
        + "security.require_mfa = false\n"
        + 'security.web_console_public_address = "https://mefor.example.org"\n'
        + _EXPOSURE_TAIL,
        env="prod",
    )
    assert rc == 0, "an UNDECLARED proxy is an inference — it must warn, never refuse"
    err = capsys.readouterr().err
    assert "UNDECLARED reverse proxy" in err and "single-factor over the network" in err
    # Vault BACKLOG #2798: the accounts this frees are the un-enrolled ones, not a scope the gate
    # does not read with require_mfa off. RED on the "every account in require_mfa_scope" wording.
    assert (
        "every account with no second factor enrolled is single-factor over the network, and the "
        "MFA-at-exposure refusal cannot see it" in err
    )
    # Vault BACKLOG #3102: the remedy names both ways to declare a proxy. It named only the
    # terminator, and a re-encrypting proxy named in [api].trusted_proxies counts as exposed too
    # (the test_trusted_proxies_only_* cases above drive that shape).
    assert "naming the proxy in [api].trusted_proxies" in err
    assert "[api].tls_terminated_upstream=true if it terminates TLS" in err
    assert "[api].tls_cert_file if it re-encrypts" in err
    # Declaring the proxy is not a way round MFA: it is what makes the refusal apply.
    assert "the MFA-at-exposure gate then applies" in err
    assert "proxy posture is undeclared" not in err, (
        "the ADR 0068 §8 heuristic fired after all — re-check whether this arm is still needed, and "
        "correct the docs either way"
    )


# --- ADR 0143: the browser console is ON by default (loopback secure-context) ---------------------


def test_serve_ui_default_on_loopback_mounts_ui(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # ADR 0143: a BARE loopback serve (no [security]) mounts /ui by DEFAULT and no exposure gate
    # refuses. create_managed_app is captured so we can assert the console is on (serve_ui=True) and
    # the loopback secure-context signal (loopback=True) threads through to the app.
    captured: dict[str, object] = {}
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", "x" * 44)
    # GIVEN 1 (ADR 0148): declare synthetic so the bare loopback serve stays quiet on the PHI gates and
    # only the ADR 0143 default-on console behavior is under test.
    (tmp_path / "messagefoundry.toml").write_text(
        "security.block_unlisted_outbound = true\n"
        "security.allow_unencrypted_phi = true\n"
        "security.allow_unencrypted_phi_under_strict_enforcement = true\n"
        "alerts.security_notifications_required = false\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(
        "messagefoundry.api.create_managed_app", lambda **kw: captured.update(kw) or object()
    )
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)
    rc = main(["serve", "--config", str(SAMPLES_CONFIG), "--env", "dev"])
    assert rc == 0
    assert captured["serve_ui"] is True  # console mounted by default (ADR 0143)
    assert (
        captured["loopback"] is True
    )  # loopback secure-context signal threaded (http://127.0.0.1)
    # no /ui exposure-gate refusal on the loopback default
    assert "refusing to serve the browser ops dashboard" not in capsys.readouterr().err


def _bare_loopback_serve(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> int:
    """A bare loopback `serve` — the shipped default, with uvicorn and the app build stubbed out."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", "x" * 44)
    (tmp_path / "messagefoundry.toml").write_text(
        "security.block_unlisted_outbound = true\n"
        "security.allow_unencrypted_phi = true\n"
        "security.allow_unencrypted_phi_under_strict_enforcement = true\n"
        "alerts.security_notifications_required = false\n",
        encoding="utf-8",
    )
    monkeypatch.setattr("messagefoundry.api.create_managed_app", lambda **kw: object())
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)
    return main(["serve", "--config", str(SAMPLES_CONFIG), "--env", "dev"])


def test_browser_hardening_opt_out_is_reported_at_start(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """BACKLOG #1118: setting the opt-out must SAY so at start, naming what reverts.

    The predicate was read only from `_auth.py` and `_security.py`, both per-request, so an operator
    who set this env — or inherited it from a service environment — got a quietly weaker console with
    no signal anywhere. Since ADR 0172 made the engine always serve TLS this is the only remaining
    way a default deployment loses the `__Host-` binding, which is what makes the silence worth
    fixing. The message must name the env, the two cookie names it falls back TO, and the fact that
    Secure is not downgraded, because an operator who reads only "hardening off" cannot tell which of
    those three things happened.

    BACKLOG #1117 (owner ruling 2026-09-05) moved the fallback: the opt-out drops `__Host-` only, so
    the names it reverts to are the `__Secure-` twins rather than the bare ones. A report still
    naming `mf_session / mf_oidc_flow` would send an operator looking for a cookie the browser is
    not holding.
    """
    monkeypatch.setenv("MEFOR_WEBCONSOLE_DISABLE_BROWSER_HARDENING", "1")
    assert _bare_loopback_serve(tmp_path, monkeypatch) == 0
    err = capsys.readouterr().err
    assert "MEFOR_WEBCONSOLE_DISABLE_BROWSER_HARDENING is set" in err
    assert (
        "__Secure-mf_session" in err and "__Secure-mf_oidc_flow" in err
    )  # the names it reverts TO
    assert "__Host-" in err  # what is lost
    assert "Secure is still set over https" in err  # what is NOT lost, and what keeps the fallback


def test_browser_hardening_default_reports_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Positive control for the arm above: on the shipped default the warning must be ABSENT.

    Without this, a warning that fired unconditionally would pass the test above while telling every
    operator their console is weakened. `delenv(raising=False)` because the arm keys on the env being
    absent, and a leaked value from another test would make this pass for the wrong reason.
    """
    monkeypatch.delenv("MEFOR_WEBCONSOLE_DISABLE_BROWSER_HARDENING", raising=False)
    assert _bare_loopback_serve(tmp_path, monkeypatch) == 0
    assert "MEFOR_WEBCONSOLE_DISABLE_BROWSER_HARDENING" not in capsys.readouterr().err


def test_serve_web_console_explicit_offloopback_still_refuses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # ADR 0143: the off-loopback /ui refusals are UNCHANGED for an EXPLICITLY-enabled console — an
    # explicit serve_web_console=true behind a declared upstream proxy with no public_origin STILL
    # refuses (the console stays opt-in + TLS-gated off-box).
    rc = _l5b_serve(
        tmp_path,
        monkeypatch,
        "security.serve_web_console = true\n"
        "security.block_unlisted_outbound = true\n"
        '[api]\ntls_terminated_upstream = true\nplaintext_upstream_hop_acknowledged = true\ntrusted_proxies = ["10.0.0.2"]\n',
    )
    assert rc == 2
    err = capsys.readouterr().err
    assert _UI_TERMINATOR_REFUSAL in err
    # The remediation must name the key the loader accepts, not the relocated spelling.
    assert _relocated_public_origin_key() in err


def test_serve_ui_default_on_offloopback_degrades_json_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # ADR 0143: the console defaults ON for LOOPBACK binds only. A DEFAULT-on (not explicitly requested)
    # console on an off-loopback bind AUTO-DEGRADES to JSON-only rather than tripping the /ui exposure
    # refusal — so a previously-working off-loopback JSON serve is not turned into a start failure.
    # The dial is at warn: a declared terminator under `enforce` refuses without an external origin,
    # and since BACKLOG #1279 no declaration exempts a dev box from that. The /ui degrade is the
    # subject here, so the gate around it is stood down by name rather than by a data label.
    rc = _l5b_serve(
        tmp_path,
        monkeypatch,
        'security.enforcement = "warn"\n'
        "security.block_unlisted_outbound = true\n"
        '[api]\ntls_terminated_upstream = true\nplaintext_upstream_hop_acknowledged = true\ntrusted_proxies = ["10.0.0.2"]\n',
    )
    assert rc == 0
    err = capsys.readouterr().err
    assert "on by default (ADR 0143) for LOCAL loopback binds only" in err
    assert _UI_TERMINATOR_REFUSAL not in err  # the /ui refusal did NOT fire


def test_serve_ui_default_on_public_origin_degrades_json_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # ADR 0143: the `public_origin` branch of console_exposed also auto-degrades a DEFAULT-on console to
    # JSON-only (pins the second OR-branch, not just tls_terminated_upstream). A set
    # web_console_public_address with no explicit serve_web_console must NOT trip the /ui exposure refusal.
    # GIVEN 1 (ADR 0148): declare synthetic so the PHI retention/notify gates stay quiet.
    rc = _l5b_serve(
        tmp_path,
        monkeypatch,
        "security.block_unlisted_outbound = true\n"
        "security.allow_unencrypted_phi = true\n"
        "security.allow_unencrypted_phi_under_strict_enforcement = true\n"
        "alerts.security_notifications_required = false\n"
        'security.web_console_public_address = "https://ops.example.com"\n',
    )
    assert rc == 0
    err = capsys.readouterr().err
    assert "on by default (ADR 0143) for LOCAL loopback binds only" in err


# --- #186a secure-by-default data retention (bounded PHI-body windows) ----------------------------


def test_serve_auto_bounds_an_unset_body_window_in_prod(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """UNSET now DEFAULTS to 30 on the enforce dial rather than refusing (owner ruling 2026-07-30).

    This test previously asserted rc == 2 for exactly this config. The change is deliberate and the
    trade is real: a production PHI instance with an unset window used to refuse to start, which forced
    an operator to choose a number; it now starts bounded at 30. What survives is the fail-closed path
    for an EXPLICIT 0 — see the refusal test below, which is the other half of this pair.

    Mutation: drop the auto-bound block — reds, because rc becomes 2 and the window stays 0.
    """
    rc, captured = _run_secure_serve(
        tmp_path,
        monkeypatch,
        "security.block_unlisted_outbound = true\n[retention]\ndead_letter_days = 30\n"
        + _SECURE_ALERTS,
    )
    assert rc == 0
    assert captured["retention_settings"].messages_days == 30  # type: ignore[attr-defined]
    err = capsys.readouterr().err
    assert "[security].delete_message_bodies_after_days" in err and "defaulted ON (30 days)" in err


def test_serve_refuses_an_explicitly_disabled_body_window_in_prod(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """An EXPLICIT 0 still refuses — the fail-closed path the auto-bound narrows but does not remove.

    This is the half of the posture that must not regress: "unbounded by accident" is still prevented,
    because typing 0 is a deliberate act and is still refused unless the audited opt-out is set.

    Mutation: treat an explicit 0 as unset (drop `model_fields_set`) — reds, because the window is
    silently defaulted to 30 and rc becomes 0.
    """
    rc, _ = _run_secure_serve(
        tmp_path,
        monkeypatch,
        "security.block_unlisted_outbound = true\nsecurity.delete_message_bodies_after_days = 0\n"
        "[retention]\ndead_letter_days = 30\n" + _SECURE_ALERTS,
    )
    assert rc == 2
    err = capsys.readouterr().err
    assert "[security].delete_message_bodies_after_days" in err and "refusing to start" in err


def test_serve_refuses_unbounded_dead_letter_retention_in_prod(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # The dead-letter body window is its OWN PHI-at-rest window (a dead-lettered message stays
    # replayable, i.e. full PHI, until dead_letter_days purges it): messages_days bounded but
    # dead_letter_days unbounded STILL refuses — closes the previously-unbounded dead-letter gap.
    rc, _ = _run_secure_serve(
        tmp_path,
        monkeypatch,
        "security.block_unlisted_outbound = true\nsecurity.delete_message_bodies_after_days = 30\n"
        "[retention]\ndead_letter_days = 0\n" + _SECURE_ALERTS,
    )
    assert rc == 2
    err = capsys.readouterr().err
    assert "[retention].dead_letter_days" in err and "refusing to start" in err


def test_serve_retention_auto_bounds_in_staging(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # WP243 (#243, ASVS 14.2.7): non-production PHI (staging) with no [retention] windows now AUTO-BOUNDS
    # each unset window to 30 days (secure-by-default) instead of merely warning — and never refuses.
    # This test NEEDS the warn-only line, so it undoes the module's bounded_warn_only_retention
    # fixture (BACKLOG #1967); with those tiers bounded the line never prints and the two
    # `not in warn_line` assertions below would pass on an empty string.
    for name in RETENTION_WINDOWS_ENV:
        monkeypatch.delenv(name, raising=False)
    rc, captured = _run_secure_serve(
        tmp_path,
        monkeypatch,
        # enforcement=warn reproduces the non-production dial: unset windows AUTO-BOUND (not refuse).
        'security.enforcement = "warn"\nsecurity.block_unlisted_outbound = true\n'
        + _SECURE_ALERTS,  # no [retention] windows
        env="staging",
    )
    assert rc == 0
    retention = captured["retention_settings"]
    assert retention.messages_days == 30 and retention.dead_letter_days == 30  # type: ignore[attr-defined]
    err = capsys.readouterr().err
    assert "defaulted ON (30 days)" in err
    # The AUTO-BOUNDED windows must not appear in the warn-only line — that is what "auto-bound rather
    # than merely warn" means. This used to assert the phrase was absent ENTIRELY, which worked only
    # while the classification held nothing but auto-bounded windows; state_max_age_days and
    # search_preset_days now legitimately warn, so the narrow assertion is the one that keeps testing
    # the original intent instead of the coincidence.
    warn_line = next((ln for ln in err.splitlines() if "accumulate without bound" in ln), "")
    assert "[retention].state_max_age_days" in warn_line, err  # the line exists, so the rest bites
    assert "[security].delete_message_bodies_after_days" not in warn_line, warn_line
    assert "[retention].dead_letter_days" not in warn_line, warn_line
    assert "refusing to start" not in err


def test_serve_auto_bounds_retention_on_loopback_phi(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # WP243 (#243, ASVS 14.2.7): a declared-PHI loopback instance ([ai].data_class=phi on a dev-named
    # box) with no [retention] windows auto-bounds both PHI-body windows to 30 days.
    rc, captured = _run_secure_serve(
        tmp_path,
        monkeypatch,
        'security.enforcement = "warn"\nsecurity.block_unlisted_outbound = true\n' + _SECURE_ALERTS,
        env="dev",
    )
    assert rc == 0
    retention = captured["retention_settings"]
    assert retention.messages_days == 30 and retention.dead_letter_days == 30  # type: ignore[attr-defined]
    assert "defaulted ON (30 days)" in capsys.readouterr().err


def test_serve_retention_respects_explicit_zero_in_staging(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # TRAP-C: an EXPLICIT 0 window on non-prod PHI is respected (model_fields_set), NOT auto-bounded —
    # it stays 0 and the instance warns about the deliberately-unbounded window rather than defaulting it.
    rc, captured = _run_secure_serve(
        tmp_path,
        monkeypatch,
        'security.enforcement = "warn"\nsecurity.block_unlisted_outbound = true\n'
        "security.delete_message_bodies_after_days = 0\n"
        "[retention]\ndead_letter_days = 30\n" + _SECURE_ALERTS,
        env="staging",
    )
    assert rc == 0
    retention = captured["retention_settings"]
    assert retention.messages_days == 0  # type: ignore[attr-defined]  # explicit 0 respected, not bumped
    assert retention.dead_letter_days == 30  # type: ignore[attr-defined]
    assert "PHI message bodies accumulate without bound" in capsys.readouterr().err


def test_serve_retention_auto_bounds_on_dev_too(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # THE INVERSE OF THE TEST THIS REPLACES (BACKLOG #1279). No instance is exempt from the
    # retention gate any more, so a non-production dev box takes the secure-by-default treatment
    # its staging sibling always took: each UNSET PHI-body window is auto-bounded to 30 days
    # rather than left unbounded. It still starts -- the auto-bound is a default, not a refusal.
    rc, _ = _run_secure_serve(
        tmp_path,
        monkeypatch,
        "security.block_unlisted_outbound = true\n"
        "security.allow_unencrypted_phi = true\n"
        "security.allow_unencrypted_phi_under_strict_enforcement = true\n"
        "alerts.security_notifications_required = false\n",
        env="dev",
        key=False,
    )
    assert rc == 0


def test_serve_allow_unbounded_phi_override_starts_in_prod(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # The explicit, audited opt-out: [security].allow_keeping_phi_indefinitely=true downgrades the prod refusal
    # to a loud warning and starts (keep-forever retention accepted in writing).
    rc, _ = _run_secure_serve(
        tmp_path,
        monkeypatch,
        "security.block_unlisted_outbound = true\nsecurity.allow_keeping_phi_indefinitely = true\n"
        + _SECURE_ALERTS,
    )
    assert rc == 0
    err = capsys.readouterr().err
    assert (
        "allow_keeping_phi_indefinitely=true" in err
        and "retains PHI message bodies indefinitely" in err
    )


# --- #186c egress deny-by-default effective flip (production PHI) ---------------------------------


def test_serve_egress_deny_by_default_flips_on_prod(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # A production PHI instance that left [egress].deny_by_default unset gets it flipped ON (effective),
    # and the exact settings.egress object (deny_by_default=True) is threaded into create_managed_app,
    # so the wiring_runner enforcement sees the fail-closed posture. An allowlist is set so the
    # all-or-nothing open-egress gate above stays silent and only the flip is exercised.
    rc, captured = _run_secure_serve(
        tmp_path,
        monkeypatch,
        _SECURE_RETENTION + '[egress]\nallowed_mllp = ["10.0.0.5"]\n' + _SECURE_ALERTS,
    )
    assert rc == 0
    assert captured["egress_settings"].deny_by_default is True  # type: ignore[attr-defined]
    assert (
        "block_unlisted_outbound defaulted ON for a production PHI instance"
        in capsys.readouterr().err
    )


def test_serve_egress_explicit_deny_false_warns_in_prod(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # The explicit, audited opt-out: [security].block_unlisted_outbound=false on a production PHI instance keeps
    # the allow-any posture (NOT flipped) and emits a loud warning.
    rc, captured = _run_secure_serve(
        tmp_path,
        monkeypatch,
        "security.block_unlisted_outbound = false\n"
        + _SECURE_RETENTION
        + '[egress]\nallowed_mllp = ["10.0.0.5"]\n'
        + _SECURE_ALERTS,
    )
    assert rc == 0
    assert captured["egress_settings"].deny_by_default is False  # type: ignore[attr-defined]
    assert "block_unlisted_outbound=false on a production PHI instance" in capsys.readouterr().err


def test_serve_egress_flip_fires_in_staging_phi(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # WP243 (#243, ASVS 13.2.4/13.2.5): the deny-by-default effective flip now fires on ANY PHI
    # instance, not just production — a staging PHI instance with the field unset gets deny_by_default
    # flipped ON (the notice reads "PHI instance", not "production PHI instance", off production).
    rc, captured = _run_secure_serve(
        tmp_path,
        monkeypatch,
        _SECURE_RETENTION + '[egress]\nallowed_mllp = ["10.0.0.5"]\n' + _SECURE_ALERTS,
        env="staging",
    )
    assert rc == 0
    assert captured["egress_settings"].deny_by_default is True  # type: ignore[attr-defined]
    err = capsys.readouterr().err
    assert "block_unlisted_outbound defaulted ON for a PHI instance" in err
    assert "production PHI instance" not in err


def test_serve_auto_denies_egress_on_loopback_phi(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # WP243 (#243): a declared-PHI loopback instance (a dev-named box that sets [ai].data_class=phi)
    # with no [egress] section still gets deny_by_default flipped ON — the flip keys on DECLARED PHI,
    # not the built-in env name. (Open egress also warns on the non-prod instance; the flip closes it.)
    rc, captured = _run_secure_serve(
        tmp_path,
        monkeypatch,
        'security.enforcement = "warn"\n' + _SECURE_RETENTION + _SECURE_ALERTS,
        env="dev",
    )
    assert rc == 0
    assert captured["egress_settings"].deny_by_default is True  # type: ignore[attr-defined]
    assert "block_unlisted_outbound defaulted ON for a PHI instance" in capsys.readouterr().err


def test_serve_egress_flip_respects_an_explicit_opt_out_on_dev(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # This test used to prove the WP243 flip SKIPPED a synthetic dev box. BACKLOG #1279 removed the
    # data class, so nothing is skipped by classification -- and what it now pins is the property
    # that still matters and is easy to lose: an EXPLICIT `block_unlisted_outbound = false` is
    # respected rather than overridden by the flip. The audited opt-out is the only way to the
    # allow-any posture now, and it is reported as a loosening.
    rc, captured = _run_secure_serve(
        tmp_path,
        monkeypatch,
        "security.allow_unencrypted_phi = true\n"
        "security.allow_unencrypted_phi_under_strict_enforcement = true\n"
        "alerts.security_notifications_required = false\n"
        'security.block_unlisted_outbound = false\n[egress]\nallowed_mllp = ["10.0.0.5"]\n',
        env="dev",
        key=False,
    )
    assert rc == 0
    assert captured["egress_settings"].deny_by_default is False  # type: ignore[attr-defined]
    # The flip did not run (it is presence-gated on the explicit value), and the opt-out is
    # AUDITED -- the flip's own notice is absent, the deliberate choice is not.
    #
    # The absence check names the FULL notice, not the phrase "defaulted ON". Since BACKLOG #1279 the
    # retention auto-bound reaches every instance and its notice contains that phrase too, so the
    # short form would be matching a different gate's output -- passing or failing for reasons that
    # have nothing to do with egress (SDS-3.8).
    captured_out = capsys.readouterr()
    assert "[security].block_unlisted_outbound defaulted ON" not in captured_out.err
    assert "block_unlisted_outbound" in captured_out.err + captured_out.out


# --- #188 out-of-band security-notification channel effective by default -------------------------


def test_serve_refuses_no_security_notify_channel_in_prod(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # A production PHI instance with no out-of-band security-notification channel (no SMTP) refuses:
    # account-security events would have only the pull-only feed. Egress + retention pre-satisfied so
    # only the notify gate decides.
    rc, _ = _run_secure_serve(
        tmp_path,
        monkeypatch,
        "security.block_unlisted_outbound = true\n" + _SECURE_RETENTION,  # no [alerts] SMTP
    )
    assert rc == 2
    err = capsys.readouterr().err
    assert "no out-of-band security-notification channel" in err and "refusing to start" in err


def test_serve_refuses_when_notify_security_events_off_in_prod(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # The gate reads the [auth].notify_security_events kill-switch too: SMTP configured but the switch
    # OFF builds no notifier (api/app.py needs BOTH), so it is treated as an absent channel and refuses.
    rc, _ = _run_secure_serve(
        tmp_path,
        monkeypatch,
        "security.block_unlisted_outbound = true\n"
        + _SECURE_RETENTION
        + _SECURE_ALERTS
        + "[auth]\nnotify_security_events = false\n",
    )
    assert rc == 2
    err = capsys.readouterr().err
    assert "no out-of-band security-notification channel" in err and "refusing to start" in err


def test_serve_notify_warns_not_refuses_in_staging(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # enforcement=warn reproduces the non-production dial: a missing notify channel only WARNS + starts.
    rc, _ = _run_secure_serve(
        tmp_path,
        monkeypatch,
        'security.enforcement = "warn"\nsecurity.block_unlisted_outbound = true\n'
        + _SECURE_RETENTION,  # no SMTP
        env="staging",
    )
    assert rc == 0
    err = capsys.readouterr().err
    assert "account-security events have no push" in err
    assert "refusing to start" not in err  # warned, did not refuse


def test_serve_security_notifications_required_override_starts_in_prod(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # The explicit, audited opt-out: [alerts].security_notifications_required=false accepts the
    # pull-only /me/security-events feed in writing, downgrading the prod refusal to a warning.
    rc, _ = _run_secure_serve(
        tmp_path,
        monkeypatch,
        "security.block_unlisted_outbound = true\n"
        + _SECURE_RETENTION
        + "[alerts]\nsecurity_notifications_required = false\n",  # opt-out, no SMTP
    )
    assert rc == 0
    err = capsys.readouterr().err
    assert "security_notifications_required=false" in err
    assert "no out-of-band security-event push" in err


def test_serve_notify_quiet_in_synthetic_dev(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # A synthetic instance (dev) is exempt from the security-notification gate — byte-identical start.
    # GIVEN 1 (ADR 0148): dev derives PHI now, so declare the synthetic opt-out explicitly.
    rc, _ = _run_secure_serve(
        tmp_path,
        monkeypatch,
        "security.block_unlisted_outbound = true\n"
        "security.allow_unencrypted_phi = true\n"
        "security.allow_unencrypted_phi_under_strict_enforcement = true\n"
        "alerts.security_notifications_required = false\n",
        env="dev",
        key=False,
    )
    assert rc == 0
    assert "security-notification" not in capsys.readouterr().err


# BACKLOG #5088: a relay the [alerts] allowlist omits is no channel. Each notice to it is refused at
# the send, and since #5088 the notifier refuses to build, so the serve gate names the allowlist.
_OFF_ALLOWLIST = 'smtp_allowed_hosts = ["relay.example.org"]\n'  # omits smtp.example.org

# BACKLOG #6600: the refusal says what was refused, why, and the primary remedy (check
# email_smtp_host, then add the relay to the allowlist), and points to ONE doc row for the full
# steps. These are the steps to send no mail to the relay, which the CLI text used to carry; none
# may come back.
_RELAY_REMEDY_STEPS = (
    "turn [auth].notify_security_events off",
    "replace email with",
    "mute = true",
    "transports = []",
    "transports key",
    "cooldown_seconds",
    "control_action",
    "clear [alerts].email_to",
    "MEFOR_ALERTS_EMAIL_TO",
)


def _assert_relay_refusal_shape(err: str) -> None:
    """The reason, the primary remedy and the doc pointer are there, and no long-remedy step is."""
    assert "refusing to start" in err
    assert "[alerts].email_smtp_host is not in [alerts].smtp_allowed_hosts" in err
    assert "would refuse to build" in err
    assert "at every [security].enforcement level" in err
    assert (
        "Remedy: check that [alerts].email_smtp_host (or MEFOR_ALERTS_EMAIL_SMTP_HOST; an env var "
        "overrides the TOML) names the relay you meant; if it does, add that host to "
        "[alerts].smtp_allowed_hosts (or MEFOR_ALERTS_SMTP_ALLOWED_HOSTS)." in err
    )
    assert "The later start checks still apply." in err
    assert (
        "To send no alert mail to it instead, see the smtp_allowed_hosts row of the [alerts] "
        "table in docs/CONFIGURATION.md" in err
    )
    # The remedy rides the error: line, so a reader that keeps only that line keeps it.
    error_lines = [line for line in err.splitlines() if line.startswith("error:")]
    assert any("Remedy:" in line for line in error_lines), error_lines
    assert "smtp.example.org" not in err  # names the setting, never its value
    present = [step for step in _RELAY_REMEDY_STEPS if step in err]
    assert not present, present


def test_serve_refuses_a_relay_the_smtp_allowlist_omits_in_prod(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    rc, _ = _run_secure_serve(
        tmp_path,
        monkeypatch,
        "security.block_unlisted_outbound = true\n"
        + _SECURE_RETENTION
        + _SECURE_ALERTS
        + _OFF_ALLOWLIST,
    )
    assert rc == 2
    err = capsys.readouterr().err
    assert "the out-of-band security-notification channel cannot send" in err
    # BACKLOG #6600: email_to is set, so both notifiers that dial the relay are named.
    assert "the security notifier and the alert notifier would refuse to build" in err
    _assert_relay_refusal_shape(err)


def test_serve_starts_with_a_relay_the_smtp_allowlist_lists_in_prod(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # The control: the same config with the relay listed, in another case, starts.
    rc, _ = _run_secure_serve(
        tmp_path,
        monkeypatch,
        "security.block_unlisted_outbound = true\n"
        + _SECURE_RETENTION
        + _SECURE_ALERTS
        + 'smtp_allowed_hosts = ["relay.example.org", "SMTP.example.org"]\n',
    )
    assert rc == 0
    assert "smtp_allowed_hosts" not in capsys.readouterr().err


@pytest.mark.parametrize(
    ("posture", "env"),
    [
        pytest.param('security.enforcement = "warn"\n', "staging", id="warn"),
        pytest.param("", "prod", id="waiver"),
    ],
)
def test_serve_refuses_a_relay_the_smtp_allowlist_omits_at_every_posture(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    posture: str,
    env: str,
) -> None:
    """Neither warn nor the waiver admits the relay: the lifespan builds the security notifier on
    the same condition, and that build refuses it, so the start would only fail later, after the
    store opened. The gate refuses it first, naming the allowlist, and audits no waiver for a
    start that never happens."""
    waiver = "security_notifications_required = false\n" if posture == "" else ""
    rc, _ = _run_secure_serve(
        tmp_path,
        monkeypatch,
        posture
        + "security.block_unlisted_outbound = true\n"
        + _SECURE_RETENTION
        + _SECURE_ALERTS_NO_RECIPIENT
        + _OFF_ALLOWLIST
        + waiver,
        env=env,
    )
    assert rc == 2
    captured = capsys.readouterr()
    _assert_relay_refusal_shape(captured.err)
    assert "the security notifier would refuse to build" in captured.err  # no email_to here
    assert "the alert notifier" not in captured.err
    assert "Configure the [alerts] SMTP transport" not in captured.err  # it is configured
    assert not [
        line
        for line in (captured.out + captured.err).splitlines()
        if "AUDIT:" in line and "security_notifications_required=false" in line
    ]


# BACKLOG #6600: the [alerts] email transport dials the same relay as the security notifier. With
# [auth].notify_security_events off and email_to set, the lifespan's notifier build refused that
# relay with a ValueError it re-raised, a traceback rather than a named refusal; the serve gate now
# refuses it first.
def _alert_email_only(allowlist: str) -> str:
    return (
        _SECURE_ALERTS
        + allowlist
        + "security_notifications_required = false\n[auth]\nnotify_security_events = false\n"
    )


@pytest.mark.parametrize(
    ("posture", "env"),
    [
        pytest.param("", "prod", id="enforce"),
        pytest.param('security.enforcement = "warn"\n', "staging", id="warn"),
    ],
)
def test_serve_refuses_an_alert_email_relay_the_smtp_allowlist_omits(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    posture: str,
    env: str,
) -> None:
    rc, captured_kwargs = _run_secure_serve(
        tmp_path,
        monkeypatch,
        posture
        + "security.block_unlisted_outbound = true\n"
        + _SECURE_RETENTION
        + _alert_email_only(_OFF_ALLOWLIST),
        env=env,
    )
    assert rc == 2
    captured = capsys.readouterr()
    err = captured.err
    assert "the [alerts] email transport cannot send; refusing to start" in err
    assert "so the alert notifier would refuse to build" in err
    assert "the security notifier" not in err  # notify_security_events is off
    _assert_relay_refusal_shape(err)
    assert not captured_kwargs  # refused before the app was built, so nothing listened
    # Refused ahead of the waiver's AUDIT line, so a start that never happens audits no waiver.
    assert not [
        line
        for line in (captured.out + captured.err).splitlines()
        if "AUDIT:" in line and "security_notifications_required=false" in line
    ]


def test_serve_alert_email_relay_refusal_comes_first_and_points_to_the_remedy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # No waiver, notify off: the relay refusal runs before the channel check, so that check never
    # prints. The refusal names the primary remedy and that later checks still apply; the doc row
    # it points to holds the full steps, including those to send no mail to the relay.
    rc, _ = _run_secure_serve(
        tmp_path,
        monkeypatch,
        "security.block_unlisted_outbound = true\n"
        + _SECURE_RETENTION
        + _SECURE_ALERTS
        + _OFF_ALLOWLIST
        + "[auth]\nnotify_security_events = false\n",
    )
    assert rc == 2
    err = capsys.readouterr().err
    assert "the [alerts] email transport cannot send; refusing to start" in err
    assert "no out-of-band security-notification channel" not in err  # refused first
    _assert_relay_refusal_shape(err)
    assert err.count("error:") == 1


def test_serve_starts_with_an_alert_email_relay_the_smtp_allowlist_lists(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # The control: the same alert-email-only config with the relay listed starts.
    rc, captured_kwargs = _run_secure_serve(
        tmp_path,
        monkeypatch,
        "security.block_unlisted_outbound = true\n"
        + _SECURE_RETENTION
        + _alert_email_only('smtp_allowed_hosts = ["relay.example.org", "smtp.example.org"]\n'),
    )
    assert rc == 0
    assert captured_kwargs
    assert "email transport cannot send" not in capsys.readouterr().err


# --- BACKLOG #2008 (ASVS 6.4.5): the credential reminders need an [alerts] RECIPIENT -------------


def test_serve_refuses_a_relay_with_no_reminder_recipient_in_prod(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # SMTP host + sender pass the per-user channel gate, but with no email_to and no webhook_url the
    # [alerts] notifier is never built, so every credential reminder would reach only the log.
    rc, _ = _run_secure_serve(
        tmp_path,
        monkeypatch,
        "security.block_unlisted_outbound = true\n"
        + _SECURE_RETENTION
        + _SECURE_ALERTS_NO_RECIPIENT,
    )
    assert rc == 2
    err = capsys.readouterr().err
    assert "no out-of-band security-notification channel" not in err  # the first gate passed
    assert "no [alerts] recipient is configured" in err and "refusing to start" in err
    assert "sec@example.org" not in err  # names the keys, never the configured addresses


def test_serve_warns_on_no_reminder_recipient_under_warn(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    rc, _ = _run_secure_serve(
        tmp_path,
        monkeypatch,
        'security.enforcement = "warn"\nsecurity.block_unlisted_outbound = true\n'
        + _SECURE_RETENTION
        + _SECURE_ALERTS_NO_RECIPIENT,
        env="staging",
    )
    assert rc == 0
    err = capsys.readouterr().err
    assert "no [alerts] recipient is configured" in err
    assert "refusing to start" not in err


@pytest.mark.parametrize(
    "alerts",
    [
        pytest.param(_SECURE_ALERTS, id="email-recipient"),
        pytest.param(
            _SECURE_ALERTS_NO_RECIPIENT + 'webhook_url = "https://hooks.example.org/mf"\n',
            id="webhook-recipient",
        ),
    ],
)
def test_serve_starts_with_a_reminder_recipient_in_prod(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], alerts: str
) -> None:
    # The control: either transport notifier_from_settings builds is a recipient.
    rc, _ = _run_secure_serve(
        tmp_path,
        monkeypatch,
        "security.block_unlisted_outbound = true\n" + _SECURE_RETENTION + alerts,
    )
    assert rc == 0
    assert "no [alerts] recipient" not in capsys.readouterr().err


_CERT_REMINDER_OFF = "[cert_monitor]\nwarn_days = 0\n"
_ROTATION_REMINDER_OFF = "[secret_rotation]\nwarn_days = 0\n"
_PASSWORD_REMINDER_OFF = "[auth]\ninitial_password_expiry_hours = 0\n"


def test_serve_reminder_recipient_gate_is_quiet_when_no_reminder_can_fire(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # All three reminders off: no temporary-password deadline, no cert monitor and no secret-rotation
    # reminder, so nothing needs a recipient and the gate does not fire.
    rc, _ = _run_secure_serve(
        tmp_path,
        monkeypatch,
        "security.block_unlisted_outbound = true\n"
        + _SECURE_RETENTION
        + _CERT_REMINDER_OFF
        + _ROTATION_REMINDER_OFF
        + _PASSWORD_REMINDER_OFF
        + _SECURE_ALERTS_NO_RECIPIENT,
    )
    assert "no [alerts] recipient" not in capsys.readouterr().err
    assert rc == 0


@pytest.mark.parametrize(
    "reminder_on",
    [
        pytest.param(
            _CERT_REMINDER_OFF + _ROTATION_REMINDER_OFF, id="temporary-password-reminder-only"
        ),
        pytest.param(_PASSWORD_REMINDER_OFF + _ROTATION_REMINDER_OFF, id="cert-reminder-only"),
        # BACKLOG #2227: the gate ignored this reminder, so with the other two off it passed silently
        # while the secret-rotation reminder, still on, reached only the log.
        pytest.param(
            _PASSWORD_REMINDER_OFF + _CERT_REMINDER_OFF, id="secret-rotation-reminder-only"
        ),
    ],
)
def test_serve_either_reminder_alone_needs_a_recipient(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    reminder_on: str,
) -> None:
    # Each half of the "can a reminder fire" test is sufficient by itself: turning off one reminder
    # still leaves the other needing a recipient.
    rc, _ = _run_secure_serve(
        tmp_path,
        monkeypatch,
        "security.block_unlisted_outbound = true\n"
        + _SECURE_RETENTION
        + reminder_on
        + _SECURE_ALERTS_NO_RECIPIENT,
    )
    assert rc == 2
    assert "no [alerts] recipient is configured" in capsys.readouterr().err


def test_serve_warns_when_a_credential_reminder_is_silenced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # BACKLOG #2227 and #2008 step 4 (ASVS 6.4.5): each way to silence a reminder past the
    # recipient gate is named in the serve-time loosening WARNING, which goes to stdout.
    rc, _ = _run_secure_serve(
        tmp_path,
        monkeypatch,
        "security.block_unlisted_outbound = true\n"
        + _SECURE_RETENTION
        + _CERT_REMINDER_OFF
        + _ROTATION_REMINDER_OFF
        + _SECURE_ALERTS
        + '[[alerts.rules]]\nevent_type = "initial_credential_expiring"\nmute = true\n',
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "posture loosened from the secure defaults" in out
    for switch in ("cert_monitor.warn_days", "secret_rotation.warn_days", "alerts.rules"):
        assert switch in out, switch


@pytest.mark.parametrize(
    ("interface_on", "guard_installed", "entry"),
    [
        (True, True, "remote_debug_enabled"),
        (True, False, "remote_debug_unguarded"),
        (False, False, None),
    ],
    ids=["interface-on", "unguarded", "interface-off"],
)
def test_serve_names_remote_debugging_in_its_loosening_warning_only_while_it_is_on(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    interface_on: bool,
    guard_installed: bool,
    entry: str | None,
) -> None:
    # Vault BACKLOG #3795: tests/conftest.py pins this reading off for every in-process start, so
    # this is the start that carries it on through the acceptance into the loosening WARNING.
    from messagefoundry import __main__ as cli
    from messagefoundry.remotedebug import RemoteDebugPosture

    reading = RemoteDebugPosture(interpreter_enabled=interface_on, guard_installed=guard_installed)
    monkeypatch.setattr(cli, "remote_debug_posture", lambda: reading)
    rc, _ = _run_secure_serve(
        tmp_path,
        monkeypatch,
        "security.block_unlisted_outbound = true\n"
        "security.allow_remote_debugging = true\n" + _SECURE_RETENTION + _SECURE_ALERTS,
    )
    assert rc == 0
    # The control: the WARNING is written either way, since the acceptance is a loosening itself.
    warning = [
        line
        for line in capsys.readouterr().out.splitlines()
        if "posture loosened from the secure defaults" in line
    ]
    assert len(warning) == 1, warning
    # The entry, "name (risk)"; the acceptance's own risk text names it bare.
    named = [
        name
        for name in ("remote_debug_enabled", "remote_debug_unguarded")
        if f"{name} (" in warning[0]
    ]
    assert named == ([entry] if entry else []), warning[0]


def test_serve_reminder_recipient_gate_honours_the_audited_waiver(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    rc, _ = _run_secure_serve(
        tmp_path,
        monkeypatch,
        "security.block_unlisted_outbound = true\n"
        + _SECURE_RETENTION
        + _SECURE_ALERTS_NO_RECIPIENT
        + "security_notifications_required = false\n",
    )
    assert rc == 0
    err = capsys.readouterr().err
    assert "refusing to start" not in err
    # The waiver starts the engine but is said out loud, not silently accepted.
    assert "no [alerts] recipient on a production PHI instance" in err


def test_serve_require_encryption_starts_with_configured_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # CRYPTO-6 (serve guard): [store].require_encryption is a PRESENCE guard, not a key-usability
    # validator. With a configured MEFOR_STORE_ENCRYPTION_KEY — even a fresh/foreign key that matches
    # nothing on disk — serve STARTS (exit 0); the guard neither runs a decrypt-probe nor refuses. This
    # locks the boundary an audit mistook for a bug: a configured-but-unusable key is caught at RUNTIME
    # by per-row dead-lettering (see tests/test_store_encryption.py), NOT at startup. Contrast
    # test_serve_refuses_without_key_when_require_encryption (no key configured → refuse).
    from messagefoundry.store.crypto import generate_key

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", generate_key())  # a configured (foreign) key
    # GIVEN 1 (ADR 0148): declare synthetic so the PHI egress/retention/notify gates stay quiet and
    # only the require_encryption presence guard is under test.
    (tmp_path / "messagefoundry.toml").write_text(
        "security.allow_unencrypted_phi = true\n"
        "security.allow_unencrypted_phi_under_strict_enforcement = true\n"
        "alerts.security_notifications_required = false\n"
        "security.block_unlisted_outbound = true\n[store]\nrequire_encryption = true\n",
        encoding="utf-8",
    )
    monkeypatch.setattr("messagefoundry.api.create_managed_app", lambda **kw: object())
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)
    assert main(["serve", "--config", str(SAMPLES_CONFIG), "--env", "dev"]) == 0
    assert "require_encryption" not in capsys.readouterr().err  # presence satisfied → no refusal


# --- BACKLOG #1236 / ADR 0171: offline sole-administrator lockout recovery ------------------------


def _seed_locked(db: Path, *, locked_until: float | None) -> tuple[str, str]:
    """Create a local account and set its lockout state directly. Returns (user_id, password_hash)."""
    import asyncio

    from messagefoundry.auth import hash_password
    from messagefoundry.store.store import MessageStore

    async def seed() -> tuple[str, str]:
        s = await MessageStore.open(db)
        try:
            pw_hash = hash_password("a-strong-test-passphrase")
            await s.create_user(
                user_id="u-locked",
                username="admin",
                auth_provider="local",
                password_hash=pw_hash,
                password_generated=False,
                audits=(),
            )
            if locked_until is not None:
                await s.record_login_failure(
                    "u-locked", failed_attempts=5, locked_until=locked_until
                )
            return ("u-locked", pw_hash)
        finally:
            await s.close()

    return asyncio.run(seed())


def _read_lock(db: Path) -> tuple[float | None, str | None]:
    import asyncio

    from messagefoundry.store.store import MessageStore

    async def read() -> tuple[float | None, str | None]:
        s = await MessageStore.open(db)
        try:
            u = await s.get_user_by_username("admin")
            assert u is not None
            return (u.locked_until, u.password_hash)
        finally:
            await s.close()

    return asyncio.run(read())


def test_admin_unlock_clears_the_lock_without_waiting_and_leaves_the_password_alone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """THE ITEM'S ACCEPTANCE CRITERION, and it is the amended one rather than the filed one.

    #1236's filed test -- "recover without editing the database and without a second admin" -- PASSES
    ON THE SHIPPED SYSTEM BY WAITING, because the lock self-expires after `lockout_minutes`. A test a
    defect-free system and the defective system both pass is not a test. The amendment requires
    recovery reachable ON DEMAND and FASTER than that window.

    So this locks the account until FAR in the future and never advances any clock. Waiting cannot
    satisfy it; only the recovery path can.
    """
    import time

    monkeypatch.chdir(tmp_path)
    setenv_at_rest_opt_out(monkeypatch)  # a keyless store with no audit row yet (BACKLOG #1916)
    db = tmp_path / "unlock.db"
    _, pw_hash = _seed_locked(db, locked_until=time.time() + 86_400)  # a day out: unwaitable

    assert main(["admin-unlock", "--username", "admin", "--db", str(db)]) == 0
    assert "UNCHANGED" in capsys.readouterr().out

    locked_until, after_hash = _read_lock(db)
    assert locked_until is None, "the lockout was not cleared"
    assert after_hash == pw_hash, "the password changed -- unlock must be narrower than a reset"


def _seed_both_locks(db: Path) -> None:
    """Two cycles of the sign-in lock and one of the second-step lock, both live (ADR 0197)."""
    import asyncio
    import time

    from messagefoundry.store.store import LockoutCounter, MessageStore

    async def seed() -> None:
        s = await MessageStore.open(db)
        try:
            now = time.time()
            plan: tuple[tuple[LockoutCounter, int], ...] = (("sign_in", 2), ("second_step", 1))
            for counter, cycles in plan:
                for cycle in range(cycles):
                    for _ in range(5):
                        await s.increment_login_failure(
                            "u-locked",
                            counter=counter,
                            threshold=5,
                            lockout_seconds=900.0,
                            max_lockout_seconds=86_400.0,
                            # The first cycle is set well in the past so it has lapsed by the second.
                            now=now - 5_000.0 if cycle == 0 and cycles > 1 else now,
                            totp_usable=_opened_totp_state,
                            passkey_escalates=None,
                        )
        finally:
            await s.close()

    asyncio.run(seed())


def _read_row(db: Path) -> Any:
    import asyncio

    from messagefoundry.store.store import MessageStore

    async def read() -> Any:
        s = await MessageStore.open(db)
        try:
            return await s.get_user_by_username("admin")
        finally:
            await s.close()

    return asyncio.run(read())


def test_admin_unlock_clears_both_locks_and_reports_both(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """AC-9 (ADR 0197, BACKLOG #1131): both locks and both failure counts clear, the cycle counts
    stay (so a campaign that resumes resumes escalated), and the output and the audit row name both
    old expiries and both cycle counts."""
    monkeypatch.chdir(tmp_path)
    setenv_at_rest_opt_out(monkeypatch)
    db = tmp_path / "unlock-both.db"
    _, pw_hash = _seed_locked(db, locked_until=None)
    _seed_both_locks(db)
    before = _read_row(db)
    assert before.locked_until is not None and before.second_step_locked_until is not None
    assert (before.lock_cycles, before.second_step_lock_cycles) == (2, 1)

    assert main(["admin-unlock", "--username", "admin", "--db", str(db), "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["was_locked_until"] == before.locked_until
    assert out["was_second_step_locked_until"] == before.second_step_locked_until
    assert (out["lock_cycles"], out["second_step_lock_cycles"]) == (2, 1)
    assert out["cycles_reset"] is False

    after = _read_row(db)
    assert (after.failed_attempts, after.locked_until) == (0, None)
    assert (after.second_step_failed_attempts, after.second_step_locked_until) == (0, None)
    assert (after.lock_cycles, after.second_step_lock_cycles) == (2, 1)
    assert after.password_hash == pw_hash

    import asyncio

    from messagefoundry.store.store import MessageStore

    async def audit() -> dict[str, Any]:
        s = await MessageStore.open(db)
        try:
            rows = await s.list_audit(action="auth.admin_unlocked", limit=5)
            return dict(json.loads(rows[0]["detail"]))
        finally:
            await s.close()

    detail = asyncio.run(audit())
    assert detail["was_second_step_locked_until"] == before.second_step_locked_until
    assert (detail["lock_cycles"], detail["second_step_lock_cycles"]) == (2, 1)


def test_admin_unlock_reset_cycles_zeroes_both_cycle_counts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    setenv_at_rest_opt_out(monkeypatch)
    db = tmp_path / "unlock-reset.db"
    _seed_locked(db, locked_until=None)
    _seed_both_locks(db)
    argv = ["admin-unlock", "--username", "admin", "--db", str(db), "--reset-cycles"]
    assert main(argv) == 0
    assert "cycle" in capsys.readouterr().out
    after = _read_row(db)
    assert (after.lock_cycles, after.second_step_lock_cycles) == (0, 0)
    assert (after.locked_until, after.second_step_locked_until) == (None, None)


def test_admin_unlock_refuses_a_missing_store_rather_than_creating_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # M-31: a SQLite store is CREATED on open, so a typo'd path would yield a fresh empty DB and a
    # "no such user" -- which reads as a wrong USERNAME when the truth is a wrong DATABASE.
    monkeypatch.chdir(tmp_path)
    missing = tmp_path / "nope.db"
    # 2, could not start (vault BACKLOG #3110, item 4); it was 1, the code for an account refusal.
    assert main(["admin-unlock", "--username", "admin", "--db", str(missing), "--json"]) == 2
    payload = json.loads(capsys.readouterr().out)
    assert "refusing to create one" in payload["error"]
    assert not missing.exists(), "the refusal still created the database"


def test_admin_unlock_reports_an_unknown_account_as_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    setenv_at_rest_opt_out(monkeypatch)  # a keyless store with no audit row yet (BACKLOG #1916)
    db = tmp_path / "unlock2.db"
    _seed_locked(db, locked_until=None)
    assert main(["admin-unlock", "--username", "ghost", "--db", str(db), "--json"]) == 1
    assert "ghost" in json.loads(capsys.readouterr().out)["error"]


def test_admin_unlock_writes_an_audit_row(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """An unlock affordance is a control an attacker wants, so its use must be recorded."""
    import asyncio
    import time

    from messagefoundry.store.store import MessageStore

    monkeypatch.chdir(tmp_path)
    setenv_at_rest_opt_out(monkeypatch)  # a keyless store with no audit row yet (BACKLOG #1916)
    db = tmp_path / "unlock3.db"
    _seed_locked(db, locked_until=time.time() + 86_400)
    assert main(["admin-unlock", "--username", "admin", "--db", str(db)]) == 0

    async def rows() -> list[str]:
        s = await MessageStore.open(db)
        try:
            return [r["action"] for r in await s.list_audit(limit=50)]
        finally:
            await s.close()

    assert "auth.admin_unlocked" in asyncio.run(rows())


def _unlock_audit_details(db: Path) -> list[dict[str, Any]]:
    """The details of every ``auth.admin_unlocked`` row in ``db``."""
    import asyncio

    from messagefoundry.store.store import MessageStore

    async def rows() -> list[dict[str, Any]]:
        s = await MessageStore.open(db)
        try:
            found = await s.list_audit(limit=50, action="auth.admin_unlocked")
            return [json.loads(r["detail"]) for r in found]
        finally:
            await s.close()

    return asyncio.run(rows())


def test_admin_unlock_leaves_the_lock_when_its_audit_row_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """BACKLOG #5633: the clear and its audit row are one transaction, so an append the store
    refuses after the pre-check leaves the lock standing rather than an unaudited unlock."""
    import time

    from messagefoundry.store.store import MessageStore

    monkeypatch.chdir(tmp_path)
    setenv_at_rest_opt_out(monkeypatch)
    db = tmp_path / "unlock-refused.db"
    _seed_locked(db, locked_until=time.time() + 86_400)

    async def refuse(*_a: object, **_k: object) -> object:
        raise RuntimeError("the audit append was refused")

    monkeypatch.setattr(MessageStore, "_append_audits", refuse)
    assert main(["admin-unlock", "--username", "admin", "--db", str(db), "--json"]) == 1
    error = json.loads(capsys.readouterr().out)["error"]
    assert "refused the unlock" in error and "RuntimeError" in error
    assert "the audit append was refused" not in error  # the class only, never the text
    monkeypatch.undo()
    locked_until, _ = _read_lock(db)
    assert locked_until is not None, "the unlock committed without its audit row"
    assert _unlock_audit_details(db) == []


def test_admin_unlock_strips_the_username_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """BACKLOG #5633: the argv that created the account also finds it, and the audit row names the
    stored username, not the padded argument."""
    import time

    monkeypatch.chdir(tmp_path)
    setenv_at_rest_opt_out(monkeypatch)
    db = tmp_path / "unlock-strip.db"
    _seed_locked(db, locked_until=time.time() + 86_400)
    assert main(["admin-unlock", "--username", "  admin \t", "--db", str(db), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["username"] == "admin"
    assert _read_lock(db)[0] is None
    assert [d["username"] for d in _unlock_audit_details(db)] == ["admin"]


def test_admin_unlock_refuses_an_empty_username(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    setenv_at_rest_opt_out(monkeypatch)
    db = tmp_path / "unlock-empty.db"
    _seed_locked(db, locked_until=None)
    assert main(["admin-unlock", "--username", "   ", "--db", str(db), "--json"]) == 1
    assert "must not be blank" in json.loads(capsys.readouterr().out)["error"]
    assert _unlock_audit_details(db) == []


def test_admin_unlock_exits_2_when_the_open_refuses_for_a_missing_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """BACKLOG #5633: a keyed store opened without its key could not start, exit 2, one JSON
    object, as admin-set-notify-email exits on it (ADR 0171 Amendment C)."""
    import messagefoundry.store.base as store_base
    from messagefoundry.store.crypto import StoreKeylessError

    monkeypatch.chdir(tmp_path)
    setenv_at_rest_opt_out(monkeypatch)
    db = tmp_path / "unlock-keyless.db"
    _seed_locked(db, locked_until=None)

    async def keyless(*_a: object, **_k: object) -> object:
        raise StoreKeylessError("the store is keyed and this shell holds no key")

    monkeypatch.setattr(store_base, "open_store", keyless)
    assert main(["admin-unlock", "--username", "admin", "--db", str(db), "--json"]) == 2
    error = json.loads(capsys.readouterr().out)["error"]
    # What the open may have changed before it (BACKLOG #5067).
    assert "holds no key" in error and "this command makes did not land" in error


def test_admin_unlock_reports_a_defect_rather_than_a_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """BACKLOG #5633: a bug in the write is not dressed as a store refusal that a re-run fixes."""
    import time

    from messagefoundry.store.store import MessageStore

    monkeypatch.chdir(tmp_path)
    setenv_at_rest_opt_out(monkeypatch)
    db = tmp_path / "unlock-defect.db"
    _seed_locked(db, locked_until=time.time() + 86_400)

    async def bug(*_a: object, **_k: object) -> object:
        raise NotImplementedError("a defect")

    # Inside the real clear, after its UPDATE, so its transaction's rollback is exercised.
    monkeypatch.setattr(MessageStore, "_append_audits", bug)
    # The dispatch floor's exit 1, never the success code; and the lock still stands (#5633 item 8).
    assert main(["admin-unlock", "--username", "admin", "--db", str(db), "--json"]) == 1
    assert "refused the unlock" not in capsys.readouterr().out
    monkeypatch.undo()
    assert _read_lock(db)[0] is not None
    assert _unlock_audit_details(db) == []


def test_admin_unlock_names_the_os_user_before_any_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """BACKLOG #5633: ``getpass.getuser`` ran after the clear had committed, so a shell whose OS
    user cannot be named left an unlock with no audit row. It now runs before the store opens."""
    import getpass
    import time

    monkeypatch.chdir(tmp_path)
    setenv_at_rest_opt_out(monkeypatch)
    db = tmp_path / "unlock-nouser.db"
    _seed_locked(db, locked_until=time.time() + 86_400)

    def no_user() -> str:
        raise OSError("no username set in the environment")

    monkeypatch.setattr(getpass, "getuser", no_user)
    assert main(["admin-unlock", "--username", "admin", "--db", str(db), "--json"]) == 1
    error = json.loads(capsys.readouterr().out)["error"]
    assert "cannot name the OS user" in error and "nothing was written" in error
    monkeypatch.undo()
    assert _read_lock(db)[0] is not None, "the lock was cleared with no audit row"
    assert _unlock_audit_details(db) == []


def test_admin_unlock_reports_a_busy_store_as_a_refused_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """BACKLOG #5633: a driver error from the write, after the store opened, is a refused write,
    exit 1 (ADR 0171 Amendment C), not "cannot open the store", and stays one JSON object."""
    import time

    from messagefoundry.store.store import MessageStore

    monkeypatch.chdir(tmp_path)
    setenv_at_rest_opt_out(monkeypatch)
    db = tmp_path / "unlock-busy.db"
    _seed_locked(db, locked_until=time.time() + 86_400)

    async def busy(*_a: object, **_k: object) -> bool:
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(MessageStore, "clear_lockout", busy)
    assert main(["admin-unlock", "--username", "admin", "--db", str(db), "--json"]) == 1
    error = json.loads(capsys.readouterr().out)["error"]
    assert "refused the unlock" in error and "OperationalError" in error
    assert "cannot open the store" not in error


def test_admin_unlock_reports_a_row_changed_under_the_clear(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """BACKLOG #5633: a clear that wrote nothing is not reported as an account that never existed:
    the row may have changed under the compare-and-set while the account still exists."""
    import time

    from messagefoundry.store.store import MessageStore

    monkeypatch.chdir(tmp_path)
    setenv_at_rest_opt_out(monkeypatch)
    db = tmp_path / "unlock-changed.db"
    _seed_locked(db, locked_until=time.time() + 86_400)

    async def lost(*_a: object, **_k: object) -> bool:
        return False

    monkeypatch.setattr(MessageStore, "clear_lockout", lost)
    assert main(["admin-unlock", "--username", "admin", "--db", str(db), "--json"]) == 1
    error = json.loads(capsys.readouterr().out)["error"]
    assert "removed or changed" in error and "nothing was written" in error


def test_admin_unlock_does_not_send_a_transit_seal_refusal_to_stop_the_engine(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """BACKLOG #5633 item 2: a Transit row seal that could not be made is not a busy store, so
    its text names Vault transit rather than telling the operator to stop the engine. Raised from
    the real clear's seal step, which comes before its UPDATE; the defect test above is the one
    that raises after the UPDATE."""
    import time

    import messagefoundry.store.store as store_module
    from messagefoundry.store.row_seal import TransitSealUnavailableError

    monkeypatch.chdir(tmp_path)
    setenv_at_rest_opt_out(monkeypatch)
    db = tmp_path / "unlock-transit.db"
    _seed_locked(db, locked_until=time.time() + 86_400)

    async def outage(*_a: object, **_k: object) -> object:
        raise TransitSealUnavailableError

    monkeypatch.setattr(store_module, "seal_user_async", outage)
    assert main(["admin-unlock", "--username", "admin", "--db", str(db), "--json"]) == 1
    error = json.loads(capsys.readouterr().out)["error"]
    assert "TransitSealUnavailableError" in error and "Vault transit is reachable" in error
    assert "stop it" not in error
    monkeypatch.undo()
    assert _read_lock(db)[0] is not None
    assert _unlock_audit_details(db) == []


def test_admin_unlock_does_not_call_an_unverifiable_seal_an_outage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """BACKLOG #5633 item 2: Transit answered and would not check the seal. The text does not send
    the operator to stop the engine."""
    import time

    import messagefoundry.store.store as store_module
    from messagefoundry.store.row_seal import RowSealUnverifiableError

    monkeypatch.chdir(tmp_path)
    setenv_at_rest_opt_out(monkeypatch)
    db = tmp_path / "unlock-unverifiable.db"
    _seed_locked(db, locked_until=time.time() + 86_400)

    async def unverifiable(*_a: object, **_k: object) -> None:
        raise RowSealUnverifiableError("user", stored_version=7, probe_version=3)

    monkeypatch.setattr(store_module, "require_user_seal_for_write", unverifiable)
    assert main(["admin-unlock", "--username", "admin", "--db", str(db), "--json"]) == 1
    error = json.loads(capsys.readouterr().out)["error"]
    assert "RowSealUnverifiableError" in error and "would not check" in error
    assert "stored key version 7, probe version 3" in error
    # ADR 0217 (a)'s recovery, as the auth service words it: never "lower the version", and a
    # lagging node clears on a retry, so no "a re-run meets the same answer".
    from messagefoundry.__main__ import _UNVERIFIABLE_RECOVERY
    from messagefoundry.auth.service import _UNVERIFIABLE_ACCOUNT_REFUSAL

    assert _UNVERIFIABLE_RECOVERY in _UNVERIFIABLE_ACCOUNT_REFUSAL
    assert _UNVERIFIABLE_RECOVERY in error
    assert "min_decryption_version" not in error and "same answer" not in error
    assert "stop it" not in error and "reachable" not in error
    monkeypatch.undo()
    assert _read_lock(db)[0] is not None
    assert _unlock_audit_details(db) == []


def test_admin_unlock_prints_an_engine_refusal_at_open_whole(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """BACKLOG #5633 items 5 and 15: an engine refusal at the open keeps its remedy, as the
    transit-bound commands print one, rather than being cut short."""
    import messagefoundry.store.base as store_base
    from messagefoundry.config.settings import StoreBackend
    from messagefoundry.store.base import PROVISION_SCHEMA_COMMAND, SchemaNotProvisionedError

    monkeypatch.chdir(tmp_path)
    setenv_at_rest_opt_out(monkeypatch)
    db = tmp_path / "unlock-unprovisioned.db"
    _seed_locked(db, locked_until=None)

    async def unprovisioned(*_a: object, **_k: object) -> object:
        raise SchemaNotProvisionedError(StoreBackend.POSTGRES, "mefor", "a" * 64)

    monkeypatch.setattr(store_base, "open_store", unprovisioned)
    assert main(["admin-unlock", "--username", "admin", "--db", str(db), "--json"]) == 2
    error = json.loads(capsys.readouterr().out)["error"]
    assert error.startswith("cannot open the store at ")
    assert PROVISION_SCHEMA_COMMAND in error and "then start again" in error


def test_admin_unlock_names_the_stored_username(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """BACKLOG #5633 item 7: a server whose collation ignores case finds the account under a name
    typed in another case. The output names the stored username, as the audit row does."""
    import time

    from messagefoundry.store.store import MessageStore

    monkeypatch.chdir(tmp_path)
    setenv_at_rest_opt_out(monkeypatch)
    db = tmp_path / "unlock-case.db"
    _seed_locked(db, locked_until=time.time() + 86_400)
    by_name = MessageStore.get_user_by_username

    async def case_blind(self: MessageStore, username: str) -> object:
        return await by_name(self, username.lower())

    monkeypatch.setattr(MessageStore, "get_user_by_username", case_blind)
    assert main(["admin-unlock", "--username", "ADMIN", "--db", str(db), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["username"] == "admin"
    assert main(["admin-unlock", "--username", "ADMIN", "--db", str(db)]) == 0
    assert "cleared lockout for 'admin'" in capsys.readouterr().out

    async def refuse(*_a: object, **_k: object) -> object:
        raise RuntimeError("the audit append was refused")

    # A refusal after the account was found names it as stored too.
    monkeypatch.setattr(MessageStore, "_append_audits", refuse)
    assert main(["admin-unlock", "--username", "ADMIN", "--db", str(db), "--json"]) == 1
    assert "refused the unlock for 'admin'" in json.loads(capsys.readouterr().out)["error"]

    import messagefoundry.store.store as store_module
    from messagefoundry.store.row_seal import RowSealError

    async def forged(*_a: object, **_k: object) -> None:
        raise RowSealError("user")

    # The seal refusal names the argument as typed, as on main, so neither it nor its WARNING
    # prints a value from a record that failed its seal (`_seal_refusal`).
    monkeypatch.setattr(store_module, "require_user_seal_for_write", forged)
    assert main(["admin-unlock", "--username", "ADMIN", "--db", str(db), "--json"]) == 1
    sealed = json.loads(capsys.readouterr().out)["error"]
    assert "the unlock for 'ADMIN'" in sealed and "'admin'" not in sealed
    monkeypatch.undo()
    assert [d["username"] for d in _unlock_audit_details(db)] == ["admin", "admin"]


def test_audit_verify_exits_2_on_a_file_that_is_not_a_database(tmp_path: Path) -> None:
    """BACKLOG #1670: the measured symptom, and the assertion is that the PROCESS ENDS.

    ``MessageStore.open`` connects before its first ``PRAGMA``, so a path that is not a database
    raised with the aiosqlite connection still live. That worker thread is not a daemon, so the
    interpreter blocked in ``threading._shutdown`` joining it -- two hung ``audit-verify`` processes
    were measured at 319 seconds and killed by hand. A scheduled compliance job pointed at the wrong
    file would neither pass nor fail; it would pile up one stuck process per tick.

    A CHILD interpreter with a hard timeout is the only honest shape. Asserting that ``close`` was
    called does not prove the process exits, and an in-process check would hang pytest's own exit.

    Exit 2, not 1: ``audit-verify`` spends 1 on a BROKEN CHAIN, so a job keying on exit codes would
    read "not a database" as "tamper detected".
    """
    import subprocess
    import sys

    bad = tmp_path / "not-a-db.txt"
    bad.write_text("not a db\n", encoding="utf-8")

    proc = subprocess.run(
        [sys.executable, "-m", "messagefoundry", "audit-verify", "--db", str(bad)],
        cwd=tmp_path,  # away from the repo, so no stray ./messagefoundry.toml is picked up
        capture_output=True,
        text=True,
        timeout=30,  # well under the 60s pytest-timeout watchdog, so THIS reports the failure
    )
    assert proc.returncode == 2, f"rc={proc.returncode}\n{proc.stderr}"
    assert "cannot open the store" in proc.stderr
    assert "Traceback" not in proc.stderr, "a raw traceback reached the operator"


# --- the last-resort excepthooks are a process property, not a `serve` one (BACKLOG #1674) ----------
#
# THE ROW'S OWN REPRODUCTION NO LONGER REPRODUCES, AND THAT IS NOT EVIDENCE THE ROW IS CLOSED.
# It named `audit-verify --db <directory>` printing a `sqlite3.OperationalError` traceback; BACKLOG
# #1670 translated that to a clean line and exit 2, and the test directly above pins it. What #1670
# fixed is one subcommand's handling of one exception class. What #1674 is about is the guarantee
# `last_resort` states for EVERY unhandled error in the process, which stayed installed inside
# `_serve` alone. So these probe the PROPERTY -- is the hook in place for a non-serve subcommand --
# rather than re-running a repro that a neighbouring fix has since cleaned up.


def test_a_non_serve_subcommand_installs_both_last_resort_hooks(
    capsys: pytest.CaptureFixture[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Both hooks, because `install_thread_excepthook` had the identical serve-only gap: a non-main
    thread's escaping exception goes to `threading.excepthook` and nowhere else, so installing the
    sync hook alone leaves the engine's narrow-except drain threads unredacted.

    The originals go back in a `finally`, because these are process-wide: pytest restores
    `threading.excepthook` itself per test, but not `sys.excepthook` (its `unraisableexception`
    plugin guards `sys.unraisablehook`, which is a different surface).
    """
    import sys
    import threading

    from messagefoundry import last_resort

    sys_hook, thread_hook = sys.excepthook, threading.excepthook
    try:
        sys.excepthook, threading.excepthook = sys.__excepthook__, threading.__excepthook__

        # Away from the checkout, so no stray ./messagefoundry.toml decides the probe's exit.
        monkeypatch.chdir(tmp_path)
        assert main(["ai-policy", "--json"]) == 0
        capsys.readouterr()  # the policy payload is not what this test is about

        assert sys.excepthook is last_resort._excepthook, (
            "a non-serve subcommand ran with the stock sys.excepthook: an uncaught exception would "
            "print a raw traceback that can quote a PHI-bearing value (ASVS 16.5.4)"
        )
        assert threading.excepthook is last_resort._thread_excepthook, (
            "the thread hook was not installed, so an exception escaping a non-main thread's run() "
            "still reaches the stdlib default"
        )
    finally:
        sys.excepthook, threading.excepthook = sys_hook, thread_hook


@pytest.mark.parametrize("as_json", [True, False], ids=["json", "text"])
def test_an_uncaught_exception_in_a_non_serve_subcommand_prints_no_traceback(
    tmp_path: Path, as_json: bool
) -> None:
    """End to end, in a CHILD interpreter, so the real process streams and exit code are what is
    measured. A dispatch entry is replaced with a raiser: that is the only honest way to produce an
    *unhandled* exception now that every shipped subcommand's known escapes are handled.

    Since BACKLOG #1863 the exception no longer reaches `sys.excepthook`: `main` catches it at the
    dispatch and logs it through `last_resort.report_uncaught`, the hook's own rendering. So the
    stderr line is unchanged. What is new is stdout under `--json`: it carries `{"error": ...}` with
    the SAME redacted text, where before it was empty and a machine consumer could not tell failure
    from no output. Text mode keeps stdout empty.

    The exit code is asserted UNCHANGED at 1 in both modes. #1674 declined wrapping the dispatch
    because the proposal exited 2; this wrap returns 1, so every exit-code assertion still holds.
    The message carries an HL7 segment so the test proves the redaction reached BOTH streams.
    """
    import subprocess
    import sys

    argv = ["ai-policy", "--json"] if as_json else ["ai-policy"]
    driver = tmp_path / "raise_in_a_subcommand.py"
    driver.write_text(
        "import messagefoundry.__main__ as m\n"
        "def _boom(args):\n"
        "    raise RuntimeError('synthetic failure PID|1||123456^^^MRN||DOE^JANE')\n"
        "m._DISPATCH['ai-policy'] = _boom\n"
        f"raise SystemExit(m.main({argv!r}))\n",
        encoding="utf-8",
    )
    proc = subprocess.run(
        [sys.executable, str(driver)],
        cwd=tmp_path,  # away from the repo, so no stray ./messagefoundry.toml is picked up
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 1, f"rc={proc.returncode}\n{proc.stderr}"
    assert "Traceback" not in proc.stderr, "a raw traceback reached the operator"
    assert "last-resort: uncaught exception" in proc.stderr, (
        "the error vanished instead of being logged -- the guarantee is redact-and-report, not drop"
    )
    assert "DOE^JANE" not in proc.stderr + proc.stdout, "the message reached a stream unredacted"
    if as_json:
        error = json.loads(proc.stdout)["error"]
        assert error.startswith("RuntimeError: synthetic failure PID|"), error
        assert "[redacted]" in error, error
        assert f"last-resort: uncaught exception: {error}" in proc.stderr, (
            "stdout and stderr must carry the SAME redacted text, from the one rendering"
        )
    else:
        assert proc.stdout == "", "text mode must keep stdout for results only"


@pytest.mark.parametrize(
    ("raised", "expected"),
    [(SystemExit(3), SystemExit), (KeyboardInterrupt(), KeyboardInterrupt)],
    ids=["system-exit", "keyboard-interrupt"],
)
def test_the_dispatch_floor_catches_exception_but_not_base_exception(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    raised: BaseException,
    expected: type[BaseException],
) -> None:
    """`main`'s dispatch floor (BACKLOG #1863) catches `Exception` only. A subcommand's own
    `SystemExit` keeps its exit code, and Ctrl-C stays an interrupt rather than a logged error.

    RED when: the catch is widened to `BaseException` -- both would then return 1 with a JSON error."""
    import messagefoundry.__main__ as cli

    def _raise(_args: object) -> int:
        raise raised

    monkeypatch.setitem(cli._DISPATCH, "ai-policy", _raise)
    with pytest.raises(expected):
        main(["ai-policy", "--json"])
    assert capsys.readouterr().out == ""


def test_lens_rewrite_counts_as_a_json_command_for_an_uncaught_exception(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """`lens rewrite` has no --json flag, yet every error it reports is JSON on stdout (the IDE reads
    it there). Its subparser sets `json=True` so `main`'s dispatch floor (BACKLOG #1863) emits a
    JSON error for it too, rather than the text-mode empty stdout.

    RED when: the `set_defaults(json=True)` on the rewrite subparser is dropped.

    `lens rewrite` is a toolkit command since ADR 0201 slice 4, so the floor measured is the shared
    `run_cli` one under the toolkit's command, with the toolkit's floor code."""
    from messagefoundry_toolkit import lens
    from messagefoundry_toolkit.__main__ import main

    def _boom(*_args: object, **_kwargs: object) -> str:
        raise RuntimeError("synthetic rewrite failure")

    monkeypatch.setattr(lens, "rewrite_module", _boom)
    module = tmp_path / "h.py"
    module.write_text("x = 1\n", encoding="utf-8")
    rc = main(["lens", "rewrite", str(module), "--edit", '{"line_start": 1, "line_end": 1}'])

    assert rc == 1
    # `lens rewrite` adds its generic refusal code on the floor path too (BACKLOG #237).
    assert json.loads(capsys.readouterr().out) == {
        "error": "RuntimeError: synthetic rewrite failure",
        "code": "refused",
    }


# --- `--version` says which tree answered (BACKLOG #1677) -------------------------------------------


def test_version_reports_the_package_directory_that_answered(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Why a shadowing copy of the package can answer at all is stated once, on `_VersionAction`.

    ASSERTS ON THE PRESENCE OF THE PATH TOKEN, NEVER ON A LINE INDEX, and that is not fussiness. The
    obvious implementation -- a newline inside `action="version"`'s text -- yields no second line at
    all, for the reason `_VersionAction`'s docstring gives, so a test keyed to `lines[1]` would pass
    on the author's terminal and be a coin flip everywhere else.
    """
    import messagefoundry.__main__ as main_module
    from messagefoundry import __version__

    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0

    out = capsys.readouterr().out
    package_dir = Path(main_module.__file__).resolve().parent
    # two independent claims: the version is still reported, AND the tree that answered is named.
    # (`"messagefoundry" in out` would NOT be a second claim -- the path already contains it.)
    assert f"messagefoundry {__version__}" in out, out
    assert str(package_dir) in out, f"--version does not say which tree answered:\n{out}"
    # the reported directory is the real one, not a plausible string
    assert (package_dir / "__main__.py").is_file()


# --- BACKLOG #1673: which stream a failure goes to ---------------------------------------------


def _unloadable_config(tmp_path: Path) -> Path:
    """A config dir `graph` cannot load, so its failure goes through `_emit_error`.

    `validate` is the wrong vehicle here: it REPORTS diagnostics as its output rather than failing
    through `_emit_error`, so it proves nothing about which stream an error takes."""
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    (cfg / "broken.py").write_text("this is not python (", encoding="utf-8")
    return cfg


def test_text_mode_error_goes_to_stderr(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """A text-mode failure must not land in the file a shell redirect is capturing.

    `messagefoundry graph --config <broken> > report.txt` wrote the reason into report.txt and left
    the terminal blank; `2>/dev/null` could not silence diagnostics without silencing results."""
    assert main(["graph", "--config", str(_unloadable_config(tmp_path))]) == 1
    captured = capsys.readouterr()
    assert captured.out == "", f"the failure reached stdout: {captured.out!r}"
    assert captured.err.startswith("error: "), captured.err


def test_json_mode_error_stays_on_stdout(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The other half, and it is deliberate: under --json the error object is the output.

    A consumer pipes stdout to `jq` and reads the non-zero exit code to tell a failure from a
    success payload, so moving this to stderr would break the machine-readable contract."""
    assert main(["graph", "--config", str(_unloadable_config(tmp_path)), "--json"]) == 1
    captured = capsys.readouterr()
    assert captured.err == "", f"the JSON payload reached stderr: {captured.err!r}"
    payload = json.loads(captured.out)
    assert isinstance(payload, dict), payload
    assert "error" in payload


# --- the boot path must not echo a configured value into an unattended service log --------------


#: The value the boot-path tests below plant in the environment and then look for. Why it is short
#: and why it must not look like a key are stated once, on ``_CANARY`` in
#: ``tests/test_cli_cluster_vip.py``; the short form is that pydantic abbreviates a long
#: ``input_value`` repr FROM THE MIDDLE, so an ``in`` test over a 32-character value reads False
#: while its tail is plainly on screen. A separate constant rather than a cross-module test import:
#: sharing it would let one suite's edit weaken another suite's guard with nothing reporting it.
_BOOT_CANARY = "not-a-real-one"


@pytest.mark.parametrize("command", ["serve", "supervise"])
def test_the_boot_path_never_echoes_an_env_supplied_secret(
    command: str,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A settings load that fails at boot reports the FIELD, never the value the field was given.

    The failing config is a ``[store]`` with ``backend = "postgres"`` and none of the three keys
    that backend requires. ``MEFOR_STORE_PASSWORD`` is set, as it would be on any real Postgres
    node, so the store password is inside the mapping ``_require_server_db_fields`` rejects, and
    ``str(ValidationError)`` renders that whole mapping as ``input_value=``.

    WHY THIS PAIR AND NOT THE OTHER ``ValidationError`` ARMS IN THIS MODULE. ``serve`` and
    ``supervise`` are the two commands the Windows service runs under NSSM, which captures stderr
    to a file (``docs/SERVICE.md``). A ``[store]`` that fails to validate on a deploying site would
    therefore write the store password into a PERSISTED service log on every start attempt, with no
    operator present to see it happen, and support-bundle assembly then collects that log. No
    instance runs this today, so that is what a first deployment WOULD hit, not something anyone is
    living with.

    THE CONTROL IS THE PLANTED VALUE REACHING THE REFUSED MAPPING, asserted first. A test that only
    looked for the absence of a string would pass just as well against an empty error, a renamed
    variable, or a value the loader never read -- so it first proves the planted secret IS in the
    ``[store]`` input this exact config fails on. It used to prove that through ``str(exc)``; since
    BACKLOG #296 the settings models keep every input out of their errors, so the error itself can
    no longer serve as the control.
    """
    monkeypatch.setenv("MEFOR_STORE_PASSWORD", _BOOT_CANARY)
    cfg = tmp_path / "messagefoundry.toml"
    cfg.write_text('[store]\nbackend = "postgres"\n', encoding="utf-8")

    with pytest.raises(ValueError) as caught:  # ValidationError subclasses ValueError
        load_settings(config_path=str(cfg))
    assert _env_overrides(os.environ)["store"]["password"] == _BOOT_CANARY
    assert "server, database, username" in str(caught.value)

    assert main([command, "--service-config", str(cfg)]) == 2
    captured = capsys.readouterr()
    err = captured.err

    # BOTH streams, because NSSM captures both to files: asserting only on the one the error
    # currently takes would go quiet the day a caller moved it to the other.
    assert _BOOT_CANARY not in err + captured.out, (
        f"`{command}` echoed an env-supplied secret into its config error, which NSSM would capture "
        "to a service log file. Render the failure with settings_error_detail(); "
        "str(ValidationError) carries input_value= for every failing field."
    )
    # Useful, not just quiet: an error that named no field would also satisfy the assertion above.
    assert "store" in err and "server, database, username" in err


@pytest.mark.parametrize("command", ["serve", "supervise"])
def test_the_boot_path_reports_a_directory_service_config_without_a_traceback(
    command: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """``--service-config`` naming a DIRECTORY is an operator error, not a crash.

    Why a directory reaches the open at all, and why ``OSError`` has to be in the catch, are stated
    once at ``_load_service_settings``. What this pins is that the two SERVICE commands exit 2 with
    a reported line rather than a traceback, on the stream NSSM captures.

    It asserts the BEHAVIOUR rather than the exception class, because the class differs by platform
    and this test runs on both legs.
    """
    assert main([command, "--service-config", str(tmp_path)]) == 2
    assert capsys.readouterr().err.startswith("error: ")


# --- BACKLOG #1441: every non-serve subcommand logs through the PHI filter chain ----------------
#
# Before this fix, only `serve` and `supervise` (and any `--json` run) installed a root handler. Every
# other subcommand ran with none, so a WARNING-or-above record went to the standard library's
# `logging.lastResort`: no filters, no formatter, straight to stderr as written. These tests put the
# process into that shape and plant a synthetic PID segment. No real PHI.

_SYNTHETIC_PID = "PID|1||123456^^^HOSP^MR||DOE^JANE^Q||19800101|F"
# Two fragments of the segment that redaction must remove. Either one surviving is a leak.
_PID_FRAGMENTS = ("123456^^^HOSP", "DOE^JANE")
#: What main() is allowed to leave alone, because the subcommand configures logging itself. Pinned
#: here as an exact set so adding a name to the exemption is a visible edit to this file.
_SELF_CONFIGURING = frozenset({"serve", "supervise"})


@contextlib.contextmanager
def _handlerless_root() -> Iterator[logging.Logger]:
    """Strip the root logger to the shape a real CLI process starts in: no handlers at all.

    Entered inside the test BODY, not as a fixture: pytest's logging plugin re-attaches its capture
    handlers to the root logger at the start of each test phase, so a fixture that strips them in
    setup would watch them come back for the call (the same measurement
    ``tests/test_audit_offbox_tee.py::_handlerless_process`` records). Both the handler list and the
    level are restored on the way out, which also removes the root handler main() installed. The
    ``logging.lastResort`` main() replaces is put back by the conftest's ``root_logging_restored``,
    not here."""
    root = logging.getLogger()
    saved_handlers, saved_level = list(root.handlers), root.level
    root.handlers.clear()
    try:
        yield root
    finally:
        root.handlers[:] = saved_handlers
        root.setLevel(saved_level)


def _phi_logging_probe(seen: dict[str, object]) -> Callable[[argparse.Namespace], int]:
    """A stand-in subcommand body: records the root handlers it runs under, then logs one WARNING
    whose message AND attached traceback both carry the synthetic segment."""

    def probe(args: argparse.Namespace) -> int:
        seen["handlers"] = list(logging.getLogger().handlers)
        log = logging.getLogger("messagefoundry.store")
        try:
            raise ValueError(f"row rejected: {_SYNTHETIC_PID}")
        except ValueError:
            log.warning("probe: could not persist %s", _SYNTHETIC_PID, exc_info=True)
        return 0

    return probe


def _assert_redacted_on_stderr(capsys: pytest.CaptureFixture[str], command: str) -> str:
    """Assert the probe's record reached stderr redacted and stdout stayed empty; return stderr."""
    captured = capsys.readouterr()
    err = captured.err
    # The control: the record DID reach stderr. Without it an absent line would pass as redacted.
    assert "probe: could not persist" in err, (
        f"`{command}`: the WARNING never reached stderr: {err!r}"
    )
    assert "row rejected" in err, f"`{command}`: the traceback never reached stderr: {err!r}"
    for fragment in _PID_FRAGMENTS:
        assert fragment not in err, (
            f"`{command}` logged a WARNING with the synthetic PID segment unredacted, so it ran with "
            f"no filtered root handler (BACKLOG #1441). stderr was:\n{err}"
        )
    assert "[redacted]" in err
    # stdout is the data channel; a diagnostic must never land there.
    assert captured.out == "", f"`{command}` wrote a log record to stdout: {captured.out!r}"
    return err


def test_backup_warning_is_redacted_through_the_real_argument_parser(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The measured case from the ledger row, through real argparse and real dispatch. Only the
    subcommand body is replaced, so the record is deterministic."""
    seen: dict[str, object] = {}
    monkeypatch.setitem(cli_module._DISPATCH, "backup", _phi_logging_probe(seen))
    # Off, so the redaction asserted below is the root sink's and not the filtered lastResort's.
    monkeypatch.setattr(cli_module, "install_filtered_last_resort", lambda: None)
    argv = ["backup", "--db", str(tmp_path / "x.db"), "--destination", str(tmp_path / "out")]
    with _handlerless_root():
        assert main(argv) == 0
    _assert_redacted_on_stderr(capsys, "backup")
    # Exactly one sink, so the record is printed once, not once per handler.
    handlers = seen["handlers"]
    assert isinstance(handlers, list) and len(handlers) == 1


@pytest.mark.parametrize("command", sorted(set(cli_module._DISPATCH) - _SELF_CONFIGURING))
def test_every_subcommand_logs_through_the_phi_filter_chain(
    command: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The guard against a NEW subcommand skipping the handler. It walks ``_DISPATCH`` itself, so a
    subcommand added tomorrow is covered the day it is registered, with no edit here.

    ``parse_args`` is patched to return just the command, because every subparser has its own
    required arguments and this test is about what main() does around dispatch, not argparse."""
    seen: dict[str, object] = {}
    monkeypatch.setitem(cli_module._DISPATCH, command, _phi_logging_probe(seen))
    # Off, so the redaction asserted below is the root sink's and not the filtered lastResort's.
    monkeypatch.setattr(cli_module, "install_filtered_last_resort", lambda: None)
    monkeypatch.setattr(
        argparse.ArgumentParser,
        "parse_args",
        lambda self, args=None, namespace=None: argparse.Namespace(command=command),
    )
    with _handlerless_root():
        assert main([command]) == 0
    _assert_redacted_on_stderr(capsys, command)
    # Exactly one sink, so a record prints once. A second handler would double every line.
    handlers = seen["handlers"]
    assert isinstance(handlers, list) and len(handlers) == 1


def _calls(function: Callable[..., object], name: str) -> bool:
    """Whether ``function``'s body contains a real call to ``name``. An AST walk, so a comment or a
    docstring mentioning the name does not count, as it would for a substring search."""
    tree = ast.parse(textwrap.dedent(inspect.getsource(function)))
    return any(
        isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == name
        for node in ast.walk(tree)
    )


def test_the_logging_exemption_covers_only_subcommands_that_configure_their_own() -> None:
    """An exemption from main()'s handler is only safe for a subcommand that installs the chain
    itself. Pin the set, and prove each member really calls ``configure_logging``, so the exemption
    cannot be used as a way to skip the chain.

    What this does NOT prove is that the call comes before the subcommand's first log record. It
    does not for ``serve`` or ``supervise``, whose pre-configure windows
    ``_CONFIGURES_OWN_LOGGING`` describes. The child-process tests below cover them (BACKLOG
    #3768, #4716)."""
    assert cli_module._CONFIGURES_OWN_LOGGING == _SELF_CONFIGURING
    # Both controls read THIS test: it calls `_calls`, and it names configure_logging only in its
    # docstring and a message string, which must not count as a call.
    this_test = test_the_logging_exemption_covers_only_subcommands_that_configure_their_own
    assert _calls(this_test, "_calls")
    assert not _calls(this_test, "configure_logging")
    for command in _SELF_CONFIGURING:
        assert _calls(cli_module._DISPATCH[command], "configure_logging"), (
            f"`{command}` is exempt from main()'s filtered stderr handler but does not call "
            "configure_logging, so it would log through the unfiltered logging.lastResort."
        )


@pytest.mark.parametrize("command", sorted(_SELF_CONFIGURING))
def test_main_really_consults_the_exemption(command: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """The other half of the pin above: main() must READ the set. Without this, a main() that
    stopped checking it would still pass every other test here, since they all skip these names."""
    seen: dict[str, object] = {}
    monkeypatch.setitem(cli_module._DISPATCH, command, _phi_logging_probe(seen))
    monkeypatch.setattr(
        argparse.ArgumentParser,
        "parse_args",
        lambda self, args=None, namespace=None: argparse.Namespace(command=command),
    )
    with _handlerless_root():
        assert main([command]) == 0
    assert seen["handlers"] == [], f"main() installed a sink for exempt `{command}`"


# --- BACKLOG #3768: main() filters the window before a subcommand's handlers ------------------
#
# `serve` is exempt from main()'s sink and installs its handlers only after its settings, key and
# egress gates, so in that window a record no handler takes goes to `logging.lastResort`, which
# main() replaced with the filtered one before it parsed. These
# tests log in that window and read stderr. It is entered for real: `suppress_crash_dumps` is the
# first call `_serve` makes after its imports, and a `--service-config` naming a directory refuses
# the start before configure_logging runs. `lastResort` is process-wide; the conftest's
# `root_logging_restored` puts back the one each test found.


def _warn_in_serve_window(monkeypatch: pytest.MonkeyPatch, seen: dict[str, object]) -> None:
    """Make ``_serve``'s ``suppress_crash_dumps`` call log the synthetic segment at WARNING with a
    traceback carrying it, log it again on a logger that does not propagate, and log one INFO
    record on a logger whose own level lets INFO through."""
    import messagefoundry.crashdump as crashdump

    warn = _phi_logging_probe(seen)

    def probe() -> None:
        warn(argparse.Namespace())
        quiet = logging.getLogger("messagefoundry.test_serve_window_quiet")
        chatty = logging.getLogger("messagefoundry.test_serve_window_info")
        quiet.propagate = False
        chatty.setLevel(logging.INFO)
        try:
            quiet.warning("probe-quiet %s", _SYNTHETIC_PID)
            chatty.info("probe-info-line")
        finally:
            quiet.propagate = True
            chatty.setLevel(logging.NOTSET)

    monkeypatch.setattr(crashdump, "suppress_crash_dumps", probe)


def test_serve_redacts_a_warning_logged_before_its_handlers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A WARNING in ``serve``'s pre-configure window reaches stderr redacted, through the filtered
    ``lastResort``, from a logger that does not propagate too, and once each. The INFO record a
    lowered logger lets through is still not printed: lastResort's level is kept."""
    from messagefoundry.logging_setup import _FilteredLastResort

    seen: dict[str, object] = {}
    _warn_in_serve_window(monkeypatch, seen)
    with _handlerless_root():
        assert main(["serve", "--service-config", str(tmp_path)]) == 2
    err = _assert_redacted_on_stderr(capsys, "serve")
    assert err.count("probe: could not persist") == 1, err
    assert err.count("probe-quiet") == 1, err
    assert "probe-info-line" not in err, "the window printed below WARNING, as lastResort did not"
    assert "error: " in err  # the refusal: the run entered the window and left it before logging
    assert seen["handlers"] == []  # no root handler was added, so a handler's record is not doubled
    assert isinstance(logging.lastResort, _FilteredLastResort)


def test_serve_window_without_the_filtered_last_resort_leaks_the_same_value(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The control for the test above, through the same instrument. With the install taken out,
    the same records go to the stdlib's ``logging.lastResort`` and the synthetic segment reaches
    stderr whole, so the absence the test above asserts is the filter's doing and not a record
    that never arrived. The INFO record is absent here too: the level is the stdlib's."""
    from messagefoundry.logging_setup import _FilteredLastResort

    seen: dict[str, object] = {}
    _warn_in_serve_window(monkeypatch, seen)
    monkeypatch.setattr(cli_module, "install_filtered_last_resort", lambda: None)
    assert not isinstance(logging.lastResort, _FilteredLastResort)  # nothing earlier leaked one
    with _handlerless_root():
        assert main(["serve", "--service-config", str(tmp_path)]) == 2
    err = capsys.readouterr().err
    assert seen["handlers"] == []
    assert "probe: could not persist" in err and "probe-quiet" in err, err
    assert all(fragment in err for fragment in _PID_FRAGMENTS), err
    assert "probe-info-line" not in err
    assert "error: " in err  # the refusal, so the run left the window the same way


def _run_warning_driver(
    tmp_path: Path,
    name: str,
    body: str,
    *,
    returncode: int,
    handlers_line: str,
    leaks: bool = False,
    module: str = "messagefoundry.__main__",
) -> None:
    """Run ``body`` in a child after ``import logging`` and the CLI ``module``, as ``m``, then
    assert it reached main() with no root handler, printed ``handlers_line``, and logged the probe
    once, redacted, or whole where ``leaks`` says the child took the filter out (a control).
    ``body`` prints ``handlers_line`` itself, at the moment it means to measure."""
    import subprocess
    import sys

    driver = tmp_path / name
    driver.write_text(
        "import logging\n"
        f"import {module} as m\n"
        "print('handlers-before-main', len(logging.getLogger().handlers), flush=True)\n" + body,
        encoding="utf-8",
    )
    proc = subprocess.run(
        [sys.executable, str(driver)],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == returncode, f"rc={proc.returncode}\n{proc.stderr}"
    assert "handlers-before-main 0" in proc.stdout, proc.stdout
    assert handlers_line in proc.stdout, proc.stdout
    assert proc.stderr.count("probe: PID|") == 1, f"the WARNING did not print once: {proc.stderr!r}"
    for fragment in _PID_FRAGMENTS:
        assert (fragment in proc.stderr) is leaks, proc.stderr
        assert fragment not in proc.stdout, proc.stdout


#: The child's probe line: one WARNING carrying the synthetic segment, at four spaces of indent.
_CHILD_PROBE = (
    f"    logging.getLogger('messagefoundry.store').warning('probe: %s', {_SYNTHETIC_PID!r})\n"
)


def _child_window_probe(label: str) -> str:
    """A child ``def _probe():`` that prints ``label``, the root handler count and the type of
    ``logging.lastResort``, then logs the probe. The caller appends the body's last line."""
    return (
        "def _probe():\n"
        "    resort = type(logging.lastResort).__name__\n"
        f"    print({label!r}, len(logging.getLogger().handlers), resort, flush=True)\n"
        + _CHILD_PROBE
    )


def _warn_while_parsing(*, prefix: str = "") -> str:
    """A child body that logs the probe while main() builds its parser for ``serve``, before
    ``_serve`` runs, then exits 3 there, so nothing past the parse window is paid for."""
    return (
        prefix + _child_window_probe("parsing") + "    raise SystemExit(3)\n"
        "m._build_parser = _probe\n"
        "raise SystemExit(m.main(['serve']))\n"
    )


def test_a_real_serve_process_redacts_a_warning_while_it_parses_its_arguments(
    tmp_path: Path,
) -> None:
    """BACKLOG #3768: main() installs the filtered ``lastResort`` before it parses, so a WARNING
    logged while the parser is built, before ``_serve`` runs, reaches stderr redacted."""
    _run_warning_driver(
        tmp_path,
        "warn_while_parsing.py",
        _warn_while_parsing(),
        returncode=3,
        handlers_line="parsing 0 _FilteredLastResort",
    )


def test_a_real_serve_process_without_the_install_leaks_while_it_parses(tmp_path: Path) -> None:
    """The control for the test above, through the same child: with the install taken out, the
    same WARNING meets the stdlib's own ``lastResort`` and the synthetic segment reaches stderr
    whole, so the absence above is the filter's doing and not a record that never arrived."""
    _run_warning_driver(
        tmp_path,
        "leak_while_parsing.py",
        _warn_while_parsing(prefix="m.install_filtered_last_resort = lambda: None\n"),
        returncode=3,
        handlers_line="parsing 0 _StderrHandler",
        leaks=True,
    )


def _warn_in_supervise_window(*, prefix: str = "") -> str:
    """A child body whose probe stands in for ``supervise``'s remote-debug guard, the first thing
    it runs before its own ``configure_logging``, then exits 3 before anything is supervised."""
    return (
        prefix + _child_window_probe("window") + "    raise SystemExit(3)\n"
        "m.install_remote_debug_guard = _probe\n"
        "raise SystemExit(m.main(['supervise']))\n"
    )


def test_a_real_supervise_process_redacts_a_warning_before_its_handlers(tmp_path: Path) -> None:
    """BACKLOG #4716: ``supervise`` logs before its own ``configure_logging`` too, and that window
    now meets the filtered ``lastResort``."""
    _run_warning_driver(
        tmp_path,
        "warn_in_the_supervise_window.py",
        _warn_in_supervise_window(),
        returncode=3,
        handlers_line="window 0 _FilteredLastResort",
    )


def test_a_real_supervise_process_without_the_install_leaks(tmp_path: Path) -> None:
    """The control for the test above: with the install taken out, the same WARNING meets the
    stdlib's own ``lastResort`` and the synthetic segment reaches stderr whole."""
    _run_warning_driver(
        tmp_path,
        "leak_in_the_supervise_window.py",
        _warn_in_supervise_window(prefix="m.install_filtered_last_resort = lambda: None\n"),
        returncode=3,
        handlers_line="window 0 _StderrHandler",
        leaks=True,
    )


def test_a_real_serve_process_redacts_a_warning_before_its_handlers(tmp_path: Path) -> None:
    """The premise the in-process ``serve`` tests stand on, measured in a child: a real process
    reaches ``_serve`` with no root handler and with the filtered ``lastResort`` main() installed,
    so the WARNING reaches stderr redacted. The child exits 2 on the directory
    ``--service-config``."""
    _run_warning_driver(
        tmp_path,
        "warn_in_the_serve_window.py",
        "import messagefoundry.crashdump as crashdump\n"
        + _child_window_probe("window")
        + "crashdump.suppress_crash_dumps = _probe\n"
        f"raise SystemExit(m.main(['serve', '--service-config', {str(tmp_path)!r}]))\n",
        returncode=2,
        handlers_line="window 0 _FilteredLastResort",
    )


def test_a_real_cli_process_starts_with_no_root_handler_and_redacts(tmp_path: Path) -> None:
    """The fix rests on one premise: a real ``python -m messagefoundry`` process reaches main() with
    NO root handler, so main() installs its sink. Every in-process test above creates that shape by
    hand. This runs a child, not ``--json`` (which has its own path, #1489), so the premise is
    measured. If an import ever started adding a root handler, main() would skip its sink and the
    in-process tests would stay green."""
    _run_warning_driver(
        tmp_path,
        "warn_in_a_subcommand.py",
        "def _probe(args):\n"
        "    print('handlers-at-dispatch', len(logging.getLogger().handlers), flush=True)\n"
        + _CHILD_PROBE
        + "    return 0\n"
        "m._DISPATCH['ai-policy'] = _probe\n"
        "raise SystemExit(m.main(['ai-policy']))\n",
        returncode=0,
        handlers_line="handlers-at-dispatch 1",
    )


def test_a_host_that_already_configured_logging_is_left_alone(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """main() adds a sink only when the root has NONE. A process that already has one, an embedding
    host or pytest's own capture, keeps its handlers. That is also why the `caplog` tests in this
    suite keep capturing: replacing the root handlers would empty them, as the ledger row measured."""
    seen: dict[str, object] = {}
    monkeypatch.setitem(cli_module._DISPATCH, "backup", _phi_logging_probe(seen))
    before = list(logging.getLogger().handlers)
    with caplog.at_level(logging.WARNING):
        assert main(["backup"]) == 0
    assert seen["handlers"] == before  # what the subcommand ran under
    assert list(logging.getLogger().handlers) == before
    assert any("probe: could not persist" in r.getMessage() for r in caplog.records)


# BACKLOG #1967: this file's serve fixtures test other gates, so they bound the two warn-only
# retention tiers that ship with no window (tests/conftest.py, bounded_warn_only_retention).
pytestmark = pytest.mark.usefixtures("bounded_warn_only_retention", "verified_log_forwarding")


def test_admin_unlock_account_read_refusal_says_what_the_open_may_have_changed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """BACKLOG #5067: the account read follows a full open, which may have written, so a refused
    read does not say nothing was written.

    Mutation: print "nothing was written" again in admin-unlock's read-refused arm."""
    from messagefoundry.store.crypto import CipherError
    from messagefoundry.store.store import MessageStore

    monkeypatch.chdir(tmp_path)
    setenv_at_rest_opt_out(monkeypatch)
    db = tmp_path / "unlock-read.db"
    _seed_locked(db, locked_until=None)

    async def refusing(*_a: object, **_k: object) -> object:
        raise CipherError("synthetic account read refusal")

    monkeypatch.setattr(MessageStore, "get_user_by_username", refusing)
    assert main(["admin-unlock", "--username", "admin", "--db", str(db), "--json"]) == 1
    error = json.loads(capsys.readouterr().out)["error"]
    assert "the store refused to read the account" in error, error
    assert "did not land" in error and "nothing was written" not in error.lower(), error
