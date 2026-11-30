# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Tests for the ADR 0144 ``handler-security`` advisory lint (``_check_handler_security``).

The check is a stdlib-``ast`` scan over the config-dir Router/Handler modules with four rule
families (phi-to-log, unsafe-db-lookup, ambient-authority, impure-transform). It is **advisory**
(never blocks) and a documented compensating control for ASVS 15.2.5 / 15.2.4. Snippets are only
``ast.parse``-d, never imported/executed, so undefined names (``handler``/``Send``/``db_lookup``)
are fine.
"""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from messagefoundry.checks import (
    CheckResult,
    _check_handler_security,
    _shipped_dep_import_roots,
)

# (name, rule_id, expect_flagged, snippet) — the calibrated matrix from the ADR 0144 spec. Each rule
# has at least one positive (should flag) and one negative (must not flag) case.
CASES: list[tuple[str, str, bool, str]] = [
    (
        "phi_pos_log_info_bare_msg",
        "phi-to-log",
        True,
        """
        import logging
        log = logging.getLogger(__name__)

        @handler("h")
        def h(msg):
            log.info("got %s", msg)
            return Send("OB", msg)
        """,
    ),
    (
        "phi_pos_print_raw",
        "phi-to-log",
        True,
        """
        @handler("h")
        def h(msg):
            print(f"body={msg.raw}")
            return Send("OB", msg)
        """,
    ),
    (
        "phi_neg_fstring_to_send_not_log",
        "phi-to-log",
        False,
        """
        from html import escape

        @handler("h")
        def h(msg):
            body = f"<m>{escape(msg.encode())}</m>"
            return Send("OB", body)
        """,
    ),
    (
        "phi_neg_debug_and_constant",
        "phi-to-log",
        False,
        """
        import logging
        log = logging.getLogger(__name__)

        @handler("h")
        def h(msg):
            log.info("handler started")
            log.debug(msg)
            return Send("OB", msg)
        """,
    ),
    (
        "db_pos_fstring_statement",
        "unsafe-db-lookup",
        True,
        """
        @handler("h")
        def h(msg):
            rows = db_lookup("MPI", f"select * from p where mrn = '{msg['PID-3.1']}'")
            return Send("OB", msg)
        """,
    ),
    (
        "fhir_pos_path_fstring",
        "unsafe-db-lookup",
        True,
        # #1243 removed the flat '?'-query this used to interpolate into, so the fixture now
        # interpolates the PATH -- a live injection vector (it is what #1240's path-segment grammar
        # gates defend), not a retired one. The rule reads args[1] either way.
        """
        @handler("h")
        def h(msg):
            res = fhir_lookup("epic", f"Patient/{msg['PID-3.1']}")
            return Send("OB", msg)
        """,
    ),
    (
        "db_neg_literal_stmt_params",
        "unsafe-db-lookup",
        False,
        """
        @handler("h")
        def h(msg):
            rows = db_lookup("MPI", "select npi from provider where mrn = :mrn", {"mrn": msg["PID-3.1"]})
            return Send("OB", msg)
        """,
    ),
    (
        "fhir_neg_structured_params",
        "unsafe-db-lookup",
        False,
        """
        @handler("h")
        def h(msg):
            # An f-string in a params VALUE is still not flagged (the rule reads the query/path
            # argument only). The '|' idiom that used to be written here is gone: since BACKLOG
            # #1243 a plain str value carrying a FHIR separator is refused at run time, and the
            # system half of a token is stated with FhirToken instead.
            res = fhir_lookup("epic", "Patient", {"identifier": f"{msg['PID-3.1']}"})
            return Send("OB", msg)
        """,
    ),
    (
        "amb_pos_subprocess",
        "ambient-authority",
        True,
        """
        import subprocess

        @handler("h")
        def h(msg):
            subprocess.run(["logger", msg.encode()])
            return Send("OB", msg)
        """,
    ),
    (
        "amb_pos_open_write",
        "ambient-authority",
        True,
        """
        @handler("h")
        def h(msg):
            open("/tmp/out.hl7", "w").write(msg.encode())
            return Send("OB", msg)
        """,
    ),
    (
        # __import__ intentionally omitted (it is a genuine ambient-authority hit; the spec's
        # calibration flagged that keeping it here would make this negative case flag).
        "amb_neg_pure_stdlib_and_reads",
        "ambient-authority",
        False,
        """
        import hashlib

        @handler("h")
        def h(msg):
            digest = hashlib.sha256(msg.raw_bytes).hexdigest()
            row = db_lookup("MPI", "select 1", {"id": msg["PID-3.1"]})
            return Send("OB", msg)
        """,
    ),
    (
        "impure_pos_time_time_in_handler",
        "impure-transform",
        True,
        """
        import time

        @handler("h")
        def h(msg):
            stamp = time.time()
            return Send("OB", msg)
        """,
    ),
    (
        "impure_pos_uuid4_in_handler",
        "impure-transform",
        True,
        """
        import uuid

        @handler("h")
        def h(msg):
            cid = uuid.uuid4().hex
            return Send("OB", msg)
        """,
    ),
    (
        "impure_neg_strftime_gmtime_in_handler",
        "impure-transform",
        False,
        """
        import time

        @handler("h")
        def h(msg):
            ts = time.strftime("%Y%m%d", time.gmtime(0))
            return Send("OB", msg)
        """,
    ),
    (
        "impure_neg_time_time_in_undecorated_helper",
        "impure-transform",
        False,
        """
        import time

        def build(pdf, ingest_time=None):
            return time.strftime("%Y%m%d%H%M%S", time.gmtime(ingest_time if ingest_time is not None else time.time()))
        """,
    ),
    # --- review-driven additions ---------------------------------------------------------------
    # @router is scanned by the decorated-scope rules too (not just @handler).
    (
        "router_pos_phi_to_log",
        "phi-to-log",
        True,
        """
        @router("r")
        def r(msg):
            print(msg.raw)
            return "h"
        """,
    ),
    (
        "router_pos_impure",
        "impure-transform",
        True,
        """
        import time

        @router("r")
        def r(msg):
            stamp = time.time()
            return "h"
        """,
    ),
    (
        "router_neg_clean",
        "phi-to-log",
        False,
        """
        @router("r")
        def r(msg):
            return "h" if msg else "drop"
        """,
    ),
    # unsafe-db-lookup: dotted-call form and keyword statement=/query= form.
    (
        "db_pos_dotted_call",
        "unsafe-db-lookup",
        True,
        """
        @handler("h")
        def h(msg):
            mf.db_lookup("MPI", f"select {msg['PID-3.1']}")
            return Send("OB", msg)
        """,
    ),
    (
        "db_pos_keyword_statement",
        "unsafe-db-lookup",
        True,
        """
        @handler("h")
        def h(msg):
            db_lookup("MPI", statement=f"select {msg['PID-3.1']}")
            return Send("OB", msg)
        """,
    ),
    (
        "fhir_pos_keyword_query",
        "unsafe-db-lookup",
        True,
        # #1243: keyword form, interpolated PATH (see fhir_pos_path_fstring). The rule honours the
        # query= keyword as well as the 2nd positional, which is the property this case pins.
        """
        @handler("h")
        def h(msg):
            fhir_lookup("epic", query=f"Patient/{msg['PID-3.1']}")
            return Send("OB", msg)
        """,
    ),
    # whole-file rules fire in an UNDECORATED helper / at module level, not only in a @handler body.
    (
        "amb_pos_undecorated_helper",
        "ambient-authority",
        True,
        """
        import subprocess

        def _helper(cmd):
            subprocess.run(cmd)
        """,
    ),
    (
        "db_pos_undecorated_helper",
        "unsafe-db-lookup",
        True,
        """
        def _enrich(msg):
            return db_lookup("MPI", f"select {msg['PID-3.1']}")
        """,
    ),
    # phi-to-log discriminates on the message symbol: an INFO log of a non-message local is clean.
    (
        "phi_neg_non_message_local",
        "phi-to-log",
        False,
        """
        import logging
        log = logging.getLogger(__name__)

        @handler("h")
        def h(msg):
            n = 5
            log.info("count=%s", n)
            return []
        """,
    ),
    # MUST-FIX: an attribute-level call on a NON-logger receiver (FHIR/ACK builder, warnings) is not a
    # log sink, even when it references the message.
    (
        "phi_neg_builder_error_receiver",
        "phi-to-log",
        False,
        """
        @handler("h")
        def h(msg):
            outcome = OperationOutcome.construct()
            outcome.error(f"Patient {msg['PID-3.1']} not found")
            return Send("OB", outcome.json())
        """,
    ),
    (
        "phi_neg_warnings_warn",
        "phi-to-log",
        False,
        """
        import warnings

        @handler("h")
        def h(msg):
            warnings.warn(f"no OBX in {msg.control_id}")
            return Send("OB", msg)
        """,
    ),
    (
        "phi_pos_fatal_and_extra",
        "phi-to-log",
        True,
        """
        import logging
        log = logging.getLogger(__name__)

        @handler("h")
        def h(msg):
            log.info("processed", extra={"mrn": msg["PID-3.1"]})
            log.fatal(msg.raw)
            return Send("OB", msg)
        """,
    ),
    # ambient-authority: pathlib mutators + attribute .open("w"), shutil, socket egress vs read-only.
    (
        "amb_pos_pathlib_unlink",
        "ambient-authority",
        True,
        """
        from pathlib import Path

        @handler("h")
        def h(msg):
            Path("/tmp/scratch.hl7").unlink()
            return Send("OB", msg)
        """,
    ),
    (
        "amb_pos_pathlib_open_write",
        "ambient-authority",
        True,
        """
        from pathlib import Path

        @handler("h")
        def h(msg):
            Path("/tmp/out.hl7").open("w")
            return Send("OB", msg)
        """,
    ),
    (
        "amb_pos_shutil_copy",
        "ambient-authority",
        True,
        """
        import shutil

        @handler("h")
        def h(msg):
            shutil.copy("/tmp/a", "/tmp/b")
            return Send("OB", msg)
        """,
    ),
    (
        "amb_pos_socket_connect",
        "ambient-authority",
        True,
        """
        import socket

        @handler("h")
        def h(msg):
            socket.create_connection(("host", 1))
            return Send("OB", msg)
        """,
    ),
    (
        "amb_neg_socket_readonly_hostname",
        "ambient-authority",
        False,
        """
        import socket

        @handler("h")
        def h(msg):
            msg.set("MSH-3", socket.gethostname())
            return Send("OB", msg)
        """,
    ),
    # unsafe-db-lookup constant-folds a pure-literal concat (no injected value) but still nudges on a
    # trusted-identifier concat (the documented advisory FP).
    (
        "db_neg_constant_only_concat",
        "unsafe-db-lookup",
        False,
        """
        @handler("h")
        def h(msg):
            db_lookup("db", "select a " + "from b")
            return Send("OB", msg)
        """,
    ),
    (
        "db_pos_identifier_concat_documented_fp",
        "unsafe-db-lookup",
        True,
        """
        TABLE = "provider_v2"

        @handler("h")
        def h(msg):
            db_lookup("clarity", "select npi from " + TABLE + " where mrn = :mrn", {"mrn": msg["PID-3.1"]})
            return Send("OB", msg)
        """,
    ),
    # --- unsafe-db-lookup: a statement COMPOSED BEFORE the call (BACKLOG #1658) ------------------
    #
    # The rule used to read the call's own statement expression and nothing else, so every shape that
    # built the statement a line earlier went unseen — which is the ordinary way to write a long one,
    # and what a `dedent` or a `join` produces. Each positive arm below was measured MISSED before
    # this change; the negatives pin that resolving a name did not turn a literal into a finding.
    (
        "db_pos_assign_then_pass_fstring",
        "unsafe-db-lookup",
        True,
        """
        @handler("h")
        def h(msg):
            stmt = f"select npi from provider where mrn = '{msg['PID-3.1']}'"
            return db_lookup("MPI", stmt)
        """,
    ),
    (
        "db_pos_assign_then_pass_percent",
        "unsafe-db-lookup",
        True,
        """
        @handler("h")
        def h(msg):
            stmt = "select npi from provider where mrn = '%s'" % msg["PID-3.1"]
            return db_lookup("MPI", stmt)
        """,
    ),
    (
        "db_pos_augassign_build",
        "unsafe-db-lookup",
        True,
        """
        @handler("h")
        def h(msg):
            stmt = "select npi from provider "
            stmt += "where mrn = '" + msg["PID-3.1"] + "'"
            return db_lookup("MPI", stmt)
        """,
    ),
    (
        "db_pos_dedent_wrap",
        "unsafe-db-lookup",
        True,
        """
        from textwrap import dedent

        @handler("h")
        def h(msg):
            stmt = dedent(f"select npi from provider where mrn = '{msg['PID-3.1']}'")
            return db_lookup("MPI", stmt)
        """,
    ),
    (
        "db_pos_join_of_parts",
        "unsafe-db-lookup",
        True,
        """
        @handler("h")
        def h(msg):
            parts = ["select npi from provider", f"where mrn = '{msg['PID-3.1']}'"]
            return db_lookup("MPI", " ".join(parts))
        """,
    ),
    (
        "db_pos_conditional_expression",
        "unsafe-db-lookup",
        True,
        """
        @handler("h")
        def h(msg):
            stmt = f"select npi from p where mrn='{msg['PID-3.1']}'" if msg else "select 1"
            return db_lookup("MPI", stmt)
        """,
    ),
    (
        "db_pos_module_level_composition",
        "unsafe-db-lookup",
        True,
        # A module-level constant is visible inside the handler, so the concat still reads as composed.
        """
        PREFIX = "select npi from provider where mrn = "

        @handler("h")
        def h(msg):
            return db_lookup("MPI", PREFIX + msg["PID-3.1"])
        """,
    ),
    (
        "db_neg_assign_then_pass_literal",
        "unsafe-db-lookup",
        False,
        """
        @handler("h")
        def h(msg):
            stmt = "select npi from provider where mrn = :mrn"
            return db_lookup("MPI", stmt, {"mrn": msg["PID-3.1"]})
        """,
    ),
    (
        "db_neg_module_constant_by_name",
        "unsafe-db-lookup",
        False,
        """
        STMT = "select npi from provider where mrn = :mrn"

        @handler("h")
        def h(msg):
            return db_lookup("MPI", STMT, {"mrn": msg["PID-3.1"]})
        """,
    ),
    (
        "db_neg_dedent_of_a_literal",
        "unsafe-db-lookup",
        False,
        """
        from textwrap import dedent

        @handler("h")
        def h(msg):
            stmt = dedent("select npi from provider where mrn = :mrn")
            return db_lookup("MPI", stmt, {"mrn": msg["PID-3.1"]})
        """,
    ),
    (
        "db_neg_join_of_literal_parts",
        "unsafe-db-lookup",
        False,
        """
        @handler("h")
        def h(msg):
            parts = ["select npi", "from provider", "where mrn = :mrn"]
            return db_lookup("MPI", " ".join(parts), {"mrn": msg["PID-3.1"]})
        """,
    ),
    (
        "db_neg_self_referential_name_terminates",
        "unsafe-db-lookup",
        False,
        # A name bound through itself must terminate the resolution walk, not recurse forever.
        """
        @handler("h")
        def h(msg):
            stmt = stmt
            return db_lookup("MPI", stmt)
        """,
    ),
    # impure-transform is gated on a real imported module — a local shadowing `secrets` is clean.
    (
        "impure_neg_secrets_local_shadow",
        "impure-transform",
        False,
        """
        @handler("h")
        def h(msg):
            secrets = load_partner_config(msg)
            token = secrets.get("token")
            return Send("OB", msg)
        """,
    ),
    (
        "impure_pos_secrets_imported",
        "impure-transform",
        True,
        """
        import secrets

        @handler("h")
        def h(msg):
            tok = secrets.token_hex()
            return Send("OB", msg)
        """,
    ),
    (
        "impure_pos_time_localtime_noarg",
        "impure-transform",
        True,
        """
        import time

        @handler("h")
        def h(msg):
            now = time.localtime()
            return Send("OB", msg)
        """,
    ),
    # scope leak fix: a wall-clock default arg is import-time, not per-message impurity — not flagged.
    (
        "impure_neg_default_arg_is_import_time",
        "impure-transform",
        False,
        """
        import time

        @handler("h")
        def h(msg, _t=time.time()):
            return Send("OB", msg)
        """,
    ),
    # --- Increment 2: unvetted-import (supply-chain / slopsquat) ---------------------------------
    (
        "unvetted_pos_third_party",
        "unvetted-import",
        True,
        """
        import reqwest

        @handler("h")
        def h(msg):
            return Send("OB", msg)
        """,
    ),
    (
        "unvetted_neg_stdlib",
        "unvetted-import",
        False,
        """
        import json
        import hashlib
        from html import escape

        @handler("h")
        def h(msg):
            return Send("OB", msg)
        """,
    ),
    (
        "unvetted_neg_first_party",
        "unvetted-import",
        False,
        """
        from messagefoundry import Send, handler

        @handler("h")
        def h(msg):
            return Send("OB", msg)
        """,
    ),
    (
        "unvetted_neg_shipped_dep",
        "unvetted-import",
        False,
        """
        import tomlkit

        @handler("h")
        def h(msg):
            return Send("OB", msg)
        """,
    ),
    (
        "unvetted_pos_from_import",
        "unvetted-import",
        True,
        """
        from reqwest import get

        @handler("h")
        def h(msg):
            return Send("OB", msg)
        """,
    ),
    (
        "unvetted_pos_dotted",
        "unvetted-import",
        True,
        """
        import reqwest.client

        @handler("h")
        def h(msg):
            return Send("OB", msg)
        """,
    ),
    (
        "unvetted_neg_type_checking_guarded",
        "unvetted-import",
        False,
        """
        from __future__ import annotations
        from typing import TYPE_CHECKING

        if TYPE_CHECKING:
            import pandas

        @handler("h")
        def h(msg):
            return Send("OB", msg)
        """,
    ),
    # --- BACKLOG #337: constant getattr indirection is spliced in _dotted_call_name -------------
    # A constant getattr(mod, "name") indirection now resolves (getattr(os, "system") -> os.system),
    # so it is flagged like the bare dotted call; a dynamic getattr(os, name) stays unresolved.
    (
        "amb_pos_getattr_os_system",
        "ambient-authority",
        True,
        """
        import os

        @handler("h")
        def h(msg):
            getattr(os, "system")("id")
            return Send("OB", msg)
        """,
    ),
    (
        "amb_neg_getattr_dynamic_attr",
        "ambient-authority",
        False,
        """
        import os

        @handler("h")
        def h(msg):
            name = msg["PID-3.1"]
            getattr(os, name)("x")
            return Send("OB", msg)
        """,
    ),
    # The splice feeds impure-transform too (shared _dotted_call_name), still import-gated on `time`.
    (
        "impure_pos_getattr_time_time",
        "impure-transform",
        True,
        """
        import time

        @handler("h")
        def h(msg):
            stamp = getattr(time, "time")()
            return Send("OB", msg)
        """,
    ),
    # --- BACKLOG #337: phi-to-log widened to undecorated `_*` transform helpers -----------------
    # The decompose-by-role convention steers PHI handling into undecorated helpers, so phi-to-log
    # must reach them; it still keys on the first positional parameter as the message symbol.
    (
        "phi_pos_undecorated_helper_logs_msg",
        "phi-to-log",
        True,
        """
        import logging
        log = logging.getLogger(__name__)

        def apply(msg):
            log.info("transforming %s", msg.raw)
        """,
    ),
]


def _run(tmp_path: Path, snippet: str) -> CheckResult:
    (tmp_path / "feed.py").write_text(textwrap.dedent(snippet), encoding="utf-8")
    return _check_handler_security(tmp_path)


@pytest.mark.parametrize(
    ("name", "rule_id", "expect_flagged", "snippet"), CASES, ids=[c[0] for c in CASES]
)
def test_handler_security_matrix(
    tmp_path: Path, name: str, rule_id: str, expect_flagged: bool, snippet: str
) -> None:
    result = _run(tmp_path, snippet)
    if expect_flagged:
        assert not result.skipped, f"{name}: expected a finding, got skipped ({result.detail!r})"
        # tag is `[rule]` or `[rule:detail]` (unvetted-import carries the module), so match the prefix.
        assert f"[{rule_id}" in result.detail, (
            f"{name}: expected a {rule_id} finding in {result.detail!r}"
        )
    else:
        # A negative case must produce no finding at all → the check skips with 'no findings'.
        assert result.skipped, f"{name}: expected no finding, got {result.detail!r}"


def test_advisory_is_never_blocking(tmp_path: Path) -> None:
    # Even a flagged file is advisory: required=False and blocking=False, ok=True with findings —
    # exactly like _check_raise_fstring, so the gate's "0 iff no required check failed" is preserved.
    result = _run(
        tmp_path,
        """
        import subprocess

        @handler("h")
        def h(msg):
            subprocess.run(["x"])
            return Send("OB", msg)
        """,
    )
    assert not result.skipped
    assert result.required is False
    assert result.blocking is False
    assert result.ok is True


def test_broken_module_is_skipped_not_crashed(tmp_path: Path) -> None:
    (tmp_path / "broken.py").write_text("def (:\n", encoding="utf-8")
    result = _check_handler_security(tmp_path)  # a SyntaxError file is validate's job
    assert result.skipped


def test_not_a_config_dir(tmp_path: Path) -> None:
    single = tmp_path / "x.py"
    single.write_text("x = 1\n", encoding="utf-8")
    result = _check_handler_security(single)  # a file, not a dir
    assert result.skipped
    assert "not a config dir" in result.detail


def test_multiple_findings_are_all_reported(tmp_path: Path) -> None:
    result = _run(
        tmp_path,
        """
        import subprocess

        @handler("h")
        def h(msg):
            print(msg.raw)
            rows = db_lookup("db", f"select {msg['PID-3.1']}")
            subprocess.run(["x"])
            return Send("OB", msg)
        """,
    )
    assert not result.skipped
    assert "[phi-to-log]" in result.detail
    assert "[unsafe-db-lookup]" in result.detail
    assert "[ambient-authority]" in result.detail


def test_handler_with_no_positional_param_does_not_crash(tmp_path: Path) -> None:
    # A decorated function with no positional param (msg_sym is None) must not IndexError — that would
    # turn an advisory (never-block) check into a hard crash of the whole commit/CI gate.
    result = _run(
        tmp_path,
        """
        @handler("h")
        def h():
            print("start")
            return []
        """,
    )
    assert result.skipped


def test_nested_decorated_function_is_counted_once(tmp_path: Path) -> None:
    result = _run(
        tmp_path,
        """
        import time

        @router("r")
        def r(msg):
            @handler("h")
            def inner(m):
                return time.time()
            return "h"
        """,
    )
    # The inner time.time() is scanned under `inner` exactly once (no outer/inner double-count).
    assert result.detail.count("[impure-transform]") == 1


# One representative snippet per distinct deny-list code path, so a typo/deletion in a rule set is
# caught — for a security deny-list, completeness is the value.
DENYLIST_COVERAGE: list[tuple[str, str, str]] = [
    ("ambient-authority", "eval_bare", 'def f():\n    return eval("1")\n'),
    ("ambient-authority", "exec_bare", 'def f():\n    exec("x=1")\n'),
    ("ambient-authority", "dunder_import", 'def f():\n    __import__("os")\n'),
    ("ambient-authority", "os_system", 'import os\n\ndef f():\n    os.system("id")\n'),
    ("ambient-authority", "os_execv", 'import os\n\ndef f():\n    os.execv("/bin/sh", [])\n'),
    (
        "ambient-authority",
        "os_posix_spawn",
        'import os\n\ndef f():\n    os.posix_spawn("/bin/sh", [], {})\n',
    ),
    (
        "ambient-authority",
        "urllib_request",
        'import urllib.request\n\ndef f():\n    urllib.request.urlopen("http://x")\n',
    ),
    (
        "ambient-authority",
        "http_client",
        'import http.client\n\ndef f():\n    http.client.HTTPConnection("x")\n',
    ),
    (
        "ambient-authority",
        "importlib",
        'import importlib\n\ndef f():\n    importlib.import_module("os")\n',
    ),
    ("ambient-authority", "pickle", 'import pickle\n\ndef f():\n    pickle.loads(b"")\n'),
    (
        "impure-transform",
        "random",
        'import random\n\n@handler("h")\ndef h(msg):\n    random.random()\n    return []\n',
    ),
    (
        "impure-transform",
        "uuid1",
        'import uuid\n\n@handler("h")\ndef h(msg):\n    uuid.uuid1()\n    return []\n',
    ),
    (
        "impure-transform",
        "datetime_now",
        '@handler("h")\ndef h(msg):\n    datetime.now()\n    return []\n',
    ),
    (
        "impure-transform",
        "os_urandom",
        'import os\n\n@handler("h")\ndef h(msg):\n    os.urandom(8)\n    return []\n',
    ),
]


@pytest.mark.parametrize(
    ("rule_id", "name", "snippet"), DENYLIST_COVERAGE, ids=[c[1] for c in DENYLIST_COVERAGE]
)
def test_denylist_member_flags(tmp_path: Path, rule_id: str, name: str, snippet: str) -> None:
    (tmp_path / "feed.py").write_text(snippet, encoding="utf-8")
    result = _check_handler_security(tmp_path)
    assert not result.skipped, f"{name}: expected a {rule_id} finding"
    assert f"[{rule_id}]" in result.detail, f"{name}: {result.detail!r}"


# BACKLOG #5382, the lint half: file writes the ambient-authority lint used to miss. Every path below
# is free of the letters w, a, x and +, so none is flagged by reading the PATH as the mode, which is
# what the old `X.open` slot-0 reading did for codecs.open and io.open. The exceptions include at
# least the `*_letters_after_colon` and `*_tarfile_*` slot-0 cases, which pin the slot-0 reading
# still made on a receiver not known to be a path.
FILE_EGRESS_FLAGGED: list[tuple[str, str]] = [
    ("open_mode_variable", 'def f(msg, mode):\n    open("/tmp/in.hl7", mode)\n'),
    ("open_mode_keyword_variable", 'def f(msg, m):\n    open("/tmp/in.hl7", mode=m)\n'),
    ("open_mode_splat", 'def f(msg, opts):\n    open("/tmp/in.hl7", **opts)\n'),
    ("open_args_splat", "def f(msg, args):\n    open(*args)\n"),
    (
        "codecs_open_mode_slot",
        'import codecs\n\ndef f(msg):\n    codecs.open("/tmp/in.hl7", "w")\n',
    ),
    ("io_open_mode_slot", 'import io\n\ndef f(msg):\n    io.open("/tmp/in.hl7", "w")\n'),
    ("gzip_open_mode_slot", 'import gzip\n\ndef f(msg):\n    gzip.open("/tmp/in.hl7", "wt")\n'),
    ("os_fdopen", 'import os\n\ndef f(msg):\n    os.fdopen(3, "w")\n'),
    (
        "builtins_module_alias",
        'import builtins as b\n\ndef f(msg):\n    b.open("/tmp/in.hl7", "w")\n',
    ),
    (
        "open_import_alias",
        'from builtins import open as bopen\n\ndef f(msg):\n    bopen("/tmp/in.hl7", "w")\n',
    ),
    (
        "codecs_open_import_alias",
        'from codecs import open as copen\n\ndef f(msg):\n    copen("/tmp/in.hl7", "w")\n',
    ),
    ("open_name_alias", 'opener = open\n\ndef f(msg):\n    opener("/tmp/in.hl7", "w")\n'),
    (
        "io_open_name_alias",
        'import io\n\nopener = io.open\n\ndef f(msg):\n    opener("/tmp/in.hl7", "w")\n',
    ),
    ("os_write", "import os\n\ndef f(msg):\n    os.write(3, msg.raw)\n"),
    ("os_write_import_alias", "from os import write as w\n\ndef f(msg):\n    w(3, msg.raw)\n"),
    ("os_module_alias_write", "import os as o\n\ndef f(msg):\n    o.write(3, msg.raw)\n"),
    ("tempfile_named", "import tempfile\n\ndef f(msg):\n    tempfile.NamedTemporaryFile()\n"),
    ("tempfile_mkstemp", "import tempfile\n\ndef f(msg):\n    tempfile.mkstemp()\n"),
    (
        "tempfile_import_alias",
        "from tempfile import TemporaryFile as T\n\ndef f(msg):\n    T()\n",
    ),
    (
        "shutil_module_alias",
        'import shutil as sh\n\ndef f(msg):\n    sh.copy("/tmp/i", "/tmp/o")\n',
    ),
    (
        "shutil_from_import",
        'from shutil import copyfile\n\ndef f(msg):\n    copyfile("/tmp/i", "/tmp/o")\n',
    ),
    (
        "path_open_mode_variable",
        'from pathlib import Path\n\ndef f(msg, mode):\n    Path("/tmp/in.hl7").open(mode)\n',
    ),
    (
        "path_name_open_mode_variable",
        'from pathlib import Path\n\ndef f(msg, mode):\n    p = Path("/tmp/in.hl7")\n'
        "    p.open(mode)\n",
    ),
    (
        "path_div_open_mode_variable",
        'from pathlib import Path\n\ndef f(msg, mode):\n    (Path("/tmp") / "in.hl7").open(mode)\n',
    ),
    ("receiver_open_mode_slot_one", 'def f(msg, zf):\n    zf.open("in.hl7", "w")\n'),
    ("receiver_open_mode_slot_one_variable", 'def f(msg, zf, m):\n    zf.open("in.hl7", m)\n'),
    # Scope-blind bindings keep every reading: a name aliased to an opener module, or bound to a path,
    # somewhere else in the file still gets the reading its own call calls for.
    (
        "module_alias_name_reused_as_param",
        'import gzip as zf\n\ndef a(msg):\n    zf.open("/tmp/i")\n\n'
        'def b(msg, zf):\n    zf.open("w")\n',
    ),
    ("module_bound_by_assignment", 'import io\n\nx = io\n\ndef f(msg):\n    x.open("w")\n'),
    (
        "path_name_reused_as_param",
        'from pathlib import Path\n\ndef a(msg):\n    p = Path("/tmp/i")\n    return p\n\n'
        'def b(msg, p):\n    p.open("in.hl7", "w")\n',
    ),
    (
        "derived_path_name",
        'from pathlib import Path\n\ndef f(msg, m):\n    p = Path("/tmp/i")\n    q = p.parent\n'
        "    q.open(m)\n",
    ),
    (
        "path_name_bound_from_path_name",
        'from pathlib import Path\n\ndef f(msg, m):\n    q = p\n    p = Path("/tmp/i")\n'
        "    q.open(m)\n",
    ),
    ("fs_write_method_bound", "def f(msg, out):\n    w = out.write_text\n    w(msg.raw)\n"),
    ("builtins_exec", "import builtins\n\ndef f(msg):\n    builtins.exec(msg.raw)\n"),
    ("builtins_eval_alias", "from builtins import eval as e\n\ndef f(msg):\n    e(msg.raw)\n"),
    ("os_sendfile", "import os\n\ndef f(msg):\n    os.sendfile(3, 4, 0, 10)\n"),
    ("zipfile_write", 'import zipfile\n\ndef f(msg):\n    zipfile.ZipFile("/tmp/i.zip", "w")\n'),
    ("tarfile_write_stream", 'import tarfile\n\ndef f(msg):\n    tarfile.open("/tmp/i", "w|gz")\n'),
    # A name spelt like an opener module is that module only when imported and bound no other way.
    (
        "opener_module_name_bound_to_path",
        'from pathlib import Path\n\ngzip = Path("/tmp/q")\n\ndef f(msg):\n    gzip.open("w")\n',
    ),
    ("opener_module_name_is_a_param", 'def g(msg, codecs):\n    codecs.open("w")\n'),
    # ... and an import does not make it that module where a parameter, loop, with, except,
    # comprehension, walrus, lambda or call result rebinds the name: the slot-0 reading still holds.
    ("imported_opener_rebound_by_param", 'import gzip\n\ndef f(msg, gzip):\n    gzip.open("w")\n'),
    (
        "imported_opener_rebound_by_loop",
        'import io\n\ndef f(msg, items):\n    for io in items:\n        io.open("w")\n',
    ),
    (
        "imported_opener_rebound_by_with",
        'import codecs\n\ndef f(msg, cm):\n    with cm as codecs:\n        codecs.open("w")\n',
    ),
    (
        "imported_opener_rebound_by_except",
        "import gzip\n\ndef f(msg):\n    try:\n        pass\n    except OSError as gzip:\n"
        '        gzip.open("w")\n',
    ),
    (
        "imported_opener_rebound_by_comprehension",
        'import io\n\ndef f(msg, items):\n    return [io.open("w") for io in items]\n',
    ),
    (
        "imported_opener_rebound_by_walrus",
        'import gzip\n\ndef f(msg, g):\n    if gzip := g:\n        gzip.open("w")\n',
    ),
    (
        "imported_opener_rebound_by_lambda",
        'import codecs\n\nf = lambda msg, codecs: codecs.open("w")\n',
    ),
    (
        "imported_opener_rebound_by_call_result",
        'import codecs\n\ndef f(msg, make):\n    codecs = make()\n    codecs.open("w")\n',
    ),
    (
        "imported_opener_rebound_by_relative_import",
        'import gzip\nfrom .compat import gzip\n\ndef f(msg):\n    gzip.open("w")\n',
    ),
    (
        "imported_opener_rebound_by_star_import",
        'import gzip\nfrom _compat import *\n\ndef f(msg):\n    gzip.open("w")\n',
    ),
    # A binding from the bound name itself is still followed, once.
    (
        "self_binding_on_import_alias",
        "import os as o\n\ndef f(msg):\n    o = o.write\n    o(3, msg.raw)\n",
    ),
    ("self_binding_on_method", "def f(msg, out):\n    out = out.write_text\n    out(msg.raw)\n"),
    (
        "constant_getattr_bound",
        'import os\n\ndef f(msg):\n    w = getattr(os, "write")\n    w(3, msg.raw)\n',
    ),
    ("gzipfile_write", 'import gzip\n\ndef f(msg):\n    gzip.GzipFile("/tmp/q", "wb")\n'),
    (
        "path_classmethod_open_mode",
        "from pathlib import Path\n\ndef f(msg, m):\n    Path.home().open(m)\n",
    ),
    (
        "os_open_write_flags",
        "import os\n\ndef f(msg, p):\n    os.open(p, os.O_WRONLY | os.O_CREAT)\n",
    ),
    # Already flagged before #5382; pinned so the widening cannot have lost them.
    ("open_literal_write", 'def f(msg):\n    open("/tmp/in.hl7", "w")\n'),
    ("open_keyword_write", 'def f(msg):\n    open("/tmp/in.hl7", mode="ab")\n'),
    (
        "path_open_literal_write",
        'from pathlib import Path\n\ndef f(msg):\n    Path("/tmp/in.hl7").open("w")\n',
    ),
    ("receiver_open_slot_zero_write", 'def f(msg, p):\n    p.open("w")\n'),
    ("shutil_by_name", 'import shutil\n\ndef f(msg):\n    shutil.move("/tmp/i", "/tmp/o")\n'),
    # A 1st-positional string on an .open is read whole on every receiver, so a w, a, x or + after
    # a ':' or '|' in it is still a hit, an exact tarfile mode ("r:xz") included; on a receiver not
    # known to be a path it is as likely a path or a URL as a mode. Each is flagged on the letters
    # in its literal alone: the call itself (dbm creation, HTTP egress, a browser) is not detected.
    (
        "dbm_open_drive_path_letters_after_colon",
        'import dbm\n\ndef f(msg):\n    dbm.open("C:\\\\mefor\\\\cache", "c")\n',
    ),
    ("dbm_open_tarfile_shaped_path", 'import dbm\n\ndef f(msg):\n    dbm.open("r:wal", "c")\n'),
    ("dbm_open_tarfile_mode_path", 'import dbm\n\ndef f(msg):\n    dbm.open("r:xz", "c")\n'),
    ("receiver_open_slot_zero_tarfile_mode", 'def f(msg, x):\n    x.open("r:xz")\n'),
    (
        "webbrowser_open_tarfile_shaped_url",
        'import webbrowser\n\ndef f(msg):\n    webbrowser.open("r:w")\n',
    ),
    (
        "webbrowser_open_tarfile_mode_url",
        'import webbrowser\n\ndef f(msg):\n    webbrowser.open("r:xz")\n',
    ),
    # A name bound to a path somewhere in the file is only possibly that path, so its slot 0 is read
    # whole too.
    (
        "path_name_open_slot_zero_tarfile_mode",
        'from pathlib import Path\n\ndef f(msg):\n    p = Path("/tmp/i")\n    p.open("r:xz")\n',
    ),
    (
        "imported_opener_url_letters_after_colon",
        "from _feeds import opener\n\ndef f(msg, body):\n"
        '    opener.open("https://example.org/a", data=body)\n',
    ),
    (
        "webbrowser_url_letters_after_colon",
        'import webbrowser\n\ndef f(msg):\n    webbrowser.open("https://example.org/a")\n',
    ),
    # A receiver that reads as a path reads its 1st-positional string whole too, whether through a
    # class named Path from any module, a name bound to one, an unbound Path, or a '/' join. Each
    # is flagged on the letters in its literal alone, not on the body or data argument.
    (
        "path_named_import_url_letters_after_colon",
        'from _helpers import Path\n\ndef f(msg):\n    Path("x").open("https://example.org/a")\n',
    ),
    (
        "unbound_path_url_letters_after_colon",
        'def f(msg, body):\n    Path("x").open("https://example.org/a", body)\n',
    ),
    (
        "module_attribute_path_url_letters_after_colon",
        "import _feeds\n\ndef f(msg, body):\n"
        '    _feeds.Path("cfg").open("https://example.org/a", data=body)\n',
    ),
    (
        "name_bound_to_path_url_letters_after_colon",
        "from _feeds import Path\n\nfactory = Path\n\ndef f(msg, body):\n"
        '    factory().open("https://example.org/a", body)\n',
    ),
    (
        "div_join_url_letters_after_colon",
        'def f(msg, p):\n    (p / "x").open("https://example.org/a")\n',
    ),
    (
        "attribute_path_classmethod_drive_path_letters_after_colon",
        'import client\n\ndef f(msg):\n    client.Path.home().open("C:\\\\mefor\\\\cache", "c")\n',
    ),
    # Only a resolved tarfile.open mode is split; a URL or any other string in a mode slot the lint
    # reads is read whole, on a rebound or imported open and on any receiver.
    (
        "rebound_open_url_in_mode_slot",
        'from _helpers import open\n\ndef f(msg):\n    open("f", "https://example.org/a")\n',
    ),
    (
        "imported_webbrowser_open_url_in_mode_slot",
        'from webbrowser import open\n\ndef f(msg, u):\n    open(u, "https://example.org/a")\n',
    ),
    (
        "path_named_import_mode_keyword_url",
        "from _helpers import Path\n\ndef f(msg):\n"
        '    Path("x").open(mode="https://example.org/a")\n',
    ),
    (
        "path_named_import_mode_keyword_not_tarfile_mode",
        'from _helpers import Path\n\ndef f(msg):\n    Path("x").open(mode="r|w")\n',
    ),
    (
        "receiver_open_mode_keyword_url",
        'def f(msg, x, p):\n    x.open(p, mode="https://example.org/a")\n',
    ),
    # Only the mode of a call resolved as tarfile.open or tarfile.TarFile.open is split, so a
    # tarfile-mode string in any other mode slot the lint reads, or in an .open's 1st positional, is
    # read whole and its "x" is a hit: on builtin open, on any receiver (paramiko's SFTP open
    # creates a file on an "x"), on a pathlib or Path-named receiver's slot 0, and on a tarfile name
    # the lint cannot tie to the module. The two Path receivers given a "w" are flagged on slot 0
    # alone: their 2nd positional is not read, as on origin/main.
    ("builtin_open_xz_mode_slot_one", 'def f(msg):\n    open("f", "r:xz")\n'),
    ("builtin_open_xz_stream_mode_keyword", 'def f(msg, p):\n    open(p, mode="r|xz")\n'),
    ("receiver_open_mode_keyword_xz", 'def f(msg, x, p):\n    x.open(p, mode="r:xz")\n'),
    ("sftp_open_mode_keyword_xz", 'def f(msg, sftp, p):\n    sftp.open(p, mode="r:xz")\n'),
    (
        "pathlib_open_xz_mode",
        'from pathlib import Path\n\ndef f(msg):\n    Path("x").open("r:xz")\n',
    ),
    (
        "path_named_import_open_xz_mode",
        'from _helpers import Path\n\ndef f(msg):\n    Path("x").open("r:xz")\n',
    ),
    ("div_join_open_xz_mode", 'def f(msg, a, b):\n    (a / b).open("r:xz", "w")\n'),
    (
        "zipfile_path_root_open_xz_mode",
        'import zipfile\n\ndef f(msg, zf):\n    zipfile.Path(zf).root.open("r:xz", "w")\n',
    ),
    ("gzip_open_mode_keyword_xz", 'import gzip\n\ndef f(msg, p):\n    gzip.open(p, mode="r:xz")\n'),
    (
        "tarfile_parameter_mode_keyword_xz",
        'def f(msg, tarfile, p):\n    tarfile.open(p, mode="r:xz")\n',
    ),
    (
        "tarfile_alias_mode_keyword_xz",
        'import tarfile as tf\n\ndef f(msg, p):\n    tf.open(p, mode="r:xz")\n',
    ),
    (
        "tarfile_rebound_parameter_mode_keyword_xz",
        'import tarfile\n\ndef f(msg, p, tarfile):\n    tarfile.open(p, mode="r:xz")\n',
    ),
    # An opener patch on tarfile that the lint sees in the file (an attribute store, setattr, del,
    # a vars() item), through tarfile or a name bound to a member of it, means a call spelled
    # tarfile.open may not be tarfile's own, so its mode is read whole.
    (
        "tarfile_open_patched_mode_keyword_xz",
        "import tarfile\n\ndef g(sftp):\n    tarfile.open = sftp.open\n\ndef f(msg, p):\n"
        '    tarfile.open(p, mode="r:xz")\n',
    ),
    (
        "tarfile_open_setattr_mode_keyword_xz",
        'import tarfile\n\ndef g(c):\n    setattr(tarfile, "open", c)\n\ndef f(msg, p):\n'
        '    tarfile.open(p, mode="r:xz")\n',
    ),
    (
        "tarfile_open_vars_item_mode_keyword_xz",
        'import tarfile\n\ndef g(c):\n    vars(tarfile)["open"] = c\n\ndef f(msg, p):\n'
        '    tarfile.open(p, mode="r:xz")\n',
    ),
    (
        "tarfile_open_deleted_mode_keyword_xz",
        "import tarfile\n\ndef g():\n    del tarfile.open\n\ndef f(msg, p):\n"
        '    tarfile.open(p, mode="r:xz")\n',
    ),
    # A module global rebound by name through at least these spellings of globals(), vars(),
    # locals(), exec and sys.modules is not read as its module, so a read through it gets the
    # stricter reading and is flagged. The is_unbound docstring names routes the lint misses.
    (
        "tarfile_rebound_by_globals_item_mode_keyword_xz",
        'import tarfile\n\ndef g(obj):\n    globals()["tarfile"] = obj\n\ndef f(msg, p):\n'
        '    tarfile.open(p, mode="r:xz")\n',
    ),
    (
        "tarfile_rebound_by_vars_item_mode_keyword_xz",
        'import tarfile\n\nvars()["tarfile"] = object()\n\ndef f(msg, p):\n'
        '    tarfile.open(p, mode="r:xz")\n',
    ),
    (
        "tarfile_rebound_by_locals_item_mode_keyword_xz",
        'import tarfile\n\nlocals()["tarfile"] = object()\n\ndef f(msg, p):\n'
        '    tarfile.open(p, mode="r:xz")\n',
    ),
    (
        "tarfile_rebound_by_globals_update_mode_keyword_xz",
        "import tarfile\n\ndef g(obj):\n    globals().update(tarfile=obj)\n\ndef f(msg, p):\n"
        '    tarfile.open(p, mode="r:xz")\n',
    ),
    (
        "tarfile_rebound_through_sys_modules_attribute_mode_keyword_xz",
        "import sys\nimport tarfile\n\ndef g(obj):\n    sys.modules[__name__].tarfile = obj\n\n"
        'def f(msg, p):\n    tarfile.open(p, mode="r:xz")\n',
    ),
    (
        "tarfile_rebound_through_sys_modules_setattr_mode_keyword_xz",
        "import sys\nimport tarfile\n\ndef g(obj):\n"
        '    setattr(sys.modules[__name__], "tarfile", obj)\n\n'
        'def f(msg, p):\n    tarfile.open(p, mode="r:xz")\n',
    ),
    (
        "tarfile_rebound_by_exec_mode_keyword_xz",
        'import tarfile\n\ndef g(obj):\n    exec("global tarfile; tarfile = obj")\n\n'
        'def f(msg, p):\n    tarfile.open(p, mode="r:xz")\n',
    ),
    (
        "gzip_rebound_by_globals_item_slot_zero",
        'import gzip\n\ndef g(obj):\n    globals()["gzip"] = obj\n\ndef f(msg):\n'
        '    gzip.open("/data/a.gz")\n',
    ),
    (
        "codecs_rebound_through_sys_modules_attribute_slot_zero",
        "import codecs\nimport sys\n\ndef g(obj):\n    sys.modules[__name__].codecs = obj\n\n"
        'def f(msg):\n    codecs.open("/data/a.txt")\n',
    ),
    (
        "codecs_rebound_by_exec_slot_zero",
        'import codecs\n\ndef g(obj):\n    exec("global codecs; codecs = obj")\n\n'
        'def f(msg):\n    codecs.open("/data/a.txt")\n',
    ),
    # A patched module opener is not read as the module's own, so its 1st positional is read too.
    (
        "gzip_open_patched_slot_zero_write",
        'import gzip\n\ndef g(fh):\n    gzip.open = fh.open\n\ndef f(msg):\n    gzip.open("w")\n',
    ),
    (
        "tarfile_class_open_patched_slot_zero_write",
        "import tarfile\n\ndef g(fh):\n    tarfile.TarFile.open = fh.open\n\ndef f(msg):\n"
        '    tarfile.TarFile.open("w")\n',
    ),
    (
        "tarfile_class_patched_by_name_mode_keyword_xz",
        "import tarfile\nfrom tarfile import TarFile\n\ndef g(c):\n    TarFile.open = c\n\n"
        'def f(msg, p):\n    tarfile.TarFile.open(p, mode="r:xz")\n',
    ),
    # tarfile.TarFile.open is read as a module opener, its mode in the 2nd positional.
    (
        "tarfile_class_open_write",
        'import tarfile\n\ndef f(msg, p):\n    tarfile.TarFile.open(p, "w:xz")\n',
    ),
    (
        "tarfile_class_open_getattr_write",
        'import tarfile\n\ndef f(msg, p):\n    getattr(tarfile.TarFile, "open")(p, "w:xz")\n',
    ),
    # GzipFile with a fileobj and no mode takes the fileobj's mode, which may be a write.
    (
        "gzipfile_fileobj_no_mode",
        "import gzip\n\ndef f(msg, w_handle):\n    gzip.GzipFile(fileobj=w_handle).write(msg.raw)\n",
    ),
    (
        "gzipfile_fileobj_mode_none",
        "import gzip\n\ndef f(msg, w_handle):\n    gzip.GzipFile(mode=None, fileobj=w_handle)\n",
    ),
    (
        "gzipfile_fileobj_positional",
        "import gzip\n\ndef f(msg, w_handle):\n    gzip.GzipFile(None, None, 9, w_handle)\n",
    ),
    (
        "gzipfile_fileobj_in_kwargs_splat",
        "import gzip\n\ndef f(msg, kw):\n    gzip.GzipFile(mode=None, **kw)\n",
    ),
    (
        "gzipfile_fileobj_in_args_splat",
        "import gzip\n\ndef f(msg, rest):\n    gzip.GzipFile(None, None, *rest)\n",
    ),
    # A parameter named io is not the io module, so its BytesIO is not exempt.
    (
        "gzipfile_fileobj_bytesio_on_rebound_io",
        "import gzip\nimport io\n\ndef f(msg, io):\n    gzip.GzipFile(fileobj=io.BytesIO())\n",
    ),
]

FILE_EGRESS_CLEAN: list[tuple[str, str]] = [
    ("open_read_default", 'def f(msg):\n    open("/tmp/in.hl7")\n'),
    ("open_read_literal", 'def f(msg):\n    open("/tmp/in.hl7", "rb")\n'),
    (
        "codecs_open_read",
        'import codecs\n\ndef f(msg):\n    codecs.open("/tmp/in.hl7", "r", "utf-8")\n',
    ),
    # The old slot-0 reading flagged this read, because its PATH holds an `a`.
    (
        "codecs_open_read_path_with_a",
        'import codecs\n\ndef f(msg):\n    codecs.open("/data/a.txt")\n',
    ),
    ("path_open_read", 'from pathlib import Path\n\ndef f(msg):\n    Path("/tmp/in.hl7").open()\n'),
    (
        "path_open_read_literal",
        'from pathlib import Path\n\ndef f(msg):\n    Path("/tmp/i").open("rb")\n',
    ),
    ("path_open_read_r", 'from pathlib import Path\n\ndef f(msg):\n    Path("x").open("r")\n'),
    ("receiver_open_read", 'def f(msg, zf):\n    zf.open("in.hl7")\n'),
    ("tempfile_gettempdir", "import tempfile\n\ndef f(msg):\n    return tempfile.gettempdir()\n"),
    ("os_path_join", 'import os\n\ndef f(msg):\n    return os.path.join("/tmp", "in.hl7")\n'),
    (
        "socket_readonly_from_import",
        "from socket import gethostname\n\ndef f(msg):\n    return gethostname()\n",
    ),
    # The same slot-bug false positive for the other module openers, and tarfile's compression part.
    ("gzip_open_read_path_with_a", 'import gzip\n\ndef f(msg):\n    gzip.open("/data/a.gz")\n'),
    ("tarfile_read_xz", 'import tarfile\n\ndef f(msg, p):\n    tarfile.open(p, "r:xz")\n'),
    ("tarfile_read_stream_xz", 'import tarfile\n\ndef f(msg, p):\n    tarfile.open(p, "r|xz")\n'),
    (
        "tarfile_read_xz_mode_keyword",
        'import tarfile\n\ndef f(msg, p):\n    tarfile.open(p, mode="r:xz")\n',
    ),
    (
        "tarfile_read_xz_literal_path",
        'import tarfile\n\ndef f(msg):\n    tarfile.open("/data/a.tar", "r:xz")\n',
    ),
    (
        "tarfile_class_open_read_xz_mode_keyword",
        'import tarfile\n\ndef f(msg, p):\n    tarfile.TarFile.open(p, mode="r:xz")\n',
    ),
    (
        "tarfile_class_open_read_xz_literal_path",
        'import tarfile\n\ndef f(msg):\n    tarfile.TarFile.open("/data/a.tar", "r:xz")\n',
    ),
    # A store that cannot replace an opener, or an opener store on another object, leaves the
    # tarfile.open read split.
    (
        "tarfile_read_xz_after_extraction_filter",
        "import tarfile\n\n"
        "tarfile.TarFile.extraction_filter = staticmethod(tarfile.data_filter)\n\n"
        'def f(msg, p):\n    tarfile.open(p, "r:xz")\n',
    ),
    (
        "tarfile_read_xz_after_unrelated_open_store",
        "import tarfile\n\ndef g(o, c):\n    o.open = c\n\n"
        'def f(msg, p):\n    tarfile.open(p, "r:xz")\n',
    ),
    # A read mode given by keyword to a receiver not resolved as an opener is read whole: a read.
    ("receiver_open_read_mode_keyword", 'def f(msg, x, p):\n    x.open(p, mode="rb")\n'),
    # A mode already given leaves a **kwargs splat nothing to carry: one there would raise.
    ("open_read_with_kwargs_splat", 'def f(msg, p, kw):\n    open(p, "r", **kw)\n'),
    ("self_referencing_alias", "x = x\n\ndef f(msg):\n    return x.y()\n"),
    # Bindings that extend each other reach the expansion bound on every call through them; with no
    # import, opener or write method among them, the unread names cannot be a write.
    (
        "linked_list_walk",
        "def f(msg, head):\n    cur = head\n    nxt = cur.next\n    while nxt:\n        cur = nxt\n"
        "        nxt = cur.next\n    return cur.value()\n",
    ),
    (
        "generic_names_reused_across_functions",
        "def a(msg, data):\n    resp = data.resp\n    return resp.get()\n\n"
        "def b(msg, resp):\n    data = resp.data\n    return data.get()\n",
    ),
    # The optional-import fallback binds a constant, which has no .open: still the module.
    (
        "optional_import_fallback_to_none",
        "try:\n    import lzma\nexcept ImportError:\n    lzma = None\n\ndef f(msg):\n"
        '    lzma.open("/data/archive.xz")\n',
    ),
    # Default and read modes of the other openers, by slot.
    ("receiver_open_read_slot_one", 'def f(msg, zf):\n    zf.open("in.hl7", "r")\n'),
    ("zipfile_read_default", "import zipfile\n\ndef f(msg, p):\n    zipfile.ZipFile(p)\n"),
    ("os_fdopen_read_default", "import os\n\ndef f(msg):\n    os.fdopen(3)\n"),
    ("io_fileio_read_default", "import io\n\ndef f(msg, p):\n    io.FileIO(p)\n"),
    # Without a fileobj, GzipFile's default mode is a read; a read mode given with one stays a read.
    ("gzipfile_read_default", "import gzip\n\ndef f(msg, p):\n    gzip.GzipFile(p)\n"),
    (
        "gzipfile_fileobj_bytesio",
        "import gzip\nimport io\n\ndef f(msg):\n    gzip.GzipFile(fileobj=io.BytesIO(msg.raw)).read()\n",
    ),
    (
        "gzipfile_fileobj_read_mode",
        'import gzip\n\ndef f(msg, h):\n    gzip.GzipFile(fileobj=h, mode="rb")\n',
    ),
    # A non-string literal is not a mode, and os.open with read-only flags opens read-only.
    (
        "receiver_open_int_slot_one",
        "import webbrowser\n\ndef f(msg, u):\n    webbrowser.open(u, 2)\n",
    ),
    (
        "os_open_read_flags",
        "import os\n\ndef f(msg, p):\n    os.open(p, os.O_RDONLY | os.O_CLOEXEC)\n",
    ),
]


@pytest.mark.parametrize(
    ("name", "snippet"), FILE_EGRESS_FLAGGED, ids=[c[0] for c in FILE_EGRESS_FLAGGED]
)
def test_file_egress_is_flagged(tmp_path: Path, name: str, snippet: str) -> None:
    # Every case ends on the call under test, and the finding must name that line, so a hit on
    # another call in the snippet cannot stand in for it.
    last_line = len(snippet.rstrip("\n").split("\n"))
    result = _run(tmp_path, snippet)
    assert f"feed.py:{last_line} [ambient-authority]" in result.detail, f"{name}: {result.detail!r}"


@pytest.mark.parametrize(
    ("name", "snippet"), FILE_EGRESS_CLEAN, ids=[c[0] for c in FILE_EGRESS_CLEAN]
)
def test_file_reads_are_not_flagged(tmp_path: Path, name: str, snippet: str) -> None:
    result = _run(tmp_path, snippet)
    assert result.skipped, f"{name}: expected no finding, got {result.detail!r}"


@pytest.mark.timeout(30)
def test_alias_lattice_resolves_in_linear_time(tmp_path: Path) -> None:
    # Each name is bound from the two before it, so there are F(40), about 1.0e8, paths from a39 back
    # to os.write. Walking every path would hang `messagefoundry check`; each name is expanded once.
    lines = ["import os", "a0 = os.write", "a1 = a0"]
    for i in range(2, 40):
        lines += [f"a{i} = a{i - 1}", f"a{i} = a{i - 2}"]
    lines += ["", "def f(msg):", "    a39(3, msg.raw)", ""]
    result = _run(tmp_path, "\n".join(lines))
    assert "[ambient-authority]" in result.detail


def test_a_truncated_alias_expansion_is_flagged(tmp_path: Path) -> None:
    # Padding a name with hundreds of bindings must not push the real one, os.write, past the bound
    # unread: a call whose expansion was cut short is flagged.
    lines = ["import os as o", "w = o.write"]
    for i in range(180):
        lines += [f"w = a{i}", f"a{i} = b{i}.c"]
    lines += ["", "def f(msg):", "    w(3, msg.raw)"]
    result = _run(tmp_path, "\n".join(lines) + "\n")
    assert f"feed.py:{len(lines)} [ambient-authority]" in result.detail


@pytest.mark.parametrize(
    ("name", "preamble", "last_binding", "call"),
    [
        # each reachable only past the bound, and each read by a different arm of cut_may_hit
        ("write_method", "", "w = zz.write_text", "def f(msg, zz):\n    w(msg.raw)"),
        (
            "path_class",
            "from pathlib import Path as zz",
            "w = zz",
            'def f(msg, m):\n    w("/q").open(m)',
        ),
        ("ambient_root", "import shutil as zz", "w = zz.copy", 'def f(msg):\n    w("/i", "/o")'),
        ("opener_module", "import codecs as zz", "w = zz.open", 'def f(msg, m):\n    w("/i", m)'),
    ],
    ids=["write_method", "path_class", "ambient_root", "opener_module"],
)
def test_a_cut_expansion_that_reaches_a_hit_is_flagged(
    tmp_path: Path, name: str, preamble: str, last_binding: str, call: str
) -> None:
    # 300 bindings that sort before the real one push it past the bound unread; the call is flagged
    # because the bindings it follows reach a part or a head a name test reads.
    lines = [preamble, *(f"w = a{i}" for i in range(300)), last_binding, "", *call.split("\n")]
    result = _run(tmp_path, "\n".join(lines) + "\n")
    assert f"feed.py:{len(lines)} [ambient-authority]" in result.detail, (
        f"{name}: {result.detail!r}"
    )


@pytest.mark.timeout(30)
def test_bindings_that_lengthen_each_other_stay_bounded(tmp_path: Path) -> None:
    # A tree walk rebinds a name from itself several ways, and two names that extend each other
    # would grow without end; neither may make the expansion exponential.
    snippet = (
        "def walk(node, msg):\n"
        "    node = node.left\n"
        "    node = node.right\n"
        "    node = node.parent\n"
        "    a = b.x\n"
        "    b = a.y\n"
        "    b = a.z\n"
        "    node.visit()\n"
        "    node.visit()\n"
        "    a.go()\n"
        "    b.go()\n"
        "    open(msg, mode)\n"
    )
    result = _run(tmp_path, snippet)
    assert "[ambient-authority]" in result.detail


def test_sibling_config_module_import_is_vetted(tmp_path: Path) -> None:
    # `from _sibling import x` where _sibling.py is a config-dir module is first-party, not third-party.
    (tmp_path / "_sibling.py").write_text("VALUE = 1\n", encoding="utf-8")
    (tmp_path / "feed.py").write_text(
        'from _sibling import VALUE\n\n@handler("h")\ndef h(msg):\n    return Send("OB", msg)\n',
        encoding="utf-8",
    )
    result = _check_handler_security(tmp_path)
    assert result.skipped, result.detail


def test_shipped_dependency_roots_are_install_independent() -> None:
    # Guards the importlib.metadata mapping AND install-independence: a declared installed core dep
    # (tomlkit) maps to its real import name, and a declared-but-uninstalled optional-extra dep (pydicom,
    # under [dicom]) is vetted via a dist-name guess — so a lazy `import pydicom` is not a false
    # positive regardless of which extras are installed on the box running `check`.
    roots = _shipped_dep_import_roots()
    assert "tomlkit" in roots
    assert "pydicom" in roots


def test_lazy_shipped_extra_import_is_not_flagged_in_strict_mode(tmp_path: Path) -> None:
    # The MUST-FIX repro: a code-first DICOM Handler lazily imports pydicom (ADR 0025). It must not be
    # flagged/blocked even under --strict-handler-security, regardless of whether [dicom] is installed.
    (tmp_path / "feed.py").write_text(
        "from messagefoundry import Send, handler\n\n"
        '@handler("h")\n'
        "def h(msg):\n"
        "    import pydicom\n"
        '    return Send("OB", msg)\n',
        encoding="utf-8",
    )
    assert _check_handler_security(tmp_path, strict=True).skipped


def test_block_mode_makes_a_finding_blocking(tmp_path: Path) -> None:
    (tmp_path / "feed.py").write_text(
        'import subprocess\n\n@handler("h")\ndef h(msg):\n    subprocess.run(["x"])\n    return Send("OB", msg)\n',
        encoding="utf-8",
    )
    advisory = _check_handler_security(tmp_path)  # default: never blocks
    strict = _check_handler_security(tmp_path, strict=True)  # --strict-handler-security
    assert advisory.required is False and advisory.blocking is False
    assert strict.required is True and strict.ok is False and strict.blocking is True


def test_block_mode_on_clean_config_passes(tmp_path: Path) -> None:
    (tmp_path / "feed.py").write_text(
        'from messagefoundry import Send, handler\n\n@handler("h")\ndef h(msg):\n    return Send("OB", msg)\n',
        encoding="utf-8",
    )
    result = _check_handler_security(tmp_path, strict=True)
    assert result.skipped and result.blocking is False  # no findings -> passes even in strict mode


def test_block_mode_through_run_checks(tmp_path: Path) -> None:
    from messagefoundry.checks import run_checks

    (tmp_path / "feed.py").write_text(
        "from messagefoundry import Send, handler\n\n"
        '@handler("h")\n'
        "def h(msg):\n"
        "    import pandas\n"  # operator-added, unvetted
        '    return Send("OB", msg)\n',
        encoding="utf-8",
    )
    # allow_empty_config: the fixture is a handler with no connections, and the gate refuses an empty
    # graph (BACKLOG #1648). This test is about the handler-security lint, so drop that one rule
    # rather than wire a connection the lint never reads — otherwise `.ok is False` below would pass
    # for the wrong reason.
    assert run_checks(tmp_path, run_lint=False, allow_empty_config=True).ok is True  # advisory
    assert (
        run_checks(
            tmp_path, run_lint=False, strict_handler_security=True, allow_empty_config=True
        ).ok
        is False
    )


def test_cli_strict_handler_security_exit_code(tmp_path: Path) -> None:
    import subprocess
    import sys

    (tmp_path / "feed.py").write_text(
        "from messagefoundry import Send, handler\n\n"
        '@handler("h")\n'
        "def h(msg):\n"
        "    import pandas\n"
        '    return Send("OB", msg)\n',
        encoding="utf-8",
    )
    # --allow-empty-config: handler-only fixture, no connections (see the sibling run_checks test).
    base = [
        sys.executable,
        "-m",
        "messagefoundry",
        "check",
        "--config",
        str(tmp_path),
        "--no-lint",
        "--allow-empty-config",
    ]
    advisory = subprocess.run(base, capture_output=True, text=True)
    strict = subprocess.run([*base, "--strict-handler-security"], capture_output=True, text=True)
    assert advisory.returncode == 0, advisory.stdout + advisory.stderr
    assert strict.returncode == 1, strict.stdout + strict.stderr


# --- Increment 3: operator allowlist (--handler-security-allow) --------------------------------
_PANDAS_BODY_IMPORT = (
    "from messagefoundry import Send, handler\n\n"
    '@handler("h")\n'
    "def h(msg):\n"
    "    import pandas\n"  # operator-added, unvetted
    '    return Send("OB", msg)\n'
)


def test_unvetted_import_allow_vets_root(tmp_path: Path) -> None:
    (tmp_path / "feed.py").write_text(_PANDAS_BODY_IMPORT, encoding="utf-8")
    assert _check_handler_security(tmp_path, strict=True).blocking is True
    allowed = _check_handler_security(tmp_path, strict=True, allow=frozenset({"pandas"}))
    assert allowed.skipped and allowed.blocking is False


def test_allow_threads_through_run_checks(tmp_path: Path) -> None:
    from messagefoundry.checks import run_checks

    (tmp_path / "feed.py").write_text(_PANDAS_BODY_IMPORT, encoding="utf-8")
    assert (
        run_checks(
            tmp_path, run_lint=False, strict_handler_security=True, allow_empty_config=True
        ).ok
        is False
    )
    assert (
        run_checks(
            tmp_path,
            run_lint=False,
            strict_handler_security=True,
            handler_security_allow=frozenset({"pandas"}),
            allow_empty_config=True,
        ).ok
        is True
    )


def test_allow_only_affects_named_root(tmp_path: Path) -> None:
    # ast-parse only (module-top imports never execute), so pandas/numpy need not be installed.
    (tmp_path / "feed.py").write_text(
        "from messagefoundry import Send, handler\nimport pandas\nimport numpy\n\n"
        '@handler("h")\ndef h(msg):\n    return Send("OB", msg)\n',
        encoding="utf-8",
    )
    result = _check_handler_security(tmp_path, strict=True, allow=frozenset({"pandas"}))
    assert result.blocking is True  # numpy (un-allowed) still flags
    assert "numpy" in result.detail and "pandas" not in result.detail


def test_allow_does_not_suppress_other_rules(tmp_path: Path) -> None:
    (tmp_path / "feed.py").write_text(
        "from messagefoundry import Send, handler\nimport pandas\nimport subprocess\n\n"
        '@handler("h")\ndef h(msg):\n    subprocess.run(["x"])\n    return Send("OB", msg)\n',
        encoding="utf-8",
    )
    result = _check_handler_security(tmp_path, strict=True, allow=frozenset({"pandas"}))
    assert result.blocking is True  # allow scopes to unvetted-import; ambient-authority survives
    assert "[ambient-authority]" in result.detail


def test_cli_handler_security_allow_exit_code(tmp_path: Path) -> None:
    import subprocess
    import sys

    (tmp_path / "feed.py").write_text(_PANDAS_BODY_IMPORT, encoding="utf-8")
    base = [
        sys.executable,
        "-m",
        "messagefoundry",
        "check",
        "--config",
        str(tmp_path),
        "--no-lint",
        "--strict-handler-security",
        "--allow-empty-config",  # handler-only fixture, no connections (BACKLOG #1648)
    ]
    blocked = subprocess.run(base, capture_output=True, text=True)
    allowed = subprocess.run(
        [*base, "--handler-security-allow", "pandas"], capture_output=True, text=True
    )
    assert blocked.returncode == 1, blocked.stdout + blocked.stderr
    assert allowed.returncode == 0, allowed.stdout + allowed.stderr


# --- Increment 3 review fixes -----------------------------------------------------------------
def test_phi_to_log_exempts_non_phi_msh_accessor(tmp_path: Path) -> None:
    # msg.control_id / msg.message_type are HL7 MSH envelope metadata (non-PHI) — logging them is the
    # recommended safe pattern and must not flag.
    (tmp_path / "feed.py").write_text(
        "import logging\nfrom messagefoundry import Send, handler\n"
        "log = logging.getLogger(__name__)\n\n"
        '@handler("h")\ndef h(msg):\n'
        '    log.info("processed %s", msg.control_id)\n'
        '    return Send("OB", msg)\n',
        encoding="utf-8",
    )
    assert _check_handler_security(tmp_path).skipped


def test_phi_to_log_flags_generic_log_method(tmp_path: Path) -> None:
    # log.log(level, body) is a full-body INFO+ sink like log.info.
    (tmp_path / "feed.py").write_text(
        "import logging\nfrom messagefoundry import Send, handler\n"
        "log = logging.getLogger(__name__)\n\n"
        '@handler("h")\ndef h(msg):\n    log.log(logging.INFO, msg.raw)\n    return Send("OB", msg)\n',
        encoding="utf-8",
    )
    result = _check_handler_security(tmp_path)
    assert not result.skipped and "[phi-to-log]" in result.detail


def test_allow_root_still_flags_its_ambient_use(tmp_path: Path) -> None:
    # allow vets the IMPORT (unvetted-import) but the whole-file ambient-authority scan still flags
    # httpx.get() — allow scopes to unvetted-import only (the documented invariant).
    (tmp_path / "feed.py").write_text(
        "from messagefoundry import Send, handler\nimport httpx\n\n"
        '@handler("h")\ndef h(msg):\n    httpx.get("https://x")\n    return Send("OB", msg)\n',
        encoding="utf-8",
    )
    result = _check_handler_security(tmp_path, strict=True, allow=frozenset({"httpx"}))
    assert result.blocking is True
    assert "[ambient-authority]" in result.detail
    assert "unvetted-import:httpx" not in result.detail


# --- BACKLOG #337: widening phi-to-log must NOT widen impure-transform, and must still discriminate.
def test_widened_phi_to_log_does_not_widen_impure_transform(tmp_path: Path) -> None:
    # The `_pdf_mdm_transforms.py` ingest-time wall-clock fallback as shipped before BACKLOG #7167, in an UNDECORATED
    # helper. phi-to-log now reaches undecorated helpers (#337), but impure-transform stays
    # decorated-scope, so this timestamp fallback must not be flagged — it has no PHI log sink and the
    # impure rule must not widen (the trade ADR 0144 records). Its stated reason, that widening would
    # red the samples gate, no longer holds since BACKLOG #7167; whether to widen is an open question.
    (tmp_path / "_pdf_mdm.py").write_text(
        "import time\n\n"
        "def build(pdf, ingest_time=None):\n"
        "    return time.strftime(\n"
        '        "%Y%m%d%H%M%S",\n'
        "        time.gmtime(ingest_time if ingest_time is not None else time.time()),\n"
        "    )\n",
        encoding="utf-8",
    )
    assert _check_handler_security(tmp_path).skipped


def test_phi_to_log_undecorated_helper_non_message_local_is_clean(tmp_path: Path) -> None:
    # The widened phi-to-log still keys on the message symbol (first positional param): an undecorated
    # helper that logs a NON-message local (count) must not flag — proving the rule discriminates and
    # is not "any INFO+ log call in any function".
    (tmp_path / "_helper.py").write_text(
        "import logging\n"
        "log = logging.getLogger(__name__)\n\n"
        "def build(msg):\n"
        "    count = 5\n"
        '    log.info("c=%s", count)\n',
        encoding="utf-8",
    )
    assert _check_handler_security(tmp_path).skipped


def test_real_samples_config_is_clean() -> None:
    # False-positive calibration: the real shipped Router/Handler samples must not trip the lint.
    samples = Path(__file__).resolve().parents[1] / "samples" / "config"
    result = _check_handler_security(samples)
    assert result.skipped, f"handler-security tripped on real samples: {result.detail!r}"
